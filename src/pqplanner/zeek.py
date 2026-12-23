"""Read Zeek logs and label every TLS and SSH connection.

Zeek turns a traffic capture into simple log files. Two of them matter here:

    ssl.log  one line per TLS connection: version, cipher, key exchange group ("curve")
    ssh.log  one line per SSH connection: banners, key exchange, host key

This module reads either log format Zeek writes (the default tab-separated
format, or JSON), runs each connection through the classifier, and groups
identical connections so a busy server shows up once with a connection count.

Make the logs from a capture with:

    zeek -r capture.pcapng LogAscii::use_json=T

Then:

    python3 -m pqplanner.zeek path/to/log/folder

Privacy: this module only reads the log files you point it at. It makes no
network connections, sends nothing anywhere, and writes nothing to disk; the
report is printed to your screen only.
"""

from __future__ import annotations

import argparse
import json
from collections import Counter
from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass
from pathlib import Path

from pqplanner.classifier import (
    Classification,
    Label,
    classify_ssh_host_key,
    classify_ssh_kex,
    classify_tls_connection,
    classify_tls_group,
    worst,
)

UNSET = "-"
EMPTY = "(empty)"


@dataclass(frozen=True)
class Finding:
    """One labelled service, as seen in the logs."""

    protocol: str  # "tls" or "ssh"
    server: str
    port: int
    name: str  # TLS server name (SNI) or SSH server banner
    version: str
    key_exchange: str
    host_key: str  # SSH only; empty for TLS
    label: Label
    reason: str

    def to_dict(self) -> dict:
        data = asdict(self)
        data["label"] = str(self.label)
        return data


# --- Reading log files -------------------------------------------------------


def read_zeek_log(path: str | Path) -> Iterator[dict]:
    """Yield one dict per log line, from a Zeek log in TSV or JSON format.

    Unset fields ("-") and empty fields ("(empty)") become None.
    """
    path = Path(path)
    with path.open(encoding="utf-8", errors="replace") as handle:
        first = handle.readline()
        handle.seek(0)
        if first.lstrip().startswith("{"):
            yield from _read_json(handle)
        else:
            yield from _read_tsv(handle)


def _read_json(lines: Iterable[str]) -> Iterator[dict]:
    for line in lines:
        line = line.strip()
        if line:
            yield json.loads(line)


def _read_tsv(lines: Iterable[str]) -> Iterator[dict]:
    separator = "\t"
    fields: list[str] = []
    for raw in lines:
        line = raw.rstrip("\n")
        if line.startswith("#separator"):
            value = line.split(" ", 1)[1].strip()
            separator = value.encode().decode("unicode_escape")
        elif line.startswith("#fields"):
            fields = line.split(separator)[1:]
        elif line.startswith("#") or not line:
            continue
        else:
            values = line.split(separator)
            record = {}
            for key, value in zip(fields, values, strict=False):
                record[key] = None if value in (UNSET, EMPTY) else value
            yield record


def _is_true(value: object) -> bool:
    return str(value).lower() in ("t", "true")


def _is_false(value: object) -> bool:
    return str(value).lower() in ("f", "false")


def _missing_handshake_reason(record: dict) -> str:
    """Explain why a TLS record has no version.

    Zeek's ssl_history lists the handshake messages it saw: upper case from the
    client, lower case from the server. "C" is the ClientHello, "s" the ServerHello.
    """
    history = _get(record, "ssl_history")
    if "C" not in history and "s" not in history:
        return "Handshake not in capture (started mid-connection): capture again from the start"
    if "s" not in history:
        return "Server never answered the handshake"
    return "TLS version not seen in capture"


def host_port(server: str, port: int) -> str:
    """Write an address and port the standard way: [IPv6]:port, IPv4:port."""
    return f"[{server}]:{port}" if ":" in server else f"{server}:{port}"


def _get(record: dict, key: str) -> str:
    value = record.get(key)
    return "" if value is None else str(value)


def _port(record: dict) -> int:
    try:
        return int(record.get("id.resp_p") or 0)
    except (TypeError, ValueError):
        return 0


# --- Turning records into findings -------------------------------------------


def tls_finding(record: dict) -> Finding:
    """Label one ssl.log record."""
    version = _get(record, "version")
    group = _get(record, "curve")

    if not version:
        result = Classification(Label.UNKNOWN, "", _missing_handshake_reason(record))
    elif not group and _is_false(record.get("established")):
        result = Classification(Label.UNKNOWN, version, "Handshake did not complete")
    else:
        result = classify_tls_connection(version, group or None)
        if not group and _is_true(record.get("resumed")):
            result = Classification(
                result.label,
                result.algorithm,
                "Resumed session: key exchange not visible; capture a fresh connection",
            )

    # Zeek prints groups it has no name for as "unknown-<code>"; show our name instead.
    if group.lower().startswith("unknown-"):
        group = classify_tls_group(group).algorithm

    return Finding(
        protocol="tls",
        server=_get(record, "id.resp_h"),
        port=_port(record),
        name=_get(record, "server_name"),
        version=version,
        key_exchange=group,
        host_key="",
        label=result.label,
        reason=result.reason,
    )


def ssh_finding(record: dict) -> Finding:
    """Label one ssh.log record.

    The label comes from the key exchange. A host key only raises it when the
    host key is weak today (CRITICAL): signature migration comes after key
    exchange, so a quantum-vulnerable host key alone does not change the label.
    """
    kex_name = _get(record, "kex_alg")
    host_key_name = _get(record, "host_key_alg")

    kex = classify_ssh_kex(kex_name) if kex_name else None
    if kex is None:
        kex = Classification(Label.UNKNOWN, kex_name, "SSH key exchange not seen in capture")
    result = kex
    if host_key_name:
        host_key = classify_ssh_host_key(host_key_name)
        if host_key.label == Label.CRITICAL:
            result = worst(kex, host_key)

    return Finding(
        protocol="ssh",
        server=_get(record, "id.resp_h"),
        port=_port(record),
        name=_get(record, "server"),
        version=f"SSH-{_get(record, 'version')}" if _get(record, "version") else "",
        key_exchange=kex_name,
        host_key=host_key_name,
        label=result.label,
        reason=result.reason,
    )


def scan_log_dir(folder: str | Path) -> Counter[Finding]:
    """Read ssl.log and ssh.log in a folder. Returns each finding with its connection count."""
    folder = Path(folder)
    findings: Counter[Finding] = Counter()
    ssl_log = folder / "ssl.log"
    ssh_log = folder / "ssh.log"
    if not ssl_log.exists() and not ssh_log.exists():
        raise FileNotFoundError(f"No ssl.log or ssh.log found in {folder}")
    if ssl_log.exists():
        findings.update(tls_finding(r) for r in read_zeek_log(ssl_log))
    if ssh_log.exists():
        findings.update(ssh_finding(r) for r in read_zeek_log(ssh_log))
    return findings


# --- Report --------------------------------------------------------------------


def format_report(findings: Counter[Finding]) -> str:
    """A plain-text table, most urgent first, then a count per label."""
    if not findings:
        return "No TLS or SSH connections found."

    rows = sorted(findings.items(), key=lambda item: (-item[0].label, item[0].name, item[0].server))
    header = ("LABEL", "PROTO", "SERVER", "NAME", "VERSION", "KEY EXCHANGE", "CONNS")
    table = [header]
    for finding, count in rows:
        table.append(
            (
                str(finding.label),
                finding.protocol.upper(),
                host_port(finding.server, finding.port),
                _shorten(finding.name, 32),
                finding.version or "?",
                finding.key_exchange or "?",
                str(count),
            )
        )
    widths = [max(len(row[i]) for row in table) for i in range(len(header))]
    lines = ["  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)) for row in table]
    lines.insert(1, "  ".join("-" * w for w in widths))

    totals: Counter[Label] = Counter()
    for finding, _count in findings.items():
        totals[finding.label] += 1
    summary = ", ".join(f"{totals[label]} {label}" for label in sorted(totals, reverse=True))
    lines.append("")
    lines.append(f"{len(findings)} results from {sum(findings.values())} connections: {summary}")
    return "\n".join(lines)


def _shorten(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


# --- Command line --------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m pqplanner.zeek",
        description="Label TLS and SSH connections from Zeek ssl.log and ssh.log.",
    )
    parser.add_argument("folder", help="folder that holds ssl.log and/or ssh.log")
    parser.add_argument("--json", action="store_true", help="print JSON instead of a table")
    args = parser.parse_args(argv)

    try:
        findings = scan_log_dir(args.folder)
    except FileNotFoundError as error:
        print(error)
        return 1

    if args.json:
        out = [dict(f.to_dict(), connections=n) for f, n in findings.items()]
        print(json.dumps(out, indent=2))
    else:
        print(format_report(findings))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
