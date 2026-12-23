"""Join Zeek's logs into one record per connection: the simulator's input.

For every TLS or SSH connection this collects:

    * what the client OFFERED (every group / key exchange, not just the chosen one)
    * what the server CHOSE
    * how many bytes went each way (from conn.log)

Client offers need extra Zeek logging. Run Zeek with the pqplanner script:

    zeek -r capture.pcapng LogAscii::use_json=T zeek/pqplanner.zeek

It loads Zeek's ssl-log-ext (client groups in ssl.log) and writes
ssh_offers.log (full SSH key exchange lists). Then:

    python3 -m pqplanner.traffic zeek-out

The report shows, per server, how many clients already offer post-quantum
crypto and how much traffic is still unprotected: the starting point for
deciding which change to simulate first.

Privacy: reads only the log files you point it at; makes no network
connections and writes nothing.
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Iterable, Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path

from pqplanner.classifier import (
    Label,
    classify_ssh_kex,
    classify_tls_connection,
    classify_tls_group,
    is_grease,
    tls_group_name,
    tls_version_name,
)
from pqplanner.zeek import host_port, read_zeek_log

# --- Reading values Zeek writes in two formats -------------------------------


def _codes(value: object) -> list[int]:
    """Zeek vectors of numbers: a JSON list, or '29,23,24' in TSV. GREASE removed."""
    if value is None:
        return []
    items = value if isinstance(value, list) else str(value).split(",")
    codes = []
    for item in items:
        try:
            code = int(item)
        except (TypeError, ValueError):
            continue
        if not is_grease(code):
            codes.append(code)
    return codes


def parse_string_list(value: object) -> list[str]:
    """Zeek vectors of strings: a JSON list, or 'a,b,c' in TSV."""
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [v for v in str(value).split(",") if v]


def _int(value: object) -> int:
    try:
        return int(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0


def _text(record: dict, key: str) -> str:
    value = record.get(key)
    return "" if value is None else str(value)


# --- One connection ------------------------------------------------------------


@dataclass(frozen=True)
class Connection:
    uid: str
    protocol: str  # "tls" or "ssh"
    client: str
    server: str
    port: int
    name: str  # TLS server name (SNI) or SSH server banner
    client_software: str  # SSH client banner; empty for TLS
    version: str  # e.g. "tlsv1.3" or "SSH-2"
    chosen: str  # group / key exchange the server picked
    client_offers: tuple[str, ...] = field(default_factory=tuple)
    client_versions: tuple[str, ...] = field(default_factory=tuple)
    bytes_to_server: int = 0
    bytes_to_client: int = 0

    @property
    def total_bytes(self) -> int:
        return self.bytes_to_server + self.bytes_to_client

    @property
    def offers_known(self) -> bool:
        """True when Zeek recorded what the client offered."""
        return bool(self.client_offers)

    @property
    def offers_pq(self) -> bool:
        return any(_is_pq(self.protocol, name) for name in self.client_offers)

    @property
    def uses_pq(self) -> bool:
        if self.protocol == "tls":
            if not self.chosen or not self.version:
                return False
            return classify_tls_connection(self.version, self.chosen).label == Label.PQ_READY
        return bool(self.chosen) and _is_pq("ssh", self.chosen)

    def to_dict(self) -> dict:
        data = asdict(self)
        data.update(offers_pq=self.offers_pq, uses_pq=self.uses_pq)
        return data


def _is_pq(protocol: str, name: str) -> bool:
    if protocol == "tls":
        return classify_tls_group(name).label == Label.PQ_READY
    result = classify_ssh_kex(name)
    return result is not None and result.label == Label.PQ_READY


# --- Building connections from a Zeek folder ---------------------------------


def _bytes_by_uid(folder: Path) -> dict[str, tuple[int, int]]:
    conn_log = folder / "conn.log"
    if not conn_log.exists():
        return {}
    return {
        _text(r, "uid"): (_int(r.get("orig_bytes")), _int(r.get("resp_bytes")))
        for r in read_zeek_log(conn_log)
    }


def tls_connections(records: Iterable[dict], sizes: dict[str, tuple[int, int]]) -> list[Connection]:
    connections = []
    for r in records:
        uid = _text(r, "uid")
        chosen_code = r.get("server_key_share_group")
        if chosen_code not in (None, ""):
            chosen = tls_group_name(_int(chosen_code))
        else:
            chosen = classify_tls_group(_text(r, "curve")).algorithm if r.get("curve") else ""
        to_server, to_client = sizes.get(uid, (0, 0))
        connections.append(
            Connection(
                uid=uid,
                protocol="tls",
                client=_text(r, "id.orig_h"),
                server=_text(r, "id.resp_h"),
                port=_int(r.get("id.resp_p")),
                name=_text(r, "server_name"),
                client_software="",
                version=_text(r, "version"),
                chosen=chosen,
                client_offers=tuple(tls_group_name(c) for c in _codes(r.get("client_curves"))),
                client_versions=tuple(
                    tls_version_name(c) for c in _codes(r.get("client_supported_versions"))
                ),
                bytes_to_server=to_server,
                bytes_to_client=to_client,
            )
        )
    return connections


def ssh_connections(
    records: Iterable[dict], offers: dict[str, list[str]], sizes: dict[str, tuple[int, int]]
) -> list[Connection]:
    connections = []
    for r in records:
        uid = _text(r, "uid")
        to_server, to_client = sizes.get(uid, (0, 0))
        version = _text(r, "version")
        connections.append(
            Connection(
                uid=uid,
                protocol="ssh",
                client=_text(r, "id.orig_h"),
                server=_text(r, "id.resp_h"),
                port=_int(r.get("id.resp_p")),
                name=_text(r, "server"),
                client_software=_text(r, "client"),
                version=f"SSH-{version}" if version else "",
                chosen=_text(r, "kex_alg"),
                client_offers=tuple(offers.get(uid, [])),
                bytes_to_server=to_server,
                bytes_to_client=to_client,
            )
        )
    return connections


def _ssh_client_offers(folder: Path) -> dict[str, list[str]]:
    path = folder / "ssh_offers.log"
    if not path.exists():
        return {}
    offers: dict[str, list[str]] = {}
    for r in read_zeek_log(path):
        if str(r.get("is_server")).lower() in ("t", "true"):
            continue
        offers[_text(r, "uid")] = parse_string_list(r.get("kex_algorithms"))
    return offers


def load_connections(folder: str | Path) -> list[Connection]:
    """Read ssl.log, ssh.log, ssh_offers.log and conn.log from a Zeek output folder."""
    folder = Path(folder)
    ssl_log, ssh_log = folder / "ssl.log", folder / "ssh.log"
    if not ssl_log.exists() and not ssh_log.exists():
        raise FileNotFoundError(f"No ssl.log or ssh.log found in {folder}")
    sizes = _bytes_by_uid(folder)
    connections: list[Connection] = []
    if ssl_log.exists():
        connections += tls_connections(read_zeek_log(ssl_log), sizes)
    if ssh_log.exists():
        connections += ssh_connections(read_zeek_log(ssh_log), _ssh_client_offers(folder), sizes)
    return connections


# --- Per-server summary ------------------------------------------------------


@dataclass
class ServerSummary:
    protocol: str
    server: str
    port: int
    name: str
    connections: int = 0
    clients: set[str] = field(default_factory=set)
    clients_offering_pq: set[str] = field(default_factory=set)
    clients_offers_unknown: set[str] = field(default_factory=set)
    connections_using_pq: int = 0
    bytes_total: int = 0
    bytes_unprotected: int = 0

    def to_dict(self) -> dict:
        return {
            "protocol": self.protocol,
            "server": self.server,
            "port": self.port,
            "name": self.name,
            "connections": self.connections,
            "clients": len(self.clients),
            "clients_offering_pq": len(self.clients_offering_pq),
            "clients_offers_unknown": len(self.clients_offers_unknown),
            "connections_using_pq": self.connections_using_pq,
            "bytes_total": self.bytes_total,
            "bytes_unprotected": self.bytes_unprotected,
        }


def summarize(connections: Sequence[Connection]) -> list[ServerSummary]:
    """Group connections by server (protocol, address, port, name)."""
    by_server: dict[tuple, ServerSummary] = {}
    for c in connections:
        key = (c.protocol, c.server, c.port, c.name)
        s = by_server.setdefault(key, ServerSummary(c.protocol, c.server, c.port, c.name))
        s.connections += 1
        s.clients.add(c.client)
        s.bytes_total += c.total_bytes
        if c.uses_pq:
            s.connections_using_pq += 1
        else:
            s.bytes_unprotected += c.total_bytes
        if not c.offers_known:
            s.clients_offers_unknown.add(c.client)
        elif c.offers_pq:
            s.clients_offering_pq.add(c.client)
    return sorted(by_server.values(), key=lambda s: (-s.bytes_unprotected, s.name, s.server))


def human_bytes(count: int) -> str:
    value = float(count)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{count} B"


def format_report(connections: Sequence[Connection]) -> str:
    if not connections:
        return "No TLS or SSH connections found."
    summaries = summarize(connections)
    header = ("PROTO", "SERVER", "NAME", "CONNS", "OFFER PQ", "USE PQ", "UNPROTECTED", "TOTAL")
    rows = [header]
    for s in summaries:
        known = len(s.clients) - len(s.clients_offers_unknown)
        offer = f"{len(s.clients_offering_pq)}/{known}" if known else "?"
        rows.append(
            (
                s.protocol.upper(),
                host_port(s.server, s.port),
                s.name if len(s.name) <= 32 else s.name[:31] + "…",
                str(s.connections),
                offer,
                f"{s.connections_using_pq}/{s.connections}",
                human_bytes(s.bytes_unprotected),
                human_bytes(s.bytes_total),
            )
        )
    widths = [max(len(row[i]) for row in rows) for i in range(len(header))]
    lines = ["  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)) for row in rows]
    lines.insert(1, "  ".join("-" * w for w in widths))

    total = sum(c.total_bytes for c in connections)
    protected = sum(c.total_bytes for c in connections if c.uses_pq)
    share = f"{protected / total:.0%}" if total else "n/a"
    lines += [
        "",
        "OFFER PQ = clients that offer a post-quantum group / clients whose offers were recorded.",
        f"{len(connections)} connections; {share} of traffic ({human_bytes(protected)} of "
        f"{human_bytes(total)}) is protected by post-quantum key exchange.",
    ]
    if not any(c.offers_known for c in connections):
        lines.append(
            "Note: no client offers recorded. Run Zeek with zeek/pqplanner.zeek to capture them."
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m pqplanner.traffic",
        description="Show what clients offer, what servers choose, and how much traffic "
        "is protected, from a Zeek output folder.",
    )
    parser.add_argument("folder", help="folder with Zeek logs (ssl.log, ssh.log, conn.log ...)")
    parser.add_argument("--json", action="store_true", help="print per-connection JSON")
    args = parser.parse_args(argv)
    try:
        connections = load_connections(args.folder)
    except FileNotFoundError as error:
        print(error)
        return 1
    if args.json:
        print(json.dumps([c.to_dict() for c in connections], indent=2))
    else:
        print(format_report(connections))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
