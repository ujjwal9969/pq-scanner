"""Active TLS capability scanner: what can each server really do?

Passive capture shows what a server *chose* for the clients that happened to
connect. That depends on the clients. This module asks the server directly,
using OpenSSL, with two handshakes per target:

    1. offering only post-quantum groups (X25519MLKEM768 and friends)
    2. offering only classical groups (X25519, P-256, P-384)

If the first one succeeds, the server is post-quantum capable, whatever the
passive capture showed. Comparing the two later gives "capable, not used".

Safety rules built in:
    * Only targets listed in a file you give it are scanned (the allowlist).
    * Each target gets two ordinary handshakes, with a pause between targets.
    * Nothing is sent after the handshake; no data is read from the server.

Only scan hosts you own or have permission to test.

Usage:
    python3 -m pqplanner.active_tls targets.txt
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import time
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path

from pqplanner.classifier import (
    Classification,
    Label,
    classify_tls_connection,
    classify_tls_group,
)

PQ_GROUPS = "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024"
CLASSICAL_GROUPS = "X25519:P-256:P-384"

# OpenSSL 3.5 is the first release with the NIST ML-KEM groups built in.
MIN_PQ_OPENSSL = (3, 5)

# Where Homebrew and Linux usually put a modern OpenSSL. The macOS built-in
# "openssl" is LibreSSL, which cannot speak post-quantum TLS.
OPENSSL_CANDIDATES = (
    "/opt/homebrew/opt/openssl@4/bin/openssl",
    "/opt/homebrew/opt/openssl@3/bin/openssl",
    "/usr/local/opt/openssl@4/bin/openssl",
    "/usr/local/opt/openssl@3/bin/openssl",
)

Runner = Callable[..., subprocess.CompletedProcess]


# --- Finding a suitable OpenSSL ----------------------------------------------


@dataclass(frozen=True)
class OpenSSL:
    path: str
    version: tuple[int, int, int]

    @property
    def supports_pq(self) -> bool:
        return self.version[:2] >= MIN_PQ_OPENSSL

    def __str__(self) -> str:
        return f"OpenSSL {'.'.join(map(str, self.version))} ({self.path})"


def parse_openssl_version(text: str) -> tuple[int, int, int] | None:
    """'OpenSSL 3.5.1 1 Jul 2025' -> (3, 5, 1). LibreSSL and others -> None."""
    match = re.match(r"\s*OpenSSL (\d+)\.(\d+)\.(\d+)", text)
    if not match:
        return None
    major, minor, patch = (int(part) for part in match.groups())
    return major, minor, patch


def find_openssl(explicit: str | None = None, runner: Runner = subprocess.run) -> OpenSSL | None:
    """Find the newest usable OpenSSL. Checks --openssl, $PQPLANNER_OPENSSL, Homebrew, PATH."""
    candidates: list[str] = []
    for path in (explicit, os.environ.get("PQPLANNER_OPENSSL"), *OPENSSL_CANDIDATES):
        if path:
            candidates.append(path)
    on_path = shutil.which("openssl")
    if on_path:
        candidates.append(on_path)

    best: OpenSSL | None = None
    for path in candidates:
        try:
            out = runner([path, "version"], capture_output=True, text=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            continue
        version = parse_openssl_version(out.stdout)
        if version and (best is None or version > best.version):
            best = OpenSSL(path, version)
        if explicit and path == explicit:
            break  # the user chose this one
    return best


# --- Targets (the allowlist) ---------------------------------------------------

_HOSTNAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_IPV6 = re.compile(r"^[0-9A-Fa-f:.]+$")


@dataclass(frozen=True)
class Target:
    host: str
    port: int = 443

    def __str__(self) -> str:
        return f"[{self.host}]:{self.port}" if ":" in self.host else f"{self.host}:{self.port}"


def parse_target(line: str) -> Target:
    """Parse 'host', 'host:port', '[ipv6]' or '[ipv6]:port'. Raises ValueError if unsafe."""
    text = line.strip()
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            raise ValueError(f"missing ']' in {line!r}")
        host, rest = text[1:end], text[end + 1 :]
        if not _IPV6.match(host):
            raise ValueError(f"not an IPv6 address: {host!r}")
        port_text = rest[1:] if rest.startswith(":") else ""
        if rest and not rest.startswith(":"):
            raise ValueError(f"unexpected text after ']' in {line!r}")
    else:
        host, _, port_text = text.partition(":")
        if not _HOSTNAME.match(host):
            raise ValueError(f"not a valid host name or IPv4 address: {host!r}")

    port = 443
    if port_text:
        if not port_text.isdigit() or not 0 < int(port_text) < 65536:
            raise ValueError(f"bad port in {line!r}")
        port = int(port_text)
    return Target(host, port)


def read_targets(path: str | Path) -> list[Target]:
    """Read the allowlist file: one target per line, '#' starts a comment."""
    targets: list[Target] = []
    for number, raw in enumerate(Path(path).read_text().splitlines(), start=1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        try:
            targets.append(parse_target(line))
        except ValueError as error:
            raise ValueError(f"{path}, line {number}: {error}") from None
    return targets


# --- One handshake -------------------------------------------------------------


@dataclass(frozen=True)
class Handshake:
    ok: bool
    version: str = ""
    group: str = ""
    cipher: str = ""
    error: str = ""


def parse_s_client_output(text: str) -> Handshake:
    """Read what `openssl s_client` printed and pull out version, group and cipher."""
    version = cipher = group = ""

    match = re.search(r"New, (TLSv[\d.]+|SSLv\d), Cipher is (\S+)", text)
    if match:
        version, cipher = match.groups()
    else:
        match = re.search(r"Protocol version:\s*(\S+)", text)
        if match:
            version = match.group(1)
        match = re.search(r"Ciphersuite:\s*(\S+)", text)
        if match:
            cipher = match.group(1)

    # OpenSSL 3.5+ names post-quantum groups on this line.
    match = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", text)
    if match:
        group = match.group(1)
    else:
        # Older form: "Server Temp Key: X25519, 253 bits"
        # or for TLS 1.2: "Server Temp Key: ECDH, prime256v1, 256 bits"
        match = re.search(r"(?:Server|Peer) Temp Key:\s*([^\n]+)", text)
        if match:
            parts = [p.strip() for p in match.group(1).split(",")]
            if parts and parts[0] in ("ECDH", "DH") and len(parts) > 2:
                group = parts[1] if parts[0] == "ECDH" else f"ffdhe{parts[1].split()[0]}"
            elif parts:
                group = parts[0]

    if version:
        return Handshake(ok=True, version=version, group=group, cipher=cipher)
    return Handshake(ok=False, error=_failure_reason(text))


def _failure_reason(text: str) -> str:
    lowered = text.lower()
    if "handshake failure" in lowered or "alert number 40" in lowered:
        return "server refused the offered groups"
    if "protocol version" in lowered or "alert number 70" in lowered:
        return "server refused the TLS version"
    if "connection refused" in lowered:
        return "connection refused"
    if "nodename nor servname" in lowered or "name or service not known" in lowered:
        return "host name not found"
    if "timed out" in lowered:
        return "connection timed out"
    return "handshake did not complete"


def handshake(
    openssl: OpenSSL,
    target: Target,
    groups: str,
    tls13_only: bool = False,
    timeout: float = 10.0,
    runner: Runner = subprocess.run,
) -> Handshake:
    """Run one `openssl s_client` handshake. Sends nothing after the handshake."""
    command = [
        openssl.path,
        "s_client",
        "-connect",
        str(target),
        "-groups",
        groups,
    ]
    if not _IPV6.match(target.host) and not re.match(r"^\d+\.\d+\.\d+\.\d+$", target.host):
        command += ["-servername", target.host]
    if tls13_only:
        command.append("-tls1_3")
    try:
        result = runner(
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return Handshake(ok=False, error="connection timed out")
    except OSError as error:
        return Handshake(ok=False, error=f"could not run OpenSSL: {error}")
    return parse_s_client_output(result.stdout + "\n" + result.stderr)


# --- One target ----------------------------------------------------------------


@dataclass(frozen=True)
class CapabilityResult:
    target: str
    pq_supported: bool | None  # None = not tested (OpenSSL too old)
    pq_group: str
    classical_group: str
    version: str
    label: Label
    reason: str

    def to_dict(self) -> dict:
        data = asdict(self)
        data["label"] = str(self.label)
        return data


def scan_target(
    openssl: OpenSSL,
    target: Target,
    timeout: float = 10.0,
    runner: Runner = subprocess.run,
) -> CapabilityResult:
    """Test one server with a post-quantum-only and a classical-only handshake."""
    pq: Handshake | None = None
    if openssl.supports_pq:
        pq = handshake(openssl, target, PQ_GROUPS, tls13_only=True, timeout=timeout, runner=runner)
    classical = handshake(openssl, target, CLASSICAL_GROUPS, timeout=timeout, runner=runner)

    if pq is not None and pq.ok:
        group = classify_tls_group(pq.group) if pq.group else None
        result = Classification(
            Label.PQ_READY,
            pq.group,
            f"Server accepts {group.algorithm if group else 'a post-quantum group'}",
        )
        if group and group.label != Label.PQ_READY:
            # OpenSSL fell back to something we do not count as PQ: be honest.
            result = Classification(group.label, group.algorithm, group.reason)
    elif classical.ok:
        result = classify_tls_connection(classical.version, classical.group or None)
        if pq is not None:
            result = Classification(
                result.label,
                result.algorithm,
                f"No post-quantum support ({pq.error}); {result.reason}",
            )
        else:
            result = Classification(
                result.label,
                result.algorithm,
                f"PQ not tested (OpenSSL {'.'.join(map(str, openssl.version))} "
                f"is older than 3.5); {result.reason}",
            )
    else:
        reason = classical.error or (pq.error if pq else "unreachable")
        result = Classification(Label.UNKNOWN, "", f"Could not connect: {reason}")

    return CapabilityResult(
        target=str(target),
        pq_supported=None if pq is None else pq.ok,
        pq_group=pq.group if pq and pq.ok else "",
        classical_group=classical.group if classical.ok else "",
        version=pq.version if pq and pq.ok else classical.version,
        label=result.label,
        reason=result.reason,
    )


def scan_targets(
    openssl: OpenSSL,
    targets: Sequence[Target],
    delay: float = 0.5,
    timeout: float = 10.0,
    runner: Runner = subprocess.run,
    sleep: Callable[[float], None] = time.sleep,
) -> list[CapabilityResult]:
    """Scan each target in order, pausing between them so no server is flooded."""
    results = []
    for index, target in enumerate(targets):
        if index:
            sleep(delay)
        results.append(scan_target(openssl, target, timeout=timeout, runner=runner))
    return results


# --- Report and command line -------------------------------------------------


def format_report(results: Sequence[CapabilityResult]) -> str:
    if not results:
        return "No targets scanned."
    header = ("LABEL", "TARGET", "PQ?", "PQ GROUP", "CLASSICAL GROUP", "VERSION")
    rows = [header]
    for r in sorted(results, key=lambda r: (-r.label, r.target)):
        pq = {True: "yes", False: "no", None: "not tested"}[r.pq_supported]
        rows.append(
            (
                str(r.label),
                r.target,
                pq,
                r.pq_group or "-",
                r.classical_group or "-",
                r.version or "?",
            )
        )
    widths = [max(len(row[i]) for row in rows) for i in range(len(header))]
    lines = ["  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)) for row in rows]
    lines.insert(1, "  ".join("-" * w for w in widths))
    capable = sum(1 for r in results if r.pq_supported)
    lines += ["", f"{capable} of {len(results)} servers accept post-quantum key exchange."]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m pqplanner.active_tls",
        description="Test which servers in an allowlist file accept post-quantum TLS.",
    )
    parser.add_argument("targets", help="file with one host[:port] per line (the allowlist)")
    parser.add_argument("--openssl", help="path to an OpenSSL 3.5+ binary")
    parser.add_argument("--delay", type=float, default=0.5, help="seconds between targets")
    parser.add_argument("--timeout", type=float, default=10.0, help="seconds per handshake")
    parser.add_argument("--json", action="store_true", help="print JSON instead of a table")
    args = parser.parse_args(argv)

    try:
        targets = read_targets(args.targets)
    except (OSError, ValueError) as error:
        print(f"Error reading targets: {error}")
        return 1
    if not targets:
        print("The targets file is empty: nothing to scan.")
        return 1

    openssl = find_openssl(args.openssl)
    if openssl is None:
        print("No OpenSSL found. On a Mac: brew install openssl@3")
        return 1
    if not openssl.supports_pq:
        print(f"Warning: {openssl} cannot test post-quantum groups (needs 3.5+).")
        print("On a Mac: brew install openssl@3, or pass --openssl /path/to/openssl\n")

    if not args.json:
        print(f"Using {openssl}. Scanning {len(targets)} target(s) from {args.targets}.")
        print("Only scan hosts you own or have permission to test.\n")

    results = scan_targets(openssl, targets, delay=args.delay, timeout=args.timeout)
    if args.json:
        print(json.dumps([r.to_dict() for r in results], indent=2))
    else:
        print(format_report(results))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
