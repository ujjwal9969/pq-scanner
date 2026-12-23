"""What-if simulator: predict what each post-quantum change would do.

Given the connections Zeek saw (what each client offered, what each server
chose, how many bytes), this module asks, for every server:

    "If I made this change, which clients would gain post-quantum protection,
     which would break, and how much traffic would become protected?"

Changes simulated:

    TLS  enable-hybrid   add X25519MLKEM768 and keep classical groups
    TLS  require-pq      accept only post-quantum groups
    TLS  disable-tls12   accept TLS 1.3 only
    SSH  enable-pq       add post-quantum key exchange, keep classical
    SSH  require-pq      accept only post-quantum key exchange

Then every change is ranked: changes that break nobody first, ordered by the
traffic they protect; changes that break someone after, ordered by net benefit.

Optional: results from the active scanner (`active_tls --json`) tell the
simulator which servers already support post-quantum, so their change is a
"quick win" (a preference setting, not new software).

Assumptions, stated so they can be checked (and measured in the lab):
    * The traffic seen is representative. A client that never appeared in the
      capture cannot be predicted; every prediction reports how many
      connections it rests on.
    * A TLS client that offers a PQ group and TLS 1.3 negotiates PQ once the
      server enables it (true for the hybrid groups clients send key shares for).
    * SSH picks the first algorithm on the client's list that the server
      supports (RFC 4253, section 7.1).

Usage:
    python3 -m pqplanner.simulator zeek-out
    python3 -m pqplanner.simulator zeek-out --capabilities scan.json
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from pqplanner.classifier import Label, classify_ssh_kex
from pqplanner.traffic import Connection, human_bytes, load_connections, parse_string_list
from pqplanner.zeek import host_port, read_zeek_log

PQ_SSH_KEX = ("mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com")


# --- What one change does to one connection ----------------------------------


@dataclass(frozen=True)
class Outcome:
    """Predicted effect of a change on one connection."""

    gains_pq: bool = False  # was classical, becomes post-quantum
    breaks: bool = False  # would no longer connect
    reason: str = ""


def _supports_tls13(c: Connection) -> bool:
    if c.client_versions:
        return "tlsv1.3" in c.client_versions
    return c.version.lower().replace("v", "") in ("tls1.3", "tls13")


def _ssh_pq(name: str) -> bool:
    result = classify_ssh_kex(name)
    return result is not None and result.label == Label.PQ_READY


def _ssh_negotiate(client: Sequence[str], server: Iterable[str]) -> str | None:
    """RFC 4253: the first client algorithm the server also supports wins."""
    supported = set(server)
    return next((alg for alg in client if alg in supported), None)


def tls_enable_hybrid(c: Connection) -> Outcome:
    if c.uses_pq:
        return Outcome(reason="already post-quantum")
    if not c.offers_known:
        return Outcome(reason="client offers not recorded")
    if c.offers_pq and _supports_tls13(c):
        return Outcome(gains_pq=True, reason="client offers a PQ group")
    return Outcome(reason="client does not offer PQ; keeps classical (no break)")


def tls_require_pq(c: Connection) -> Outcome:
    if c.uses_pq:
        return Outcome(reason="already post-quantum")
    if not c.offers_known:
        return Outcome(breaks=True, reason="client offers not recorded: assumed to break")
    if c.offers_pq and _supports_tls13(c):
        return Outcome(gains_pq=True, reason="client offers a PQ group")
    return Outcome(breaks=True, reason="client offers no PQ group")


def tls_disable_tls12(c: Connection, server_pq: bool) -> Outcome:
    if not _supports_tls13(c):
        return Outcome(breaks=True, reason="client supports only TLS 1.2 or lower")
    if not c.uses_pq and server_pq and c.offers_pq:
        return Outcome(gains_pq=True, reason="moves to TLS 1.3 with a PQ group")
    return Outcome(reason="supports TLS 1.3")


def ssh_change(c: Connection, server_kex: Sequence[str], require_pq: bool) -> Outcome:
    if c.uses_pq:
        return Outcome(reason="already post-quantum")
    if not c.offers_known:
        if require_pq:
            return Outcome(breaks=True, reason="client offers not recorded: assumed to break")
        return Outcome(reason="client offers not recorded")
    if require_pq:
        new_server = PQ_SSH_KEX
    else:
        new_server = tuple(server_kex or (c.chosen,)) + PQ_SSH_KEX
    chosen = _ssh_negotiate(c.client_offers, new_server)
    if chosen is None:
        return Outcome(breaks=True, reason="no common key exchange")
    if _ssh_pq(chosen):
        return Outcome(gains_pq=True, reason=f"would negotiate {chosen}")
    return Outcome(reason=f"client still prefers {chosen}")


# --- A change to one server ----------------------------------------------------


@dataclass
class Prediction:
    change: str  # e.g. "enable-hybrid"
    protocol: str
    server: str
    port: int
    name: str
    connections: int = 0
    clients_gaining: set[str] = field(default_factory=set)
    clients_breaking: set[str] = field(default_factory=set)
    bytes_protected: int = 0
    bytes_broken: int = 0
    quick_win: bool = False
    notes: list[str] = field(default_factory=list)
    addresses: set[str] = field(default_factory=set)
    also_safe: str = ""  # a stricter change that predicts the same result

    @property
    def target(self) -> str:
        if self.name and len(self.addresses) > 1:
            return f"{self.name} ({len(self.addresses)} addresses, port {self.port})"
        where = host_port(self.server, self.port)
        return f"{self.name} ({where})" if self.name else where

    @property
    def low_confidence(self) -> bool:
        return self.connections < 5

    def short_notes(self) -> str:
        """What the NOTE column shows."""
        parts = []
        if self.quick_win:
            parts.append("quick win")
        if self.low_confidence:
            parts.append(f"low confidence ({self.connections} conn)")
        if self.also_safe:
            parts.append(f"{self.also_safe} also safe for clients seen")
        return "; ".join(parts)

    @property
    def is_noop(self) -> bool:
        return not self.clients_gaining and not self.clients_breaking

    @property
    def rank_key(self) -> tuple:
        # Changes that break nobody first, by protection; then by net benefit.
        if not self.clients_breaking:
            return (0, -self.bytes_protected, -len(self.clients_gaining))
        return (1, -(self.bytes_protected - self.bytes_broken), len(self.clients_breaking))

    def describe(self) -> str:
        labels = {
            "enable-hybrid": "Enable hybrid PQ (X25519MLKEM768)",
            "require-pq": "Require post-quantum only",
            "disable-tls12": "Turn off TLS 1.2",
            "enable-pq": "Enable PQ key exchange (mlkem768x25519-sha256)",
        }
        return labels.get(self.change, self.change)

    def to_dict(self) -> dict:
        return {
            "change": self.change,
            "description": self.describe(),
            "protocol": self.protocol,
            "server": self.server,
            "port": self.port,
            "name": self.name,
            "connections_observed": self.connections,
            "clients_gaining_pq": sorted(self.clients_gaining),
            "clients_breaking": sorted(self.clients_breaking),
            "bytes_protected": self.bytes_protected,
            "bytes_broken": self.bytes_broken,
            "addresses": sorted(self.addresses),
            "quick_win": self.quick_win,
            "also_safe": self.also_safe,
            "notes": self.notes,
        }


def _apply(prediction: Prediction, conns: Sequence[Connection], outcome_for) -> Prediction:
    for c in conns:
        prediction.connections += 1
        prediction.addresses.add(c.server)
        outcome = outcome_for(c)
        if outcome.gains_pq:
            prediction.clients_gaining.add(c.client)
            prediction.bytes_protected += c.total_bytes
        if outcome.breaks:
            prediction.clients_breaking.add(c.client)
            prediction.bytes_broken += c.total_bytes
    return prediction


def simulate_server(
    conns: Sequence[Connection],
    server_ssh_kex: Sequence[str] = (),
    pq_capable: bool | None = None,
) -> list[Prediction]:
    """All candidate changes for one server (all `conns` share protocol, server, port, name)."""
    first = conns[0]
    key = (first.protocol, first.server, first.port, first.name)

    def new(change: str) -> Prediction:
        return Prediction(change, *key)

    predictions: list[Prediction] = []
    if first.protocol == "tls":
        server_pq = bool(pq_capable) or any(c.uses_pq for c in conns)
        enable = _apply(new("enable-hybrid"), conns, tls_enable_hybrid)
        if server_pq and not enable.is_noop:
            enable.quick_win = True
            enable.notes.append(
                "server already supports PQ: change its group preference, no upgrade needed"
            )
        predictions.append(enable)
        predictions.append(_apply(new("require-pq"), conns, tls_require_pq))
        predictions.append(
            _apply(new("disable-tls12"), conns, lambda c: tls_disable_tls12(c, server_pq))
        )
    else:
        predictions.append(
            _apply(new("enable-pq"), conns, lambda c: ssh_change(c, server_ssh_kex, False))
        )
        predictions.append(
            _apply(new("require-pq"), conns, lambda c: ssh_change(c, server_ssh_kex, True))
        )

    for p in predictions:
        if p.low_confidence:
            p.notes.append(f"based on only {p.connections} connection(s): low confidence")
        if p.change == "enable-hybrid" and p.clients_gaining:
            p.notes.append("watch for middleboxes that fail on large ClientHellos")
    return _drop_redundant(predictions)


def _drop_redundant(predictions: list[Prediction]) -> list[Prediction]:
    """If "require PQ" predicts exactly what the gentler "enable" change does, keep
    only the gentler one: "require PQ" would also break clients that were not seen."""
    by_change = {p.change: p for p in predictions}
    gentle = by_change.get("enable-hybrid") or by_change.get("enable-pq")
    strict = by_change.get("require-pq")
    if (
        gentle
        and strict
        and not strict.clients_breaking
        and strict.clients_gaining == gentle.clients_gaining
        and strict.bytes_protected == gentle.bytes_protected
    ):
        gentle.also_safe = "require-PQ"
        gentle.notes.append(
            "requiring PQ would give the same result for the clients seen, "
            "but could break clients that were not captured"
        )
        predictions = [p for p in predictions if p is not strict]
    return [p for p in predictions if not p.is_noop]


# --- Whole network ---------------------------------------------------------------


def load_capabilities(path: str | Path) -> dict[str, bool]:
    """Read `active_tls --json` output: target 'host:port' -> accepts PQ?"""
    data = json.loads(Path(path).read_text())
    return {
        item["target"]: item["pq_supported"]
        for item in data
        if item.get("pq_supported") is not None
    }


def _capability_for(conn: Connection, capabilities: dict[str, bool]) -> bool | None:
    for host in (conn.name, conn.server):
        if host:
            value = capabilities.get(host_port(host, conn.port))
            if value is not None:
                return value
    return None


def ssh_server_offers(folder: str | Path) -> dict[str, list[str]]:
    """From ssh_offers.log: connection uid -> the server's key exchange list."""
    path = Path(folder) / "ssh_offers.log"
    if not path.exists():
        return {}
    return {
        str(r.get("uid")): parse_string_list(r.get("kex_algorithms"))
        for r in read_zeek_log(path)
        if str(r.get("is_server")).lower() in ("t", "true")
    }


def simulate(
    connections: Sequence[Connection],
    capabilities: dict[str, bool] | None = None,
    ssh_server_kex: dict[str, list[str]] | None = None,
) -> list[Prediction]:
    """Simulate every candidate change on every server and rank them."""
    capabilities = capabilities or {}
    ssh_server_kex = ssh_server_kex or {}
    groups: dict[tuple, list[Connection]] = {}
    for c in connections:
        if c.protocol == "tls" and c.name:
            # One TLS service (by name) may sit behind several addresses; an
            # engineer changes its setting once, so it is one change.
            key = ("tls", c.name.lower(), c.port)
        else:
            key = (c.protocol, c.server, c.port, c.name)
        groups.setdefault(key, []).append(c)

    predictions: list[Prediction] = []
    for conns in groups.values():
        if all(c.uses_pq for c in conns):
            continue  # nothing to gain
        server_kex: list[str] = []
        for c in conns:
            server_kex = ssh_server_kex.get(c.uid, server_kex)
        predictions += simulate_server(conns, server_kex, _capability_for(conns[0], capabilities))
    return sorted(predictions, key=lambda p: p.rank_key)


# --- Report and command line -------------------------------------------------


def format_report(predictions: Sequence[Prediction], top: int = 20) -> str:
    if not predictions:
        return "Nothing to improve: every observed connection already uses post-quantum crypto."
    header = ("#", "CHANGE", "TARGET", "PROTECTS", "GAIN", "BREAKS", "NOTE")
    rows = [header]
    for i, p in enumerate(predictions[:top], start=1):
        breaks = (
            "0"
            if not p.clients_breaking
            else (f"{len(p.clients_breaking)} ({human_bytes(p.bytes_broken)})")
        )
        note = p.short_notes()
        rows.append(
            (
                str(i),
                f"{p.protocol.upper()} {p.describe()}",
                p.target if len(p.target) <= 48 else p.target[:47] + "…",
                human_bytes(p.bytes_protected),
                str(len(p.clients_gaining)),
                breaks,
                note,
            )
        )
    widths = [max(len(row[i]) for row in rows) for i in range(len(header))]
    lines = ["  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)) for row in rows]
    lines.insert(1, "  ".join("-" * w for w in widths))
    safe = sum(1 for p in predictions if not p.clients_breaking)
    lines += [
        "",
        "PROTECTS = traffic that would move to post-quantum key exchange; "
        "GAIN = clients that would gain it.",
        f"{len(predictions)} candidate changes; {safe} break no observed client.",
        "Predictions rest on the traffic captured: clients not seen cannot be predicted.",
    ]
    if len(predictions) > top:
        lines.append(f"Showing the top {top}. Use --top to see more, or --json for details.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m pqplanner.simulator",
        description="Predict and rank post-quantum changes from a Zeek output folder.",
    )
    parser.add_argument("folder", help="folder with Zeek logs (run Zeek with zeek/pqplanner.zeek)")
    parser.add_argument("--capabilities", help="JSON from: python3 -m pqplanner.active_tls --json")
    parser.add_argument("--top", type=int, default=20, help="how many changes to show")
    parser.add_argument("--json", action="store_true", help="print all predictions as JSON")
    args = parser.parse_args(argv)

    try:
        connections = load_connections(args.folder)
    except FileNotFoundError as error:
        print(error)
        return 1
    capabilities = {}
    if args.capabilities:
        try:
            capabilities = load_capabilities(args.capabilities)
        except (OSError, ValueError, KeyError) as error:
            print(f"Could not read capabilities: {error}")
            return 1

    predictions = simulate(connections, capabilities, ssh_server_offers(args.folder))
    if args.json:
        print(json.dumps([p.to_dict() for p in predictions], indent=2))
    else:
        print(format_report(predictions, top=args.top))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
