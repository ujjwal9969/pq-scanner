import json
from pathlib import Path

import pytest

from pqplanner.simulator import (
    _ssh_negotiate,
    format_report,
    load_capabilities,
    main,
    simulate,
    ssh_change,
    ssh_server_offers,
    tls_disable_tls12,
    tls_enable_hybrid,
    tls_require_pq,
)
from pqplanner.traffic import Connection, load_connections

DATA = Path(__file__).parent / "data"


def tls(client="10.0.0.1", offers=("x25519mlkem768", "x25519"), versions=("tlsv1.3", "tlsv1.2"),
        chosen="x25519", version="TLSv13", name="web.example.com", size=1000, uid="U"):  # fmt: skip
    return Connection(uid, "tls", client, "10.9.9.9", 443, name, "", version, chosen,
                      tuple(offers), tuple(versions), size, 0)  # fmt: skip


def ssh(client="10.0.0.1", offers=("mlkem768x25519-sha256", "curve25519-sha256"),
        chosen="curve25519-sha256", size=1000, uid="S"):  # fmt: skip
    return Connection(
        uid, "ssh", client, "10.9.9.8", 22, "SSH-2.0-OpenSSH_8.2", "SSH-2.0-OpenSSH_10.0",
        "SSH-2", chosen, tuple(offers), (), size, 0,
    )  # fmt: skip


@pytest.fixture
def predictions():
    conns = load_connections(DATA / "offers")
    return simulate(conns, ssh_server_kex=ssh_server_offers(DATA / "offers"))


# --- One connection, TLS -------------------------------------------------------


def test_enable_hybrid_protects_client_that_offers_pq():
    assert tls_enable_hybrid(tls()).gains_pq


def test_enable_hybrid_never_breaks_old_client():
    outcome = tls_enable_hybrid(tls(offers=("x25519", "secp256r1")))
    assert not outcome.gains_pq and not outcome.breaks


def test_enable_hybrid_needs_tls13():
    assert not tls_enable_hybrid(tls(versions=("tlsv1.2",))).gains_pq


def test_already_pq_is_left_alone():
    conn = tls(chosen="x25519mlkem768")
    assert not tls_enable_hybrid(conn).gains_pq and not tls_require_pq(conn).breaks


def test_require_pq_breaks_old_client():
    assert tls_require_pq(tls(offers=("x25519",))).breaks


def test_require_pq_assumes_unknown_clients_break():
    assert tls_require_pq(tls(offers=())).breaks


def test_disable_tls12_breaks_tls12_only_client():
    assert tls_disable_tls12(tls(versions=("tlsv1.2",)), server_pq=False).breaks


def test_disable_tls12_can_bring_pq_when_server_supports_it():
    conn = tls(version="TLSv12", chosen="secp256r1")
    assert tls_disable_tls12(conn, server_pq=True).gains_pq
    assert not tls_disable_tls12(conn, server_pq=False).gains_pq


# --- One connection, SSH -------------------------------------------------------


def test_ssh_negotiation_follows_client_order():
    assert _ssh_negotiate(["a", "b"], ["b", "a"]) == "a"
    assert _ssh_negotiate(["a"], ["b"]) is None


def test_ssh_enable_pq_gains_when_client_lists_pq_first():
    assert ssh_change(ssh(), ["curve25519-sha256"], require_pq=False).gains_pq


def test_ssh_enable_pq_no_gain_when_client_prefers_classical():
    # Like my Mac before the config fix: classical listed first.
    conn = ssh(offers=("curve25519-sha256", "mlkem768x25519-sha256"))
    outcome = ssh_change(conn, ["curve25519-sha256"], require_pq=False)
    assert not outcome.gains_pq and not outcome.breaks


def test_ssh_require_pq_breaks_client_without_pq():
    conn = ssh(offers=("curve25519-sha256",))
    assert ssh_change(conn, ["curve25519-sha256"], require_pq=True).breaks


def test_ssh_require_pq_overrides_client_order():
    conn = ssh(offers=("curve25519-sha256", "mlkem768x25519-sha256"))
    assert ssh_change(conn, ["curve25519-sha256"], require_pq=True).gains_pq


# --- Whole network -----------------------------------------------------------------


def test_best_change_is_safe_and_biggest(predictions):
    best = predictions[0]
    assert best.change == "enable-hybrid" and best.name == "classic.example.com"
    assert best.clients_gaining == {"192.168.1.20"} and not best.clients_breaking
    assert best.bytes_protected == 31000


def test_require_pq_shows_who_breaks(predictions):
    p = next(p for p in predictions if p.name == "classic.example.com" and p.change == "require-pq")
    assert p.clients_breaking == {"192.168.1.30"} and p.bytes_broken == 10000


def test_safe_changes_rank_before_breaking_ones(predictions):
    flags = [bool(p.clients_breaking) for p in predictions]
    assert flags == sorted(flags)


def test_servers_already_pq_get_no_changes(predictions):
    assert not any(p.name == "pq.example.com" for p in predictions)


def test_no_op_changes_are_dropped(predictions):
    assert all(p.clients_gaining or p.clients_breaking for p in predictions)


def test_low_confidence_is_flagged(predictions):
    assert any("low confidence" in note for p in predictions for note in p.notes)


def test_capabilities_mark_quick_wins(tmp_path):
    scan = tmp_path / "scan.json"
    scan.write_text(json.dumps([
        {"target": "web.example.com:443", "pq_supported": True},
        {"target": "other.example.com:443", "pq_supported": None},
    ]))  # fmt: skip
    caps = load_capabilities(scan)
    assert caps == {"web.example.com:443": True}
    (p, *_) = simulate([tls()], caps)
    assert p.change == "enable-hybrid" and p.quick_win


def test_report(predictions):
    report = format_report(predictions)
    assert "classic.example.com" in report.splitlines()[2]
    assert "break no observed client" in report


def test_report_when_everything_is_pq():
    assert "Nothing to improve" in format_report([])


def test_cli_json(capsys):
    assert main([str(DATA / "offers"), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data[0]["clients_gaining_pq"] == ["192.168.1.20"]


def test_cli_missing_folder(tmp_path):
    assert main([str(tmp_path)]) == 1


# --- Fixes from the first real run --------------------------------------------------


def test_one_service_behind_several_addresses_is_one_change():
    conns = [
        Connection("A", "tls", "10.0.0.1", "192.0.2.1", 443, "doh.example.com", "", "TLSv13",
                   "x25519", ("x25519mlkem768", "x25519"), ("tlsv1.3",), 1000, 0),
        Connection("B", "tls", "10.0.0.1", "192.0.2.2", 443, "doh.example.com", "", "TLSv13",
                   "x25519", ("x25519mlkem768", "x25519"), ("tlsv1.3",), 2000, 0),
    ]  # fmt: skip
    (p,) = simulate(conns)
    assert p.bytes_protected == 3000
    assert p.addresses == {"192.0.2.1", "192.0.2.2"}
    assert "2 addresses" in p.target


def test_require_pq_hidden_when_it_predicts_the_same_as_enable():
    (p,) = simulate([tls()])
    assert p.change == "enable-hybrid"
    assert p.also_safe == "require-PQ"
    assert "also safe" in p.short_notes()


def test_require_pq_kept_when_it_breaks_someone(predictions):
    changes = {(p.name, p.change) for p in predictions}
    assert ("classic.example.com", "require-pq") in changes


def test_ssh_require_kept_when_it_gains_more_than_enable():
    conn = ssh(offers=("curve25519-sha256", "mlkem768x25519-sha256"))  # classical listed first
    changes = {p.change for p in simulate([conn], ssh_server_kex={"S": ["curve25519-sha256"]})}
    assert changes == {"require-pq"}  # enabling alone gains nothing, so it is dropped


def test_note_column_shows_low_confidence():
    (p,) = simulate([tls()])
    assert "low confidence (1 conn)" in p.short_notes()
