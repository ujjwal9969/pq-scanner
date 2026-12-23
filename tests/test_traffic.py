from pathlib import Path

import pytest

from pqplanner.classifier import is_grease, tls_group_name, tls_version_name
from pqplanner.traffic import (
    Connection,
    format_report,
    human_bytes,
    load_connections,
    main,
    summarize,
    tls_connections,
)

DATA = Path(__file__).parent / "data"


@pytest.fixture
def connections():
    return {c.uid: c for c in load_connections(DATA / "offers")}


# --- Small helpers -----------------------------------------------------------------


def test_grease_values_are_recognized():
    assert is_grease(0x0A0A) and is_grease(0xFAFA)
    assert not is_grease(0x11EC) and not is_grease(29)


def test_code_names():
    assert tls_group_name(4588) == "x25519mlkem768"
    assert tls_group_name(0x9999) == "0x9999"
    assert tls_version_name(772) == "tlsv1.3"


def test_human_bytes():
    assert human_bytes(900) == "900 B"
    assert human_bytes(2048) == "2.0 KB"


# --- Building connections ------------------------------------------------------


def test_client_offers_are_named_and_grease_removed(connections):
    t1 = connections["T1"]
    assert t1.client_offers == ("x25519mlkem768", "x25519", "secp256r1", "secp384r1")
    assert t1.client_versions == ("tlsv1.3", "tlsv1.2")


def test_bytes_come_from_conn_log(connections):
    assert connections["T1"].bytes_to_server == 2000
    assert connections["T1"].total_bytes == 52000


def test_pq_server_and_pq_client(connections):
    assert connections["T1"].offers_pq and connections["T1"].uses_pq


def test_pq_client_but_classical_server(connections):
    # The simulator's key case: enabling PQ on this server would protect this client.
    t2 = connections["T2"]
    assert t2.offers_pq and not t2.uses_pq


def test_old_client_offers_no_pq(connections):
    # The other key case: requiring PQ on this server would break this client.
    t3 = connections["T3"]
    assert t3.offers_known and not t3.offers_pq


def test_tls12_never_uses_pq(connections):
    assert not connections["T4"].uses_pq


def test_ssh_offers_come_from_ssh_offers_log(connections):
    s2 = connections["S2"]
    assert "mlkem768x25519-sha256" in s2.client_offers
    assert s2.offers_pq and not s2.uses_pq  # client ready, server chose classical


def test_server_side_ssh_offers_are_not_client_offers(connections):
    assert connections["S1"].client_offers[0] == "mlkem768x25519-sha256"
    assert connections["S1"].client_software == "SSH-2.0-OpenSSH_10.0"


def test_tsv_vectors_are_parsed():
    record = {"uid": "X", "version": "TLSv13", "client_curves": "2570,4588,29"}
    (conn,) = tls_connections([record], {})
    assert conn.client_offers == ("x25519mlkem768", "x25519")


def test_old_logs_without_offers_still_load():
    conns = load_connections(DATA / "tsv")
    assert conns and not any(c.offers_known for c in conns)


def test_missing_folder(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_connections(tmp_path)
    assert main([str(tmp_path)]) == 1


# --- Summary and report --------------------------------------------------------


def test_summary_groups_clients_per_server(connections):
    classic = next(
        s for s in summarize(list(connections.values())) if s.name == "classic.example.com"
    )
    assert classic.connections == 2
    assert len(classic.clients) == 2
    assert len(classic.clients_offering_pq) == 1
    assert classic.bytes_unprotected == 41000


def test_summary_sorted_by_unprotected_traffic(connections):
    summaries = summarize(list(connections.values()))
    unprotected = [s.bytes_unprotected for s in summaries]
    assert unprotected == sorted(unprotected, reverse=True)


def test_report_shows_protected_share(connections):
    report = format_report(list(connections.values()))
    assert "57% of traffic" in report
    assert "classic.example.com" in report.splitlines()[2]


def test_report_hints_when_offers_missing():
    assert "zeek/pqplanner.zeek" in format_report(load_connections(DATA / "tsv"))


def test_connection_to_dict_has_flags():
    c = Connection(
        "U", "tls", "10.0.0.1", "10.0.0.2", 443, "x", "", "TLSv13", "x25519", ("x25519",)
    )
    assert c.to_dict()["offers_pq"] is False


def test_cli_json(capsys):
    assert main([str(DATA / "offers"), "--json"]) == 0
    assert '"uses_pq": true' in capsys.readouterr().out
