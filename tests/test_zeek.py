from collections import Counter
from pathlib import Path

import pytest

from pqplanner.classifier import Label
from pqplanner.zeek import (
    format_report,
    host_port,
    main,
    read_zeek_log,
    scan_log_dir,
    ssh_finding,
    tls_finding,
)

DATA = Path(__file__).parent / "data"


def by_name(findings):
    return {f.name: (f, count) for f, count in findings.items()}


# --- Reading both log formats --------------------------------------------------


def test_reads_tsv_and_turns_dash_into_none():
    records = list(read_zeek_log(DATA / "tsv" / "ssl.log"))
    assert len(records) == 7
    assert records[0]["curve"] == "X25519MLKEM768"
    assert records[4]["curve"] is None  # "-" in the log


def test_reads_json():
    records = list(read_zeek_log(DATA / "json" / "ssl.log"))
    assert len(records) == 4
    assert records[0]["id.resp_p"] == 443


def test_tsv_and_json_give_same_labels():
    tsv = scan_log_dir(DATA / "tsv")
    json_ = scan_log_dir(DATA / "json")
    for finding in json_:
        assert finding in tsv


# --- TLS -------------------------------------------------------------------------


def test_tls_findings_from_tsv():
    found = by_name(scan_log_dir(DATA / "tsv"))
    assert found["pq.example.com"][0].label == Label.PQ_READY
    assert found["pq.example.com"][1] == 2  # two identical connections, counted once
    assert found["legacy.example.com"][0].label == Label.VULNERABLE  # TLS 1.2
    assert found["old.example.com"][0].label == Label.CRITICAL  # TLS 1.0


def test_zeek_unknown_group_code_is_resolved():
    finding = tls_finding({"version": "TLSv13", "curve": "unknown-4588"})
    assert finding.label == Label.PQ_READY
    assert finding.key_exchange == "x25519mlkem768"


def test_resumed_session_explains_missing_group():
    finding = tls_finding({"version": "TLSv13", "curve": None, "resumed": "T"})
    assert finding.label == Label.UNKNOWN
    assert "Resumed" in finding.reason


def test_tls_without_version_is_unknown():
    assert tls_finding({}).label == Label.UNKNOWN


# --- SSH -------------------------------------------------------------------------


def test_ssh_pq_kex_is_ready():
    record = {"kex_alg": "mlkem768x25519-sha256", "host_key_alg": "ssh-ed25519"}
    assert ssh_finding(record).label == Label.PQ_READY


def test_ssh_vulnerable_host_key_does_not_lower_pq_kex():
    # Signatures migrate after key exchange, so ed25519 alone keeps PQ_READY.
    record = {"kex_alg": "mlkem768x25519-sha256", "host_key_alg": "ssh-ed25519"}
    assert ssh_finding(record).label == Label.PQ_READY


def test_ssh_critical_host_key_raises_label():
    record = {"kex_alg": "diffie-hellman-group14-sha256", "host_key_alg": "ssh-rsa"}
    assert ssh_finding(record).label == Label.CRITICAL


def test_ssh_missing_kex_is_unknown():
    assert ssh_finding({"host_key_alg": "ssh-ed25519"}).label == Label.UNKNOWN


def test_ssh_version_is_readable():
    assert ssh_finding({"version": "2", "kex_alg": "curve25519-sha256"}).version == "SSH-2"


# --- Report and command line ---------------------------------------------------


def test_report_puts_most_urgent_first():
    report = format_report(scan_log_dir(DATA / "tsv"))
    lines = report.splitlines()
    assert lines[2].startswith("CRITICAL")
    assert "9 results from 10 connections" in report


def test_empty_report():
    assert "No TLS or SSH" in format_report({})


def test_missing_folder_gives_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        scan_log_dir(tmp_path)
    assert main([str(tmp_path)]) == 1


def test_cli_json(capsys):
    assert main([str(DATA / "json"), "--json"]) == 0
    out = capsys.readouterr().out
    assert '"label": "PQ_READY"' in out


# --- Address formatting ----------------------------------------------------------


def test_ipv4_address_and_port():
    assert host_port("140.82.112.26", 443) == "140.82.112.26:443"


def test_ipv6_address_gets_brackets():
    assert host_port("2001:4860:4843:400::", 443) == "[2001:4860:4843:400::]:443"


def test_report_shows_ipv6_in_brackets():
    finding = tls_finding(
        {"id.resp_h": "2001:db8::1", "id.resp_p": "443", "version": "TLSv13", "curve": "x25519"}
    )
    assert "[2001:db8::1]:443" in format_report(Counter({finding: 1}))


# --- Explaining missing details ------------------------------------------------


def test_mid_connection_capture_is_explained():
    finding = tls_finding({"ssl_history": None})
    assert "mid-connection" in finding.reason


def test_server_that_never_answered_is_explained():
    finding = tls_finding({"ssl_history": "C"})
    assert "never answered" in finding.reason


def test_incomplete_handshake_is_explained():
    finding = tls_finding({"version": "TLSv13", "curve": None, "established": "F"})
    assert finding.label == Label.UNKNOWN
    assert finding.reason == "Handshake did not complete"


def test_incomplete_handshake_from_json_bool():
    finding = tls_finding({"version": "TLSv13", "established": False})
    assert finding.reason == "Handshake did not complete"
