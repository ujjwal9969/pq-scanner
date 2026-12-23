import shutil
import socket
import subprocess
import time

import pytest

from pqplanner.active_tls import (
    CLASSICAL_GROUPS,
    PQ_GROUPS,
    OpenSSL,
    Target,
    find_openssl,
    format_report,
    handshake,
    main,
    parse_openssl_version,
    parse_s_client_output,
    parse_target,
    read_targets,
    scan_target,
    scan_targets,
)
from pqplanner.classifier import Label

NEW_OPENSSL = OpenSSL("/fake/openssl", (3, 5, 1))
OLD_OPENSSL = OpenSSL("/fake/openssl", (3, 0, 13))

# Real output shapes from `openssl s_client`
TLS13_PQ = """CONNECTED(00000003)
Negotiated TLS1.3 group: X25519MLKEM768
---
New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256
"""
TLS13_X25519 = """Server Temp Key: X25519, 253 bits
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
"""
TLS12_P256 = """Server Temp Key: ECDH, prime256v1, 256 bits
---
New, TLSv1.2, Cipher is ECDHE-ECDSA-AES256-GCM-SHA384
"""
FAILED = """error:0A000410:SSL routines:sslv3 alert handshake failure:SSL alert number 40
New, (NONE), Cipher is (NONE)
"""
REFUSED = "BIO_connect:Connection refused\nconnect:errno=111\n"


class FakeRunner:
    """Pretends to be subprocess.run: answers by which groups were offered."""

    def __init__(self, pq_output, classical_output):
        self.pq_output = pq_output
        self.classical_output = classical_output
        self.commands = []

    def __call__(self, command, **kwargs):
        self.commands.append(command)
        groups = command[command.index("-groups") + 1]
        out = self.pq_output if groups == PQ_GROUPS else self.classical_output
        return subprocess.CompletedProcess(command, 0, stdout=out, stderr="")


# --- Parsing OpenSSL output ----------------------------------------------------


def test_parse_pq_handshake():
    h = parse_s_client_output(TLS13_PQ)
    assert h.ok and h.version == "TLSv1.3" and h.group == "X25519MLKEM768"


def test_parse_classical_tls13():
    h = parse_s_client_output(TLS13_X25519)
    assert h.ok and h.group == "X25519" and h.cipher == "TLS_AES_256_GCM_SHA384"


def test_parse_tls12_ecdh_group():
    h = parse_s_client_output(TLS12_P256)
    assert h.version == "TLSv1.2" and h.group == "prime256v1"


def test_parse_brief_format():
    h = parse_s_client_output("Protocol version: TLSv1.3\nCiphersuite: TLS_AES_128_GCM_SHA256\n")
    assert h.ok and h.version == "TLSv1.3"


def test_parse_failure_reasons():
    assert parse_s_client_output(FAILED).error == "server refused the offered groups"
    assert parse_s_client_output(REFUSED).error == "connection refused"
    assert not parse_s_client_output("").ok


# --- Finding OpenSSL -------------------------------------------------------------


def test_openssl_version_parsing():
    assert parse_openssl_version("OpenSSL 3.5.1 1 Jul 2025 (Library: ...)") == (3, 5, 1)
    assert parse_openssl_version("LibreSSL 3.3.6") is None  # macOS built-in


def test_find_openssl_prefers_newest(monkeypatch):
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/openssl")
    versions = {
        "/opt/homebrew/opt/openssl@3/bin/openssl": "OpenSSL 3.6.0 1 Oct 2026",
        "/usr/bin/openssl": "LibreSSL 3.3.6",
    }

    def runner(command, **kwargs):
        if command[0] not in versions:
            raise OSError("not found")
        return subprocess.CompletedProcess(command, 0, stdout=versions[command[0]], stderr="")

    found = find_openssl(runner=runner)
    assert found.path == "/opt/homebrew/opt/openssl@3/bin/openssl"
    assert found.supports_pq


def test_old_openssl_cannot_test_pq():
    assert not OLD_OPENSSL.supports_pq


# --- Targets (allowlist) -------------------------------------------------------


@pytest.mark.parametrize(
    ("line", "host", "port"),
    [
        ("example.com", "example.com", 443),
        ("example.com:8443", "example.com", 8443),
        ("192.0.2.10", "192.0.2.10", 443),
        ("[2001:db8::1]", "2001:db8::1", 443),
        ("[2001:db8::1]:8443", "2001:db8::1", 8443),
    ],
)
def test_parse_target(line, host, port):
    assert parse_target(line) == Target(host, port)


@pytest.mark.parametrize(
    "line",
    ["-oProxyCommand=evil", "exa mple.com", "example.com:99999", "[2001:db8::1", "host:abc"],
)
def test_unsafe_or_broken_targets_are_rejected(line):
    with pytest.raises(ValueError):
        parse_target(line)


def test_read_targets_skips_comments(tmp_path):
    f = tmp_path / "targets.txt"
    f.write_text("# my lab\nexample.com\n\n203.0.113.5:8443  # test box\n")
    assert read_targets(f) == [Target("example.com"), Target("203.0.113.5", 8443)]


def test_read_targets_reports_line_number(tmp_path):
    f = tmp_path / "targets.txt"
    f.write_text("example.com\n-bad\n")
    with pytest.raises(ValueError, match="line 2"):
        read_targets(f)


# --- Scanning one target -------------------------------------------------------


def test_pq_capable_server():
    r = scan_target(
        NEW_OPENSSL, Target("pq.example.com"), runner=FakeRunner(TLS13_PQ, TLS13_X25519)
    )
    assert r.pq_supported and r.label == Label.PQ_READY and r.pq_group == "X25519MLKEM768"


def test_classical_only_server():
    r = scan_target(NEW_OPENSSL, Target("old.example.com"), runner=FakeRunner(FAILED, TLS13_X25519))
    assert r.pq_supported is False and r.label == Label.VULNERABLE
    assert "No post-quantum support" in r.reason


def test_tls12_only_server():
    r = scan_target(
        NEW_OPENSSL, Target("legacy.example.com"), runner=FakeRunner(FAILED, TLS12_P256)
    )
    assert r.label == Label.VULNERABLE and r.version == "TLSv1.2"


def test_unreachable_server():
    r = scan_target(NEW_OPENSSL, Target("gone.example.com"), runner=FakeRunner(REFUSED, REFUSED))
    assert r.label == Label.UNKNOWN and "connection refused" in r.reason


def test_old_openssl_skips_pq_test():
    runner = FakeRunner(TLS13_PQ, TLS13_X25519)
    r = scan_target(OLD_OPENSSL, Target("example.com"), runner=runner)
    assert r.pq_supported is None and "not tested" in r.reason
    assert len(runner.commands) == 1  # only the classical handshake ran


def test_handshake_sends_sni_for_names_not_ips():
    runner = FakeRunner(TLS13_PQ, TLS13_X25519)
    handshake(NEW_OPENSSL, Target("example.com"), CLASSICAL_GROUPS, runner=runner)
    handshake(NEW_OPENSSL, Target("192.0.2.1"), CLASSICAL_GROUPS, runner=runner)
    assert "-servername" in runner.commands[0]
    assert "-servername" not in runner.commands[1]


def test_timeout_is_reported():
    def runner(command, **kwargs):
        raise subprocess.TimeoutExpired(command, kwargs.get("timeout"))

    h = handshake(NEW_OPENSSL, Target("slow.example.com"), PQ_GROUPS, runner=runner)
    assert not h.ok and h.error == "connection timed out"


def test_scan_targets_pauses_between_targets():
    pauses = []
    scan_targets(
        NEW_OPENSSL,
        [Target("a.example.com"), Target("b.example.com"), Target("c.example.com")],
        delay=0.5,
        runner=FakeRunner(TLS13_PQ, TLS13_X25519),
        sleep=pauses.append,
    )
    assert pauses == [0.5, 0.5]


def test_report_summary():
    results = [
        scan_target(
            NEW_OPENSSL, Target("pq.example.com"), runner=FakeRunner(TLS13_PQ, TLS13_X25519)
        ),
        scan_target(
            NEW_OPENSSL, Target("old.example.com"), runner=FakeRunner(FAILED, TLS13_X25519)
        ),
    ]
    report = format_report(results)
    assert "1 of 2 servers accept post-quantum" in report
    assert report.splitlines()[2].startswith("VULNERABLE")


def test_cli_rejects_empty_targets(tmp_path, capsys):
    f = tmp_path / "targets.txt"
    f.write_text("# nothing yet\n")
    assert main([str(f)]) == 1
    assert "empty" in capsys.readouterr().out


# --- Real handshake against a local test server -------------------------------


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def local_tls_server(tmp_path):
    """A throwaway OpenSSL server on this machine that only speaks classical groups."""
    openssl = find_openssl()
    if openssl is None:
        pytest.skip("OpenSSL not installed")
    key, cert = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(
        [openssl.path, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-keyout", str(key), "-out", str(cert), "-days", "1", "-nodes", "-subj", "/CN=localhost"],
        check=True, capture_output=True,
    )  # fmt: skip
    port = _free_port()
    server = subprocess.Popen(
        [openssl.path, "s_server", "-accept", str(port), "-cert", str(cert), "-key", str(key),
         "-groups", "X25519", "-www", "-quiet"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )  # fmt: skip
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.1).close()
            break
        except OSError:
            time.sleep(0.1)
    yield openssl, Target("127.0.0.1", port)
    server.terminate()
    server.wait()


def test_real_handshake_with_local_classical_server(local_tls_server):
    openssl, target = local_tls_server
    r = scan_target(openssl, target, timeout=5)
    assert r.classical_group.lower() == "x25519"
    assert r.label == Label.VULNERABLE
    if openssl.supports_pq:
        assert r.pq_supported is False  # this server was started without PQ groups
