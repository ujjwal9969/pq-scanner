import pytest

from pqplanner.classifier import (
    Label,
    classify_ssh_host_key,
    classify_ssh_kex,
    classify_ssh_kex_list,
    classify_tls_connection,
    classify_tls_group,
    classify_tls_version,
    worst,
)

# --- TLS groups ------------------------------------------------------------


@pytest.mark.parametrize(
    ("group", "expected"),
    [
        ("X25519MLKEM768", Label.PQ_READY),  # what you saw in Wireshark
        ("x25519mlkem768", Label.PQ_READY),
        ("SecP256r1MLKEM768", Label.PQ_READY),
        ("x25519", Label.VULNERABLE),
        ("secp256r1", Label.VULNERABLE),
        ("prime256v1", Label.VULNERABLE),  # OpenSSL's name for P-256
        ("ffdhe2048", Label.VULNERABLE),
        ("made-up-group", Label.UNKNOWN),
    ],
)
def test_tls_group_by_name(group, expected):
    assert classify_tls_group(group).label == expected


@pytest.mark.parametrize(
    ("code", "expected"),
    [
        ("0x11ec", Label.PQ_READY),  # Wireshark shows X25519MLKEM768 (0x11ec)
        (0x11EC, Label.PQ_READY),
        ("4588", Label.PQ_READY),  # same code in decimal
        ("0x001d", Label.VULNERABLE),  # x25519
        ("0x9999", Label.UNKNOWN),
    ],
)
def test_tls_group_by_code(code, expected):
    assert classify_tls_group(code).label == expected


def test_tls_group_code_gives_name():
    assert classify_tls_group("0x11ec").algorithm == "x25519mlkem768"


# --- TLS versions ------------------------------------------------------------


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("TLSv1.0", Label.CRITICAL),
        ("TLS 1.1", Label.CRITICAL),
        ("SSLv3", Label.CRITICAL),
        ("TLSv1.2", Label.VULNERABLE),
        ("1.2", Label.VULNERABLE),
        (0x0303, Label.VULNERABLE),
        ("TLSv1.3", Label.UNKNOWN),  # depends on the group
        ("0x0304", Label.UNKNOWN),
    ],
)
def test_tls_version(version, expected):
    assert classify_tls_version(version).label == expected


# --- Whole TLS connections ---------------------------------------------------


def test_tls13_with_pq_group_is_ready():
    assert classify_tls_connection("TLSv1.3", "X25519MLKEM768").label == Label.PQ_READY


def test_tls13_with_classical_group_is_vulnerable():
    assert classify_tls_connection("TLSv1.3", "x25519").label == Label.VULNERABLE


def test_tls12_is_never_pq_ready():
    assert classify_tls_connection("TLSv1.2", "x25519").label == Label.VULNERABLE


def test_old_version_wins_over_group():
    assert classify_tls_connection("TLSv1.0", "x25519").label == Label.CRITICAL


def test_tls13_without_group_is_unknown():
    assert classify_tls_connection("TLSv1.3", None).label == Label.UNKNOWN


# --- SSH key exchange ----------------------------------------------------------


@pytest.mark.parametrize(
    ("kex", "expected"),
    [
        ("mlkem768x25519-sha256", Label.PQ_READY),  # GitHub, forced
        ("sntrup761x25519-sha512@openssh.com", Label.PQ_READY),
        ("ecdh-sha2-nistp256", Label.VULNERABLE),  # GitHub, default on your Mac
        ("curve25519-sha256", Label.VULNERABLE),
        ("diffie-hellman-group14-sha256", Label.VULNERABLE),
        ("diffie-hellman-group1-sha1", Label.CRITICAL),  # old routers
        ("something-new", Label.UNKNOWN),
    ],
)
def test_ssh_kex(kex, expected):
    assert classify_ssh_kex(kex).label == expected


def test_ssh_markers_are_skipped():
    assert classify_ssh_kex("ext-info-c") is None
    assert classify_ssh_kex("kex-strict-c-v00@openssh.com") is None


def test_ssh_kex_list_skips_markers():
    results = classify_ssh_kex_list(["mlkem768x25519-sha256", "curve25519-sha256", "ext-info-c"])
    assert [r.label for r in results] == [Label.PQ_READY, Label.VULNERABLE]


# --- SSH host keys -----------------------------------------------------------


@pytest.mark.parametrize(
    ("key", "expected"),
    [
        ("ssh-ed25519", Label.VULNERABLE),
        ("ecdsa-sha2-nistp256", Label.VULNERABLE),
        ("rsa-sha2-512", Label.VULNERABLE),
        ("ssh-rsa", Label.CRITICAL),
        ("ssh-dss", Label.CRITICAL),
        ("ssh-ed25519-cert-v01@openssh.com", Label.VULNERABLE),
        ("unknown-key", Label.UNKNOWN),
    ],
)
def test_ssh_host_key(key, expected):
    assert classify_ssh_host_key(key).label == expected


# --- worst() -----------------------------------------------------------------


def test_worst_picks_most_urgent():
    a = classify_tls_group("X25519MLKEM768")
    b = classify_tls_version("TLSv1.0")
    assert worst(a, b).label == Label.CRITICAL


def test_worst_needs_input():
    with pytest.raises(ValueError):
        worst()


@pytest.mark.parametrize(
    ("version", "expected"),
    [("TLSv10", "tlsv1.0"), ("TLSv12", "tlsv1.2"), ("TLSv13", "tlsv1.3")],
)
def test_tls_version_zeek_spelling(version, expected):
    assert classify_tls_version(version).algorithm == expected


def test_tls_group_zeek_unknown_code():
    assert classify_tls_group("unknown-4588").label == Label.PQ_READY
