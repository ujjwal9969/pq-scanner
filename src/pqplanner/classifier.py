"""Classify TLS and SSH algorithms by their quantum-readiness.

Every function here takes an algorithm name (or TLS code number) and returns a
Classification: a label, the normalized algorithm name, and a plain-English reason.

Labels, from worst to best:
    CRITICAL    weak even against today's computers
    VULNERABLE  safe today, breakable by a future quantum computer
    PQ_READY    hybrid or pure post-quantum key exchange
    UNKNOWN     not in our tables yet (review by hand)

"Capable, not used" is not decided here: it needs two scans of the same server
(active vs. passive) and is computed later, by comparing results.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import IntEnum


class Label(IntEnum):
    """Readiness labels. A higher number means a worse (more urgent) finding."""

    PQ_READY = 0
    UNKNOWN = 1
    VULNERABLE = 2
    CRITICAL = 3

    def __str__(self) -> str:
        return self.name


@dataclass(frozen=True)
class Classification:
    label: Label
    algorithm: str
    reason: str


# --- TLS key exchange groups -------------------------------------------------
# Name -> (IANA code, label, reason). Codes are what Wireshark shows in brackets,
# e.g. "X25519MLKEM768 (0x11ec)".

TLS_GROUPS: dict[str, tuple[int, Label, str]] = {
    # Post-quantum (hybrid or pure ML-KEM, FIPS 203)
    "x25519mlkem768": (0x11EC, Label.PQ_READY, "Hybrid X25519 + ML-KEM-768 (FIPS 203)"),
    "secp256r1mlkem768": (0x11EB, Label.PQ_READY, "Hybrid P-256 + ML-KEM-768 (FIPS 203)"),
    "secp384r1mlkem1024": (0x11ED, Label.PQ_READY, "Hybrid P-384 + ML-KEM-1024 (FIPS 203)"),
    "mlkem512": (0x0200, Label.PQ_READY, "Pure ML-KEM-512 (FIPS 203)"),
    "mlkem768": (0x0201, Label.PQ_READY, "Pure ML-KEM-768 (FIPS 203)"),
    "mlkem1024": (0x0202, Label.PQ_READY, "Pure ML-KEM-1024 (FIPS 203)"),
    "x25519kyber768draft00": (
        0x6399,
        Label.PQ_READY,
        "Pre-standard Kyber draft; post-quantum, but migrate to X25519MLKEM768",
    ),
    # Classical elliptic curve and finite-field groups (Shor's algorithm breaks them)
    "x25519": (0x001D, Label.VULNERABLE, "Classical elliptic-curve key exchange"),
    "x448": (0x001E, Label.VULNERABLE, "Classical elliptic-curve key exchange"),
    "secp256r1": (0x0017, Label.VULNERABLE, "Classical NIST P-256 key exchange"),
    "secp384r1": (0x0018, Label.VULNERABLE, "Classical NIST P-384 key exchange"),
    "secp521r1": (0x0019, Label.VULNERABLE, "Classical NIST P-521 key exchange"),
    "ffdhe2048": (0x0100, Label.VULNERABLE, "Classical finite-field Diffie-Hellman"),
    "ffdhe3072": (0x0101, Label.VULNERABLE, "Classical finite-field Diffie-Hellman"),
    "ffdhe4096": (0x0102, Label.VULNERABLE, "Classical finite-field Diffie-Hellman"),
    "ffdhe6144": (0x0103, Label.VULNERABLE, "Classical finite-field Diffie-Hellman"),
    "ffdhe8192": (0x0104, Label.VULNERABLE, "Classical finite-field Diffie-Hellman"),
}

# Other spellings that tools print for the same group.
TLS_GROUP_ALIASES: dict[str, str] = {
    "prime256v1": "secp256r1",
    "p-256": "secp256r1",
    "p256": "secp256r1",
    "p-384": "secp384r1",
    "p384": "secp384r1",
    "p-521": "secp521r1",
    "p521": "secp521r1",
    "x25519_mlkem768": "x25519mlkem768",
    "x25519-mlkem768": "x25519mlkem768",
    "secp256r1_mlkem768": "secp256r1mlkem768",
    "secp384r1_mlkem1024": "secp384r1mlkem1024",
}

_TLS_GROUP_BY_CODE: dict[int, str] = {code: name for name, (code, _, _) in TLS_GROUPS.items()}


# --- TLS protocol versions ---------------------------------------------------

TLS_VERSIONS: dict[str, tuple[Label, str]] = {
    "sslv2": (Label.CRITICAL, "SSL 2.0 is broken"),
    "sslv3": (Label.CRITICAL, "SSL 3.0 is broken (POODLE)"),
    "tlsv1.0": (Label.CRITICAL, "TLS 1.0 is deprecated (RFC 8996)"),
    "tlsv1.1": (Label.CRITICAL, "TLS 1.1 is deprecated (RFC 8996)"),
    "tlsv1.2": (Label.VULNERABLE, "TLS 1.2 cannot negotiate post-quantum key exchange"),
    "tlsv1.3": (Label.UNKNOWN, "TLS 1.3: depends on the key exchange group"),
}

_TLS_VERSION_CODES: dict[int, str] = {
    0x0200: "sslv2",
    0x0300: "sslv3",
    0x0301: "tlsv1.0",
    0x0302: "tlsv1.1",
    0x0303: "tlsv1.2",
    0x0304: "tlsv1.3",
}


# --- SSH key exchange ----------------------------------------------------------

SSH_KEX: dict[str, tuple[Label, str]] = {
    # Post-quantum hybrids
    "mlkem768x25519-sha256": (Label.PQ_READY, "Hybrid ML-KEM-768 + X25519 (FIPS 203)"),
    "mlkem768nistp256-sha256": (Label.PQ_READY, "Hybrid ML-KEM-768 + P-256 (FIPS 203)"),
    "mlkem1024nistp384-sha384": (Label.PQ_READY, "Hybrid ML-KEM-1024 + P-384 (FIPS 203)"),
    "sntrup761x25519-sha512": (Label.PQ_READY, "Hybrid Streamlined NTRU Prime + X25519"),
    "sntrup761x25519-sha512@openssh.com": (
        Label.PQ_READY,
        "Hybrid Streamlined NTRU Prime + X25519",
    ),
    # Weak today (SHA-1 or 1024-bit groups)
    "diffie-hellman-group1-sha1": (Label.CRITICAL, "1024-bit DH group with SHA-1"),
    "diffie-hellman-group14-sha1": (Label.CRITICAL, "Uses SHA-1"),
    "diffie-hellman-group-exchange-sha1": (Label.CRITICAL, "Uses SHA-1"),
    # Classical, quantum-vulnerable
    "diffie-hellman-group14-sha256": (Label.VULNERABLE, "Classical finite-field Diffie-Hellman"),
    "diffie-hellman-group16-sha512": (Label.VULNERABLE, "Classical finite-field Diffie-Hellman"),
    "diffie-hellman-group18-sha512": (Label.VULNERABLE, "Classical finite-field Diffie-Hellman"),
    "diffie-hellman-group-exchange-sha256": (
        Label.VULNERABLE,
        "Classical finite-field Diffie-Hellman",
    ),
    "ecdh-sha2-nistp256": (Label.VULNERABLE, "Classical NIST P-256 key exchange"),
    "ecdh-sha2-nistp384": (Label.VULNERABLE, "Classical NIST P-384 key exchange"),
    "ecdh-sha2-nistp521": (Label.VULNERABLE, "Classical NIST P-521 key exchange"),
    "curve25519-sha256": (Label.VULNERABLE, "Classical X25519 key exchange"),
    "curve25519-sha256@libssh.org": (Label.VULNERABLE, "Classical X25519 key exchange"),
}

# Names that appear in the SSH KEXINIT list but are protocol signals, not
# real key exchange methods. They are skipped, not labelled.
SSH_KEX_MARKERS: frozenset[str] = frozenset(
    {
        "ext-info-c",
        "ext-info-s",
        "kex-strict-c-v00@openssh.com",
        "kex-strict-s-v00@openssh.com",
    }
)


# --- SSH host keys (signatures) ----------------------------------------------
# Signatures are lower urgency than key exchange: recording traffic today does
# not let an attacker forge a signature later. They are still quantum-vulnerable.

SSH_HOST_KEYS: dict[str, tuple[Label, str]] = {
    "ssh-dss": (Label.CRITICAL, "DSA host key: deprecated and weak"),
    "ssh-rsa": (Label.CRITICAL, "RSA with SHA-1 signatures"),
    "rsa-sha2-256": (Label.VULNERABLE, "RSA signature (quantum-vulnerable)"),
    "rsa-sha2-512": (Label.VULNERABLE, "RSA signature (quantum-vulnerable)"),
    "ecdsa-sha2-nistp256": (Label.VULNERABLE, "ECDSA P-256 signature (quantum-vulnerable)"),
    "ecdsa-sha2-nistp384": (Label.VULNERABLE, "ECDSA P-384 signature (quantum-vulnerable)"),
    "ecdsa-sha2-nistp521": (Label.VULNERABLE, "ECDSA P-521 signature (quantum-vulnerable)"),
    "ssh-ed25519": (Label.VULNERABLE, "Ed25519 signature (quantum-vulnerable)"),
}


# --- Helpers -------------------------------------------------------------------


def _normalize(name: str) -> str:
    return name.strip().lower()


def _parse_code(value: str | int) -> int | None:
    """Return a number for inputs like 0x11ec, '0x11ec', '4588'; otherwise None."""
    if isinstance(value, int):
        return value
    text = value.strip().lower()
    try:
        if text.startswith("0x"):
            return int(text, 16)
        if text.isdigit():
            return int(text)
    except ValueError:
        return None
    return None


def is_grease(code: int) -> bool:
    """GREASE values (0x0a0a, 0x1a1a, ...) are random placeholders browsers add
    to keep servers tolerant of unknown values. They are not real groups."""
    return (code & 0x0F0F) == 0x0A0A and (code >> 8) == (code & 0xFF)


def tls_group_name(code: int) -> str:
    """Name for a TLS group code, e.g. 0x11ec -> 'x25519mlkem768'; unknown -> '0x....'."""
    return _TLS_GROUP_BY_CODE.get(code, f"0x{code:04x}")


def tls_version_name(code: int) -> str:
    """Name for a TLS version code, e.g. 0x0304 -> 'tlsv1.3'; unknown -> '0x....'."""
    return _TLS_VERSION_CODES.get(code, f"0x{code:04x}")


def worst(*results: Classification) -> Classification:
    """Return the most urgent of several classifications."""
    if not results:
        raise ValueError("worst() needs at least one classification")
    return max(results, key=lambda r: r.label)


# --- Public classifiers ------------------------------------------------------


def classify_tls_group(group: str | int) -> Classification:
    """Classify a TLS key exchange group by name ('X25519MLKEM768') or code (0x11ec)."""
    code = _parse_code(group)
    if code is not None:
        name = _TLS_GROUP_BY_CODE.get(code)
        if name is None:
            return Classification(Label.UNKNOWN, hex(code), "Unknown TLS group code")
    else:
        name = _normalize(str(group))
        name = TLS_GROUP_ALIASES.get(name, name)
        # Zeek prints groups it has no name for as "unknown-<decimal code>".
        if name.startswith("unknown-") and name[8:].isdigit():
            return classify_tls_group(int(name[8:]))

    entry = TLS_GROUPS.get(name)
    if entry is None:
        return Classification(Label.UNKNOWN, name, "Unknown TLS group: review by hand")
    _, label, reason = entry
    return Classification(label, name, reason)


def classify_tls_version(version: str | int) -> Classification:
    """Classify a TLS version: 'TLSv1.2', 'TLS 1.3', '1.2' or a code like 0x0303.

    Note: a TLS 1.3 handshake still says 0x0303 in its legacy version field.
    Pass the value from the supported_versions extension instead.
    """
    code = _parse_code(version)
    if code is not None and code in _TLS_VERSION_CODES:
        key = _TLS_VERSION_CODES[code]
    else:
        text = _normalize(str(version)).replace(" ", "").replace("_", ".")
        # Accepts TLSv1.2, TLS1.2, tls 1.2, 1.2, and Zeek's TLSv12 / TLSv13 style.
        match = re.fullmatch(r"(?:tlsv?)?1\.?([0-3])?", text)
        if match:
            key = f"tlsv1.{match.group(1) or '0'}"
        else:
            key = text.replace("ssl3", "sslv3").replace("ssl2", "sslv2")

    entry = TLS_VERSIONS.get(key)
    if entry is None:
        return Classification(Label.UNKNOWN, str(version), "Unknown TLS version")
    label, reason = entry
    return Classification(label, key, reason)


def classify_tls_connection(version: str | int, group: str | int | None) -> Classification:
    """Classify one TLS connection from its real version and chosen group.

    The result is the worst of the two: an old version makes the connection
    critical whatever the group, and TLS 1.2 is never post-quantum.
    """
    ver = classify_tls_version(version)
    if ver.algorithm != "tlsv1.3":
        if group is None:
            return ver
        return worst(ver, classify_tls_group(group))
    if group is None:
        return Classification(Label.UNKNOWN, "tlsv1.3", "TLS 1.3 with unknown group")
    return classify_tls_group(group)


def classify_ssh_kex(name: str) -> Classification | None:
    """Classify an SSH key exchange method. Returns None for protocol markers."""
    key = _normalize(name)
    if key in SSH_KEX_MARKERS:
        return None
    entry = SSH_KEX.get(key)
    if entry is None:
        return Classification(Label.UNKNOWN, key, "Unknown SSH key exchange: review by hand")
    label, reason = entry
    return Classification(label, key, reason)


def classify_ssh_kex_list(names: list[str]) -> list[Classification]:
    """Classify every method in a KEXINIT list, skipping protocol markers."""
    results = [classify_ssh_kex(n) for n in names]
    return [r for r in results if r is not None]


def classify_ssh_host_key(name: str) -> Classification:
    """Classify an SSH host key algorithm, e.g. 'ssh-ed25519'."""
    key = _normalize(name)
    base = key.removesuffix("-cert-v01@openssh.com")
    entry = SSH_HOST_KEYS.get(base)
    if entry is None:
        return Classification(Label.UNKNOWN, key, "Unknown SSH host key type: review by hand")
    label, reason = entry
    return Classification(label, key, reason)


# --- Command line demo -------------------------------------------------------

_USAGE = """Usage:
  python3 -m pqplanner.classifier tls-group X25519MLKEM768
  python3 -m pqplanner.classifier tls-group 0x001d
  python3 -m pqplanner.classifier tls-version TLSv1.2
  python3 -m pqplanner.classifier ssh-kex ecdh-sha2-nistp256
  python3 -m pqplanner.classifier ssh-hostkey ssh-ed25519"""


def main(argv: list[str] | None = None) -> int:
    import sys

    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        print(_USAGE)
        return 2
    kind, value = args
    if kind == "tls-group":
        result = classify_tls_group(value)
    elif kind == "tls-version":
        result = classify_tls_version(value)
    elif kind == "ssh-kex":
        result = classify_ssh_kex(value)
        if result is None:
            print(f"{value}: protocol marker, not a key exchange method")
            return 0
    elif kind == "ssh-hostkey":
        result = classify_ssh_host_key(value)
    else:
        print(_USAGE)
        return 2
    print(f"{result.label}: {result.algorithm} ({result.reason})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
