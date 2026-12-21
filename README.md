# pq-scanner

![tests](https://github.com/ujjwal9969/pq-scanner/actions/workflows/tests.yml/badge.svg)

Open-source post-quantum readiness scanner for TLS and SSH networks.

pq-scanner finds the TLS and SSH connections on a network that a future quantum computer could break, ranks which to fix first, and exports a standard cryptographic inventory (CycloneDX CBOM).

> Status: early development (v0.1.0). Only the algorithm classifier exists so far.

## Why

Large quantum computers will break RSA and elliptic-curve cryptography. Attackers can record encrypted traffic today and decrypt it later ("harvest now, decrypt later"). US federal agencies are required to inventory their quantum-vulnerable cryptography and migrate to the NIST post-quantum standards (FIPS 203, 204 and 205).

## Labels

| Label | Meaning |
| --- | --- |
| `CRITICAL` | Weak even against today's computers (TLS 1.0/1.1, SHA-1, DSA) |
| `VULNERABLE` | Safe today, breakable by a quantum computer (x25519, ECDH, RSA, TLS 1.2) |
| `PQ_READY` | Hybrid or pure post-quantum key exchange (X25519MLKEM768, mlkem768x25519-sha256) |
| `UNKNOWN` | Not in the tables yet; review by hand |

## Quick start

```bash
git clone https://github.com/ujjwal9969/pq-scanner.git
cd pq-scanner
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

Try the classifier:

```bash
python3 -m pqscan.classifier tls-group X25519MLKEM768
python3 -m pqscan.classifier tls-group 0x001d
python3 -m pqscan.classifier ssh-kex ecdh-sha2-nistp256
```

## Responsible use

Only scan networks you own or have written permission to test.

## License

Apache License 2.0
