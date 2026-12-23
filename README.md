# pqplanner

![tests](https://github.com/ujjwal9969/pqplanner/actions/workflows/tests.yml/badge.svg)

Open-source post-quantum migration planner for TLS and SSH networks.

pqplanner predicts what each post-quantum configuration change would do on a real network before anyone makes it: how much traffic becomes protected, and which clients would break. It then ranks the changes and exports the plan as a standard cryptographic inventory (CycloneDX CBOM).

> Status: early development (v0.1.0). The algorithm classifier and the Zeek log reader work; the active capability scanner is next, then the what-if simulator.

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
git clone https://github.com/ujjwal9969/pqplanner.git
cd pqplanner
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

Try the classifier:

```bash
python3 -m pqplanner.classifier tls-group X25519MLKEM768
python3 -m pqplanner.classifier tls-group 0x001d
python3 -m pqplanner.classifier ssh-kex ecdh-sha2-nistp256
```

## Label traffic from a capture

1. Capture traffic with Wireshark and save it, e.g. `capture.pcapng`.
2. Turn it into Zeek logs (install Zeek with `brew install zeek`):

   ```bash
   mkdir zeek-out && cd zeek-out
   zeek -r ../capture.pcapng LogAscii::use_json=T
   cd ..
   ```

3. Label every TLS and SSH connection:

   ```bash
   python3 -m pqplanner.zeek zeek-out
   ```

Add `--json` for machine-readable output.

## Responsible use and privacy

- Only scan networks you own or have written permission to test.
- pqplanner reads only the files you point it at. It makes no network connections of its own, sends nothing anywhere, and keeps no copies.
- It looks at handshake details only (versions, algorithm names, server names), never the contents of your traffic.
- Your captures (`*.pcap`, `*.pcapng`) and Zeek output (`zeek-out/`) are listed in `.gitignore`, so they are never uploaded to GitHub by accident.

## License

Apache License 2.0
