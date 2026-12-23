# pqplanner

![tests](https://github.com/ujjwal9969/pqplanner/actions/workflows/tests.yml/badge.svg)

Open-source post-quantum migration planner for TLS and SSH networks.

pqplanner predicts what each post-quantum configuration change would do on a real network before anyone makes it: how much traffic becomes protected, and which clients would break. It then ranks the changes and exports the plan as a standard cryptographic inventory (CycloneDX CBOM).

> Status: early development (v0.1.0). The classifier, Zeek log reader, active capability scanner, client-offers reader and a first version of the what-if simulator work. Next: testing predictions against reality in a lab.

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
2. Turn it into Zeek logs (install Zeek with `brew install zeek`). The `zeek/pqplanner.zeek` script adds what each client offers:

   ```bash
   mkdir zeek-out && cd zeek-out
   zeek -r ../capture.pcapng LogAscii::use_json=T ../zeek/pqplanner.zeek
   cd ..
   ```

3. Label every TLS and SSH connection:

   ```bash
   python3 -m pqplanner.zeek zeek-out
   ```

4. See what clients offer, what servers choose, and how much traffic is protected:

   ```bash
   python3 -m pqplanner.traffic zeek-out
   ```

Add `--json` to either command for machine-readable output.

## Predict and rank changes (what-if simulator)

```bash
python3 -m pqplanner.simulator zeek-out
```

For every server that is not yet fully post-quantum, the simulator predicts what each change would do: which clients would gain post-quantum protection, which would break, and how much traffic would become protected. Changes that break no observed client come first.

| Change | Protocol |
| --- | --- |
| Enable hybrid PQ (X25519MLKEM768), keep classical | TLS |
| Require post-quantum only | TLS, SSH |
| Turn off TLS 1.2 | TLS |
| Enable PQ key exchange (mlkem768x25519-sha256), keep classical | SSH |

Add active-scan results to mark quick wins (servers that already support PQ and only need a preference change):

```bash
python3 -m pqplanner.active_tls targets.txt --json > scan.json
python3 -m pqplanner.simulator zeek-out --capabilities scan.json
```

Predictions rest on the traffic captured: clients that did not appear cannot be predicted, and each prediction reports how many connections it is based on.

## Test what servers can really do (active scan)

Passive capture shows what a server chose for the clients that happened to connect. The active scanner asks the server directly, with one handshake offering only post-quantum groups and one offering only classical groups.

1. Install a post-quantum-capable OpenSSL (3.5 or newer). On a Mac: `brew install openssl@3`. The macOS built-in `openssl` is LibreSSL and cannot test post-quantum groups.
2. Copy `targets.example.txt` to `targets.txt` and list the hosts you are allowed to test.
3. Run:

   ```bash
   python3 -m pqplanner.active_tls targets.txt
   ```

Only targets in the file are scanned, with a pause between them. Add `--json` for machine-readable output.

## Responsible use and privacy

- Only scan networks you own or have written permission to test.
- pqplanner reads only the files you point it at. It makes no network connections of its own, sends nothing anywhere, and keeps no copies.
- It looks at handshake details only (versions, algorithm names, server names), never the contents of your traffic.
- Your captures (`*.pcap`, `*.pcapng`) and Zeek output (`zeek-out/`) are listed in `.gitignore`, so they are never uploaded to GitHub by accident.

## How this project is built

pqplanner is developed by Ujjwal Patel with AI assistance (Claude by Anthropic) for code and research. The problem, design decisions, real-world testing and evaluation are my own work, and every module is covered by automated tests.

## License

Apache License 2.0
