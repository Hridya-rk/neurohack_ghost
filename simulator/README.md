# SENTRA Simulator

Attack simulation and fixture generation for the SENTRA API Security Platform.

## Structure

```
simulator/
├── __init__.py
├── generate_fixtures.py     # Generates all fixture files
├── run.py                   # Attack orchestrator
├── attacks/
│   ├── __init__.py
│   ├── bola_enumeration.py  # BOLA (hero attack, aggressive + stealthy)
│   ├── bfla_escalation.py   # Broken Function Level Authorization
│   ├── jwt_attacks.py       # JWT manipulation (alg=none, tampered, expired)
│   ├── token_replay.py      # Token replay from multiple IPs
│   ├── credential_stuffing.py  # Login brute force
│   ├── data_exposure.py     # Excessive data exposure / pagination abuse
│   ├── scraping.py          # Systematic catalogue scraping
│   └── mass_assignment.py   # Mass assignment via PATCH
```

## Quick Start

### Generate Fixtures (P0 — must run first)
```bash
python -m simulator.generate_fixtures
```
This creates all files in `fixtures/`.

### Run Individual Attacks
```bash
# Against mock API directly (no SENTRA protection)
python -m simulator.attacks.bola_enumeration --target http://localhost:9000 --variant aggressive
python -m simulator.attacks.bola_enumeration --target http://localhost:9000 --variant stealthy

# Through SENTRA gateway (with protection)
python -m simulator.attacks.bola_enumeration --target http://localhost:8080 --variant aggressive
```

### Run All Attacks
```bash
python -m simulator.run --scenario all --target http://localhost:8080
```

### Run Mixed Mode (Demo)
```bash
python -m simulator.run --scenario mixed --target http://localhost:8080 --rate 10 --duration 120
```

## Attack Scenarios

| Scenario | OWASP | Description |
|---|---|---|
| `bola` | API1 | Sequential account ID walk |
| `bola_stealthy` | API1 | Random-order IDs, jittered timing, cover traffic |
| `bfla` | API5 | Customer token on admin endpoints |
| `jwt` | API2 | alg=none, tampered, expired, stripped signature |
| `token_replay` | API2 | Same JWT from 5 IPs in 60s |
| `credential_stuffing` | API2 | 200 login attempts, ~3 successes |
| `data_exposure` | API3/4 | ?limit=10000, pagination exhaustion |
| `scraping` | API6 | Full catalogue traversal |
| `mass_assignment` | API3 | PATCH with role/balance injection |

## Status
- ✅ All attack simulators implemented
- ✅ Fixture generator complete
- ✅ Orchestrator with mixed mode
- ✅ Deterministic seeds (RNG seed=42)
