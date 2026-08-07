# SENTRA — Zero Trust API Security Platform

Neurobots Championship 2026 · Cyber Security track

An AI-powered API security gateway that continuously profiles API behaviour,
detects authorization anomalies (BOLA/BFLA), enforces adaptive Zero Trust
policy, and autonomously mitigates threats with explainable evidence.

## Layout
| Folder | Owner | Contents |
|---|---|---|
| `contracts/` | frozen | shared schemas — do not modify |
| `gateway/` | A | reverse proxy, JWT/OAuth, policy engine, enforcement |
| `engine/` | B | behavioural profiling, BOLA/BFLA detection, risk scoring |
| `dashboard/` | C | React threat intelligence console |
| `mock_api/` | D | deliberately vulnerable target API |
| `simulator/` | D | benign traffic + labelled attack suite |
| `benchmarks/` | D | latency, accuracy, WAF baseline comparison |
| `docs/` | D | architecture, threat model, benchmark report |

Ports: mock API `9000` · gateway `8080` · dashboard `5173` · redis `6379`
