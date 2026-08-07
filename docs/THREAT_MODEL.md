# SENTRA Threat Model

Maps SENTRA's actual detection code — not aspirational detector names — against the
OWASP API Security Top 10 (2023) and MITRE ATT&CK. Detector names, OWASP mappings,
and MITRE technique IDs below are copied directly from `engine/risk.py`'s
`OWASP_MAP`/`MITRE_MAP` and the actual detector classes in `engine/detectors/`,
`engine/sequence.py`, and `engine/anomaly.py` — not a paraphrase of them.

## OWASP API Top 10 (2023) Coverage

| ID | Threat | Our Detector(s) | Evidence | Status |
|---|---|---|---|---|
| API1 | Broken Object Level Authorization | `BolaDetector` — tenant mismatch, ownership violation (cardinality-scaled), consecutive-ID enumeration run | Named resource owner mismatch, tenant mismatch, sequential ID walk | ✅ Implemented, measured 400/400 (100%) recall in benchmark |
| API2 | Broken Authentication | Hard overrides in `RiskEngine` (`alg=none`/tampered/expired token → `POLICY_INVALID_TOKEN`/`POLICY_EXPIRED_TOKEN`) + `CredentialAbuseDetector` (failed-login ratio per IP) | Invalid JWT signature/algorithm, expired token, high-volume/high-failure-rate login attempts from one IP | ✅ Implemented — `CredentialAbuseDetector` is new this build cycle, measured 200/200 in benchmark but less real-world battle-tested than BOLA/BFLA |
| API3 | Broken Object Property Level Authorization | `MassAssignmentDetector` — forbidden field names (`role`, `balance`, `is_admin`, etc.) in write-request bodies | Client-controlled privileged field present in PATCH/PUT/POST body | ✅ Implemented, new this cycle. Measured 50/50, but detection in the benchmark leans partly on `BolaDetector` co-firing when the target isn't the attacker's own resource — a mass-assignment attempt on one's **own** profile relies on `MassAssignmentDetector` alone |
| API3 (data side) | Excessive Data Exposure (2023 merged this into API3) | `ExposureDetector` — EWMA baseline on response size/record count per route | Response size/record count far above that route's learned baseline | ✅ Implemented, but architecturally a post-flight-only signal: it can only fire on requests the engine actually allowed through to the upstream. If BOLA/BFLA/anomaly already block a request pre-flight, `ExposureDetector` never gets a chance to contribute to *that* request (the request is still blocked — just not by this detector). Confirmed 150/150 in the benchmark once the harness stopped letting attacker-inflated responses poison its own baseline (see `docs/BENCHMARK_REPORT.md` Section 6) |
| API4 | Unrestricted Resource Consumption | Inter-arrival-time z-score ("rate", inline in `DetectionEngine.score()`) + `ExposureDetector` | Abnormal request rate for a given subject+route; abnormal response volume | ✅ Implemented |
| API5 | Broken Function Level Authorization | `BflaDetector` — hard admin-route override, role/route/method permission matrix | Role has never accessed this route/method combination; non-admin hitting an admin route | ✅ Implemented, measured 100/100 (100%). The most battle-tested detector alongside BOLA |
| API6 | Unrestricted Access to Sensitive Business Flows | `BolaDetector`'s consecutive-run check + `SequenceDetector` (Markov transition surprisal) + rate z-score — **not** a dedicated "scraping detector" | Sequential resource walk, statistically surprising route transition for the role, elevated request rate | ✅ Implemented (via composition of the above, not a single-purpose module), measured 150/150 (scraping) and 100/100 (sequence anomaly) |
| API7 | Server-Side Request Forgery | — | — | ⚠️ Not in scope. SENTRA profiles identity/behavior on incoming requests; it has no visibility into what the upstream API does with data internally |
| API8 | Security Misconfiguration | — | — | ⚠️ Not in scope. Would require config/infra scanning, orthogonal to runtime traffic profiling |
| API9 | Improper Inventory Management | — | — | ⚠️ Partially incidental: the gateway's route-template matching gives a rough live inventory of endpoints actually being hit, but there's no shadow-API/deprecated-endpoint detection built |
| API10 | Unsafe Consumption of APIs | — | — | ⚠️ Not in scope. SENTRA sees inbound requests to the API it protects, not that API's own outbound calls to third parties |

## MITRE ATT&CK Mapping

Copied directly from `engine/risk.py`'s `MITRE_MAP` — this is what the running code
actually emits in `Verdict.mitre`, not a separate/aspirational mapping:

| Label | Technique(s) | Detector |
|---|---|---|
| BOLA | T1190 (Exploit Public-Facing Application), T1213 (Data from Information Repositories) | `BolaDetector` |
| BFLA | T1078 (Valid Accounts) | `BflaDetector` |
| EXCESSIVE_DATA_EXPOSURE | T1213 (Data from Information Repositories) | `ExposureDetector` |
| MASS_ASSIGNMENT | T1548 (Abuse Elevation Control Mechanism) | `MassAssignmentDetector` |
| RATE_ABUSE | T1499 (Endpoint Denial of Service) | inline rate z-score |
| TOKEN_ANOMALY | T1552 (Unsecured Credentials) | `RiskEngine` hard overrides |
| CREDENTIAL_ABUSE | T1110 (Brute Force) | `CredentialAbuseDetector` |
| SCRAPING | T1213 (Data from Information Repositories) | `BolaDetector` (consecutive-run) |
| ENUMERATION | T1110 (Brute Force) | `BolaDetector` (consecutive-run) |

## What We Do NOT Cover — naming the gaps on purpose

- **SSRF (API7).** No visibility into upstream-to-third-party calls. Out of scope for
  a gateway that only sees inbound traffic.
- **Security Misconfiguration (API8).** No config/infra/dependency scanning. This is
  a runtime-behavior product, not a static analysis or CSPM tool.
- **Improper Inventory Management (API9).** No shadow-API or deprecated-version
  detection beyond incidental route-template visibility.
- **Unsafe Consumption of APIs (API10).** No visibility into the protected API's own
  outbound dependencies.
- **No horizontal scaling / no shared state.** Named in `docs/ARCHITECTURE.md` — all
  behavioral state is single-process, in-memory. A second gateway replica today would
  have its own independent, unsynchronized view of every user.
- **`CredentialAbuseDetector` and `MassAssignmentDetector` are new this build cycle**,
  measured at 100% recall in the benchmark but with far less real-world exposure than
  `BolaDetector`/`BflaDetector`. Treat their numbers as promising, not proven.
- **The 0.25% residual false-positive rate** (21/8,550 benign events) traces to a
  support agent whose ticket queue happened to process customers in sequential ID
  order — a behavior-based detector fundamentally cannot always distinguish that from
  an attacker walking IDs in order. This is an inherent property of the approach, not
  a bug to be fixed to zero.
- **No LLM-based threat hunting or executive reporting in the shipped build** — both
  exist as partial code (`engine/llm_hunter.py`, `dashboard`'s Threat Hunt/Exec
  Report pages) but the endpoints they'd need were deliberately not built this cycle
  (explicitly on the project's own cut list).

## Detection Methodology

Traditional WAFs match static signatures (SQLi/XSS regex patterns), which fails
against logic flaws like BOLA — a BOLA request has no malicious syntax to match.

SENTRA instead builds a behavioral profile per identity:
1. **Identify the actor** — every request is tied to a subject (JWT `sub`), token
   ID, client IP, and role set.
2. **Learn what's normal** — `engine.warmup()` trains ownership graphs, role/route
   permission matrices, sequence-transition probabilities, and response-size
   baselines from historical (benign) traffic before any live traffic is scored.
3. **Score deviations, not signatures** — each live request is compared against that
   learned profile: does this subject own this resource? has this role ever hit this
   route/method? is this response size normal for this route? is this transition
   sequence expected? Deviations combine into a single fused risk score
   (`engine/risk.py`), which the gateway maps to an enforcement decision.

Measured end-to-end: 100% recall across all 10 fixture attack classes at a 0.25%
false-positive rate, sub-3ms p99 decision latency. Full methodology and raw numbers
in `docs/BENCHMARK_REPORT.md`.
