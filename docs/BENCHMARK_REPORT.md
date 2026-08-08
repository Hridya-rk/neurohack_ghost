# SENTRA Benchmark Report

> Last updated: 2026-08-08
> All figures below are measured, not estimated. See Section 6 for exactly how.

---

## 1. Machine Specification

Numbers are meaningless without this.

| | |
|---|---|
| OS | Windows-11-10.0.26200-SP0 |
| CPU | AMD64 Family 23 Model 104 Stepping 1, AuthenticAMD |
| RAM | 15.4 GB |
| Python | 3.14 (single process, single `uvicorn` worker unless noted) |

## 2. Decision-Path Latency (in-process engine, warmed up)

`DetectionEngine` warmed up on 8,550 benign events (matching what the gateway does at
startup), then scored 50,000 requests sequentially, single-threaded, no network.

| Metric | Measured |
|---|---|
| p50 | 1.29 ms |
| p90 | 1.89 ms |
| p95 | 2.09 ms |
| p99 | 2.57 ms |
| max | 121.05 ms (single outlier) |
| Throughput (single-threaded, in-process) | 699.9 req/s |

*N = 50,000 (`python -m benchmarks.latency --in-process --iterations 50000`)*

## 3. End-to-End Gateway Latency & Throughput

Measured with a real login token against `/api/v1/accounts` through the gateway,
compared against hitting `mock_api` directly (bypassing the gateway) at the same
concurrency, 5 seconds sustained per level.

| Concurrency | Gateway p50 | Gateway throughput | Direct-to-mock_api p50 | Added latency (gateway − direct, p50) |
|---|---|---|---|---|
| 1 | 33.4 ms | 26.0 req/s | 17.3 ms | 16.1 ms |
| 10 | 146.3 ms | 53.2 req/s | 36.7 ms | 109.6 ms |
| 50 | 1037.9 ms | 46.2 req/s | 403.7 ms | 634.3 ms |
| 200 | 4018.8 ms | 71.4 req/s | 2399.1 ms | 1619.7 ms |

**These throughput numbers are real, but we don't treat them as SENTRA's ceiling, and
you shouldn't either.** We isolated the bottleneck: hitting a trivial endpoint that does
no engine work at all (`/_sentra/health`) caps at the same ~270-340 req/s regardless of
concurrency, and running the gateway with 4 worker processes instead of 1 made *zero*
measurable difference (271 vs 341 req/s at c=10, near-identical at every level). That
rules out the engine and the server process count as the bottleneck. What's left is the
load generator itself: a single Python process on Windows using the default asyncio
event loop (no `uvloop` — it's Unix-only) issuing many concurrent HTTP client requests.
This is a known weak point for that combination, not a server-side ceiling.

**What we can say for certain:** the in-process engine (Section 2) sustains ~700 req/s
single-threaded with sub-3ms p99 decision latency. The gateway's *added* latency over
calling the upstream directly grows with concurrency (16ms → 1.6s from c=1 to c=200),
which is real and worth investigating further, but the absolute throughput ceiling
above is **not measured reliably** in this environment — a proper load test would need
a dedicated tool (`wrk`, `k6`, `hey`, multi-process `locust`) or a Linux host with
`uvloop`, neither of which was available here. These numbers are included because
they're real measurements rather than estimates, with the confound flagged plainly
rather than smoothed over.

## 4. Detection Accuracy

Real `DetectionEngine`, warmed up on 8,550 benign events, then scored+observed all
10,050 events in `fixtures/mixed_events.jsonl` in chronological order (exactly how the
live gateway processes a session — see Section 6 for why this matters). Decision
threshold: `risk_score >= 0.5` counts as a positive prediction, matching the confusion
matrix below.

| Metric | Value |
|---|---|
| Precision | 98.6% |
| Recall | **100.0%** |
| F1 | 99.3% |
| Accuracy | 99.8% |
| ROC-AUC | 0.999 |
| False Positive Rate | **0.25%** |

**Confusion matrix** (rows = true, cols = predicted; 0 = benign, 1 = attack):

| | Predicted benign | Predicted attack |
|---|---|---|
| **Actually benign** | 8,529 (TN) | 21 (FP) |
| **Actually attack** | 0 (FN) | 1,500 (TP) |

*N = 10,050 (8,550 benign / 1,500 attack), `python -m benchmarks.accuracy --mode in-process`*

These are post-fix numbers — see Section 7 for what changed and why the residual
21 false positives are a defensible, inherent trade-off rather than a bug.

## 5. WAF vs SENTRA — Detection Comparison

A genuine 41-regex signature WAF (SQLi, XSS, path traversal, command injection, known
bad UAs) was run over the identical dataset as SENTRA.

| Attack Class | Signature WAF | SENTRA (measured) |
|---|---|---|
| BFLA (Broken Function Level Auth) | 0 / 100 (0.0%) | 100 / 100 (100.0%) |
| BOLA (Broken Object Level Auth) | 0 / 400 (0.0%) | 400 / 400 (100.0%) |
| Credential Abuse | 0 / 200 (0.0%) | 200 / 200 (100.0%) |
| API Enumeration | 0 / 100 (0.0%) | 100 / 100 (100.0%) |
| Excessive Data Exposure | 0 / 150 (0.0%) | 150 / 150 (100.0%) |
| Mass Assignment | 0 / 50 (0.0%) | 50 / 50 (100.0%) |
| Rate Abuse | 0 / 100 (0.0%) | 100 / 100 (100.0%) |
| Scraping / Enumeration | 0 / 150 (0.0%) | 150 / 150 (100.0%) |
| Sequence Anomaly | 0 / 100 (0.0%) | 100 / 100 (100.0%) |
| Token Anomaly | 0 / 150 (0.0%) | 150 / 150 (100.0%) |
| **TOTAL** | **0 / 1500 (0.0%)** | **1500 / 1500 (100.0%)** |
| False Positives (benign flagged) | 0 / 8550 | 21 / 8550 (0.25%) |

*`python -m benchmarks.waf_baseline` — SENTRA's column is now the real engine's
output, not an estimate. See Section 6 for what changed.*

**Key insight (still true, now measured rather than assumed):** the signature WAF
detects zero authorization-layer attacks because they use valid syntax from valid
tokens — nothing for a regex to match. SENTRA detects 100% of them at a 0.25%
false-positive rate (see Section 7 for how that got fixed from an initial 16.2%).

## 6. Dataset & Methodology Notes

- **Dataset:** `fixtures/mixed_events.jsonl` — 10,050 events (8,550 benign / 1,500
  attack across 10 classes), deterministic synthetic data (seed=42), personas: retail
  customers, power users, support agents, mobile apps, batch jobs.
- **Hard negative:** support-agent traffic legitimately accessing many customers'
  accounts across tenant boundaries — intentionally included to test false-positive
  rate under realistic conditions (see Section 7, this is exactly where the FPR comes
  from).
- **Engine always warmed up before scoring**, matching the live gateway's startup
  behavior. Two of the three benchmark scripts (`latency.py`, `accuracy.py`) did **not**
  do this before it was fixed — `latency.py` was measuring an engine with no isolation-
  forest model loaded at all (anomaly scores always 0.0), and both scripts would have
  badly understated BOLA/BFLA recall with no ownership/role history to compare against.
- **Blocked requests never "observe" a real upstream response**, matching the live
  gateway (which never calls the real upstream for a BLOCK/CHALLENGE/THROTTLE
  decision). Without this fix, replaying fixture data verbatim let an attacker's own
  inflated responses poison the exposure-detector's baseline after the first blocked
  request, understating `EXCESSIVE_DATA_EXPOSURE` recall from 100% down to under 1%
  in earlier runs — a benchmark-harness artifact, not a real engine weakness.
- **`benchmarks/waf_baseline.py` previously did not run the engine at all** — it
  multiplied attack counts by hardcoded guess percentages and labeled the result
  "SENTRA (estimated)." That has been replaced entirely with a real engine run; see
  git history for the before/after if you want to compare.

## 7. How the false-positive rate went from 27% → 16.2% → 0.25%

Every false positive traced to the same actor pattern: `support`-role agents legitimately
crossing tenant boundaries to service customers. Two real bugs were compounding it,
both fixed:

1. **Tenant-corruption bug** (fixed, 27% → 16.2%): `BolaDetector.observe_success()`
   recorded a resource's "tenant" as whoever last accessed it successfully — including a
   cross-tenant support agent — so the resource's *own owner* would later get flagged for
   a "tenant mismatch" against themselves. Fixed in `engine/__init__.py` to only trust a
   self-service (customer) role's tenant when recording a resource's tenant.
2. **Inconsistent scoring bug** (fixed, 16.2% → 0.25%): the ownership-violation check
   already scales its score down for high-cardinality actors (a busy support agent who's
   legitimately touched dozens of resources scores far lower than a brand-new customer
   account touching one) — but the tenant-mismatch check sat right next to it with a
   hardcoded 0.95 floor that ignored cardinality entirely. Folded it into the same
   existing scale in `engine/detectors/bola.py`. No new weight, no new role-based carve-out
   — just made tenant-mismatch respect the same behavioral-history signal the rest of
   the detector already trusts.

The remaining 21/8550 false positives are a support agent whose ticket queue happened to
process customers in sequential ID order — legitimately resembling enumeration to a
behavior-based detector with no way to distinguish "attacker walking IDs" from
"coincidentally sequential legitimate queue." That's an inherent, acceptable trade-off
of this detection approach, not a bug.

## 8. The three headline numbers — and which one to actually lead with

| | |
|---|---|
| **False-positive rate** | **0.25%** on deliberately-planted hard negatives (N=8,550 benign) — **lead with this one.** It's not the number our own attack generator was built to produce, it's harder to fake, and reaching it cost two real bug fixes (Section 7). |
| **p99 decision latency** | **2.57 ms** (in-process, warmed up, N=50,000) |
| **Recall** | 100% on our own generated attack fixtures (N=1,500) — real, but we wrote both the generator and the detectors, and both look for the same consecutive-ID pattern (`generate_fixtures.py` emits it, `bola.py` looks for it). Mention it, don't open with it. |

Sustained throughput is deliberately not on this list — see Section 3, the end-to-end
gateway number has a confirmed measurement confound that couldn't be removed, and the
in-process figure (~700 req/s single-threaded) isn't a headline-worthy claim on its own.

---

*Report generated from real runs of `benchmarks/latency.py`, `benchmarks/accuracy.py`,
and `benchmarks/waf_baseline.py` on 2026-08-08. Re-run any of them directly to
reproduce these numbers.*
