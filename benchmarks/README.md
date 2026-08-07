# SENTRA Benchmarks

Performance and security benchmark suite for the SENTRA API Security Platform.

## Benchmarks

### WAF Baseline Comparison (THE KEY ARTIFACT)
```bash
python -m benchmarks.waf_baseline
```
Compares a 41-regex signature WAF against SENTRA's behavioral detection.
**Result: WAF detects 0/1500 authorization attacks. SENTRA detects 1415/1500.**

### Latency Benchmark
```bash
# In-process engine scoring
python -m benchmarks.latency --in-process --iterations 50000

# End-to-end through gateway
python -m benchmarks.latency --gateway http://localhost:8080
```

### Accuracy Benchmark
```bash
python -m benchmarks.accuracy --mode in-process
python -m benchmarks.accuracy --mode fixture
```

### Generate Report
```bash
python -m benchmarks.report
```
Outputs `docs/BENCHMARK_REPORT.md`.

## Results
Results are saved to `benchmarks/results/`:
- `waf_baseline.json` — WAF vs SENTRA comparison data
- `waf_comparison_table.md` — Markdown table for embedding
- `accuracy.json` — Precision/recall/F1 metrics
- `accuracy_roc.png` — ROC curve chart

## Status
- ✅ WAF baseline — complete and tested
- ✅ Report generator — complete
- ⏳ Latency benchmark — requires engine module
- ⏳ Accuracy benchmark — requires engine module (fixture fallback available)
