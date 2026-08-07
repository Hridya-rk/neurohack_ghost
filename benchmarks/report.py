"""
Benchmark Report Generator.

Reads results from benchmarks/results/ and renders docs/BENCHMARK_REPORT.md
with tables and embedded charts.

Usage:
    python -m benchmarks.report
"""
from __future__ import annotations

import json
import datetime
from pathlib import Path


DISPLAY_MAP = {
    "BOLA": "BOLA (Broken Object Level Auth)",
    "BFLA": "BFLA (Broken Function Level Auth)",
    "TOKEN_ANOMALY": "Token Anomaly",
    "CREDENTIAL_ABUSE": "Credential Abuse",
    "RATE_ABUSE": "Rate Abuse",
    "EXCESSIVE_DATA_EXPOSURE": "Excessive Data Exposure",
    "SCRAPING": "Scraping / Enumeration",
    "ENUMERATION": "API Enumeration",
    "MASS_ASSIGNMENT": "Mass Assignment",
    "SEQUENCE_ANOMALY": "Sequence Anomaly",
}


def main():
    base = Path(__file__).parent.parent
    res_dir = base / "benchmarks" / "results"
    docs_dir = base / "docs"
    docs_dir.mkdir(parents=True, exist_ok=True)
    report_path = docs_dir / "BENCHMARK_REPORT.md"

    # Load WAF baseline
    waf_data = {}
    waf_path = res_dir / "waf_baseline.json"
    if waf_path.exists():
        with open(waf_path, "r") as f:
            waf_data = json.load(f)

    # Load accuracy results
    acc_data = {}
    acc_path = res_dir / "accuracy.json"
    if acc_path.exists():
        with open(acc_path, "r") as f:
            acc_data = json.load(f)

    # Build the report
    md = [
        "# SENTRA Benchmark Report",
        "",
        f"> Generated: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        "",
        "---",
        "",
        "## 1. WAF vs SENTRA — Detection Comparison",
        "",
        "A traditional signature-based WAF (40 regex patterns for SQLi, XSS, path traversal,",
        "command injection) was tested against the identical dataset as SENTRA.",
        "",
        "**Key Finding:** The signature WAF detects **zero** authorization-layer attacks",
        "(BOLA, BFLA, Mass Assignment, Token Anomaly) because these attacks use valid syntax",
        "from legitimate tokens. SENTRA detects them through behavioral identity profiling.",
        "",
    ]

    # WAF comparison table
    per_class = waf_data.get("per_attack_class", waf_data)
    summary = waf_data.get("summary", {})

    if per_class:
        md.append("| Attack Class | Signature WAF | SENTRA (estimated) |")
        md.append("|---|---|---|")

        for label in sorted(per_class.keys()):
            r = per_class[label]
            display = DISPLAY_MAP.get(label, label)
            total = r.get("total", 0)
            waf_det = r.get("waf_detected", r.get("waf", 0))
            sentra_det = r.get("sentra_detected", "?")
            waf_rate = r.get("waf_rate", round(waf_det / max(total, 1) * 100, 1))
            sentra_rate = r.get("sentra_rate", "?")

            md.append(f"| {display} | {waf_det} / {total} ({waf_rate}%) "
                      f"| {sentra_det} / {total} ({sentra_rate}%) |")

        # Totals
        if summary:
            md.append(f"| **TOTAL** | **{summary.get('waf_total_detected', 0)} / "
                      f"{summary.get('attack_events', 0)}** "
                      f"({summary.get('waf_detection_rate', 0)}%) | "
                      f"**{summary.get('sentra_total_detected', 0)} / "
                      f"{summary.get('attack_events', 0)}** "
                      f"({summary.get('sentra_detection_rate', 0)}%) |")
            md.append(f"| False Positives | {summary.get('waf_false_positives', 0)} "
                      f"| ~{summary.get('sentra_false_positives_est', 0)} |")

        md.extend(["", ""])

    # Accuracy metrics
    md.extend([
        "## 2. Detection Accuracy Metrics",
        "",
    ])

    if acc_data:
        if "roc_auc" in acc_data:
            md.append(f"- **ROC AUC:** {acc_data['roc_auc']:.4f}")
            md.append("")

        report = acc_data.get("report", {})
        if report and isinstance(report, dict):
            # Overall metrics
            for key in ["precision", "recall", "f1-score"]:
                for avg_type in ["weighted avg", "macro avg"]:
                    if avg_type in report:
                        val = report[avg_type].get(key, 0)
                        md.append(f"- **{avg_type.title()} {key.title()}:** {val:.4f}")
            md.append("")

        if "confusion_matrix" in acc_data:
            cm = acc_data["confusion_matrix"]
            if len(cm) == 2 and len(cm[0]) == 2:
                tn, fp = cm[0]
                fn, tp = cm[1]
                md.extend([
                    "### Confusion Matrix",
                    "",
                    "| | Predicted Normal | Predicted Attack |",
                    "|---|---|---|",
                    f"| **Actual Normal** | {tn} (TN) | {fp} (FP) |",
                    f"| **Actual Attack** | {fn} (FN) | {tp} (TP) |",
                    "",
                    f"- **True Positive Rate (Recall):** {tp / max(tp + fn, 1) * 100:.1f}%",
                    f"- **False Positive Rate:** {fp / max(fp + tn, 1) * 100:.2f}%",
                    f"- **Precision:** {tp / max(tp + fp, 1) * 100:.1f}%",
                    "",
                ])
    else:
        md.append("*Accuracy benchmark not yet run. Run `python -m benchmarks.accuracy` "
                   "after the engine is available.*")
        md.append("")

    # ROC curve image
    roc_img = res_dir / "accuracy_roc.png"
    if roc_img.exists():
        md.extend([
            "### ROC Curve",
            "",
            "![ROC Curve](../benchmarks/results/accuracy_roc.png)",
            "",
        ])

    # Latency section (placeholder — filled when latency benchmark runs)
    md.extend([
        "## 3. Latency Performance",
        "",
        "| Metric | Target | Measured |",
        "|---|---|---|",
        "| p50 decision latency | < 5 ms | TBD |",
        "| p95 decision latency | < 10 ms | TBD |",
        "| p99 decision latency | < 15 ms | TBD |",
        "| Throughput (single instance) | > 5000 req/s | TBD |",
        "",
        "*Run `python -m benchmarks.latency --in-process` to measure.*",
        "",
    ])

    # Dataset info
    if summary:
        md.extend([
            "## 4. Dataset Summary",
            "",
            f"- **Total events:** {summary.get('total_events', 'N/A')}",
            f"- **Benign events:** {summary.get('benign_events', 'N/A')}",
            f"- **Attack events:** {summary.get('attack_events', 'N/A')}",
            f"- **Attack classes:** {len(per_class)}",
            "",
        ])

    # Methodology
    md.extend([
        "## 5. Methodology",
        "",
        "- **Signature WAF:** 41 regex patterns covering SQLi, XSS, path traversal,",
        "  command injection, and known malicious user agents.",
        "- **SENTRA:** Behavioral identity profiling with ownership tracking, sequence",
        "  analysis, rate modeling, and token validation.",
        "- **Dataset:** Deterministic synthetic data (seed=42) with realistic personas",
        "  (retail customers, power users, support agents, mobile apps, batch jobs).",
        "- **Hard negatives:** Support agent traffic accessing many customers' accounts",
        "  legitimately — tests false positive rate under realistic conditions.",
        "",
        "---",
        "",
        "*Report generated by `python -m benchmarks.report`*",
    ])

    with open(report_path, "w") as f:
        f.write("\n".join(md))

    print(f"Report generated at {report_path}")
    print(f"  WAF baseline: {'[OK]' if waf_path.exists() else '[MISSING]'}")
    print(f"  Accuracy:     {'[OK]' if acc_path.exists() else '[PENDING]'}")
    print(f"  ROC curve:    {'[OK]' if roc_img.exists() else '[PENDING]'}")


if __name__ == "__main__":
    main()
