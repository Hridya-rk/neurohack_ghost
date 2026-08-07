import json
import argparse
from pathlib import Path

try:
    from engine import DetectionEngine
except ImportError:
    class DetectionEngine:
        def score(self, event):
            return {"decision": "ALLOW", "risk_score": 0.0, "labels": []}

def run_in_process(events):
    engine = DetectionEngine()
    # Warm up exactly like the gateway does at startup -- without this BOLA/BFLA have
    # no ownership/role history at all and would never fire, understating recall badly.
    benign_path = Path("fixtures/benign_events.jsonl")
    if benign_path.exists():
        with open(benign_path, "r") as f:
            benign_events = [json.loads(line) for line in f if line.strip()]
        stats = engine.warmup(benign_events)
        print(f"Warmup: {stats.get('events_processed', 0)} benign events")

    verdicts = {}
    for e in events:
        eid = e.get("event_id")
        if not eid:
            continue
        verdict = engine.score(e)
        verdicts[eid] = verdict
        # Mirror the live gateway: it only calls the real upstream (and thus only
        # observes a real response) for ALLOW/MONITOR -- a blocked/challenged/throttled
        # request never reaches it. Fixture events carry a baked-in "upstream" field
        # regardless of our decision, so without this an attacker's own inflated
        # responses would poison baselines with data the live gateway never sees.
        observe_event = e
        if verdict.get("decision") not in ("ALLOW", "MONITOR"):
            observe_event = dict(e)
            observe_event["upstream"] = {}
        try:
            engine.observe(observe_event, verdict)
        except Exception:
            pass
    return verdicts

def run_fixture(events):
    path = Path("fixtures/sample_verdicts.json")
    if not path.exists():
        print(f"Fixture {path} not found.")
        return {}
    with open(path, "r") as f:
        data = json.load(f)
    return {v["event_id"]: v for v in data if "event_id" in v}

def run_gateway(events):
    print("Gateway mode not implemented without httpx.")
    return {}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["in-process", "gateway", "fixture"], default="in-process")
    args = parser.parse_args()

    events = []
    events_path = Path("fixtures/mixed_events.jsonl")
    if events_path.exists():
        with open(events_path, "r") as f:
            for line in f:
                if line.strip():
                    events.append(json.loads(line))

    labels_map = {}
    labels_path = Path("fixtures/labels.csv")
    if labels_path.exists():
        with open(labels_path, "r") as f:
            for line in f:
                parts = line.strip().split(",")
                if len(parts) >= 2 and parts[0] != "event_id":
                    labels_map[parts[0]] = parts[1]

    if args.mode == "in-process":
        verdicts = run_in_process(events)
    elif args.mode == "fixture":
        verdicts = run_fixture(events)
    else:
        verdicts = run_gateway(events)

    y_true = []
    y_scores = []
    y_pred = []
    y_true_labels = []
    y_pred_labels = []
    
    for e in events:
        eid = e.get("event_id")
        if not eid: continue
        
        true_label = labels_map.get(eid, "") or "NORMAL"
        v = verdicts.get(eid, {"risk_score": 0.0, "labels": []})
        
        y_true_labels.append(true_label)
        
        pred_label = v.get("labels", ["NORMAL"])[0] if v.get("labels") else "NORMAL"
        y_pred_labels.append(pred_label)
        
        y_true.append(1 if true_label != "NORMAL" else 0)
        y_scores.append(v.get("risk_score", 0.0))
        y_pred.append(1 if v.get("risk_score", 0.0) >= 0.5 else 0)

    out_dir = Path("benchmarks/results")
    out_dir.mkdir(parents=True, exist_ok=True)

    try:
        from sklearn.metrics import classification_report, confusion_matrix, roc_curve, auc
        import matplotlib.pyplot as plt
        
        # We need at least one class of each for some metrics to not fail
        if len(set(y_true)) > 1:
            report = classification_report(y_true, y_pred, output_dict=True, zero_division=0)
            cm = confusion_matrix(y_true, y_pred).tolist()
            
            fpr, tpr, _ = roc_curve(y_true, y_scores)
            roc_auc = auc(fpr, tpr)
            
            plt.figure()
            plt.plot(fpr, tpr, color='darkorange', lw=2, label=f'ROC curve (area = {roc_auc:.2f})')
            plt.plot([0, 1], [0, 1], color='navy', lw=2, linestyle='--')
            plt.xlim([0.0, 1.0])
            plt.ylim([0.0, 1.05])
            plt.xlabel('False Positive Rate')
            plt.ylabel('True Positive Rate')
            plt.title('Receiver Operating Characteristic')
            plt.legend(loc="lower right")
            
            plt.savefig(out_dir / "accuracy_roc.png")
        else:
            report = {}
            cm = []
            roc_auc = 0.0
            
        results = {
            "report": report,
            "confusion_matrix": cm,
            "roc_auc": roc_auc
        }
        with open(out_dir / "accuracy.json", "w") as f:
            json.dump(results, f, indent=2)
            
        print("Accuracy benchmark complete. Results saved to benchmarks/results/")
        print("Confusion Matrix:", cm)
        
    except ImportError:
        print("scikit-learn or matplotlib not installed. ASCII fallback:")
        tp = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 1)
        fp = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 1)
        tn = sum(1 for t, p in zip(y_true, y_pred) if t == 0 and p == 0)
        fn = sum(1 for t, p in zip(y_true, y_pred) if t == 1 and p == 0)
        
        print(f"TP: {tp}, FP: {fp}, TN: {tn}, FN: {fn}")
        
        results = {
            "confusion_matrix": [[tn, fp], [fn, tp]],
            "fallback": True
        }
        with open(out_dir / "accuracy.json", "w") as f:
            json.dump(results, f, indent=2)

if __name__ == "__main__":
    main()
