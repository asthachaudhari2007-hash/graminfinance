"""Run from project root:  python -m tests.eval_fraud          (rules only)
                           python -m tests.eval_fraud --llm    (hybrid, needs ANTHROPIC_API_KEY)"""
import json, sys
from pathlib import Path
from backend.fraud import check, check_hybrid

fn = check_hybrid if "--llm" in sys.argv else check
data = json.loads((Path(__file__).parent / "scam_testset.json").read_text(encoding="utf-8"))
tp = fp = tn = fn_ = 0; fps = []; misses = []
for d in data:
    r = fn(d["text"]); flagged = r["risk"] != "low"
    if d["scam"] and flagged: tp += 1
    elif d["scam"]: fn_ += 1; misses.append((r["score"], d["text"]))
    elif flagged: fp += 1; fps.append((r["score"], d["text"]))
    else: tn += 1
n = len(data); prec = tp / (tp + fp) if tp + fp else 0; rec = tp / (tp + fn_) if tp + fn_ else 0
print(f"Messages: {n}  |  Accuracy: {(tp+tn)/n:.0%}  Precision: {prec:.0%}  Recall (scams caught): {rec:.0%}  False alarms: {fp}")
print(f"Caught {tp}/{tp+fn_} scams, passed {tn}/{tn+fp} genuine messages")
for s, t in misses: print(f"  MISSED  [{s}] {t[:90]}")
for s, t in fps: print(f"  FALSE ALARM [{s}] {t[:90]}")
