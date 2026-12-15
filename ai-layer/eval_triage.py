"""Score llm_triage.py verdicts against a hand-labeled alert set.

Two conditions, same model and same system prompt:
  as_is     calls triage_alert() unmodified (rule name, severity, score, time)
  enriched  same message plus the raw Windows event fields

Usage: python eval_triage.py [--runs 5]
Ground truth and label reasons live in eval/labeled_alerts.json.
"""
import argparse
import json
import re
from collections import Counter
from datetime import datetime
from pathlib import Path

import ollama

from llm_triage import SOC_PROMPT, triage_alert

MODEL = "llama3.2"  # must match llm_triage.py
EVAL_DIR = Path(__file__).parent / "eval"
TP, FP = "TRUE POSITIVE", "FALSE POSITIVE"


def triage_enriched(alert, raw_event):
    fields = "\n".join(f"{k}: {v}" for k, v in raw_event.items())
    message = f"""Analyze this security alert:

Rule: {alert['rule']}
Severity: {alert['severity']}
Risk Score: {alert['risk_score']}
AI Anomaly Score: {alert.get('anomaly_score', 0)}
Timestamp: {alert['timestamp']}

Raw event fields:
{fields}"""
    response = ollama.chat(
        model=MODEL,
        messages=[
            {"role": "system", "content": SOC_PROMPT},
            {"role": "user", "content": message},
        ],
    )
    return response["message"]["content"]


def parse_verdict(text):
    """Return the verdict, or UNPARSED (which is scored as wrong)."""
    m = re.search(r"VERDICT\W*(TRUE|FALSE)\s+POSITIVE", text, re.IGNORECASE)
    return f"{m.group(1).upper()} POSITIVE" if m else "UNPARSED"


def mitre_correct(text, expected):
    line = re.search(r"MITRE.*", text, re.IGNORECASE)
    return bool(line and expected in line.group(0))


def summarize(rows, runs):
    c = Counter((r["label"], r["verdict"]) for r in rows)
    per_run = [sum(r["correct"] for r in rows if r["run"] == n) for n in range(1, runs + 1)]
    malicious = [r for r in rows if r["label"] == TP]
    return {
        "correct": sum(r["correct"] for r in rows),
        "total": len(rows),
        "accuracy": round(sum(r["correct"] for r in rows) / len(rows), 3),
        "correct_per_run": per_run,
        "attacks_caught": c[(TP, TP)],
        "attacks_dismissed": c[(TP, FP)],
        "benign_cleared": c[(FP, FP)],
        "benign_escalated": c[(FP, TP)],
        "unparsed": sum(r["verdict"] == "UNPARSED" for r in rows),
        "mitre_correct_on_attacks": sum(r["mitre_correct"] for r in malicious),
        "attack_verdicts": len(malicious),
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", type=int, default=5, help="repeats (model output varies)")
    runs = ap.parse_args().runs
    cases = json.loads((EVAL_DIR / "labeled_alerts.json").read_text())
    digest = next((m.digest for m in ollama.list().models
                   if m.model == f"{MODEL}:latest"), "unknown")
    started = datetime.now()
    output = {"model": MODEL, "digest": digest, "runs": runs, "alerts": len(cases),
              "started": started.isoformat(timespec="seconds"), "summary": {}, "results": []}

    for condition in ("as_is", "enriched"):
        rows = []
        for run in range(1, runs + 1):
            for c in cases:
                if condition == "as_is":
                    text = triage_alert(c["alert"])
                else:
                    text = triage_enriched(c["alert"], c["raw_event"])
                verdict = parse_verdict(text)
                rows.append({
                    "condition": condition, "run": run, "id": c["id"],
                    "label": c["label"], "verdict": verdict,
                    "correct": verdict == c["label"],
                    "mitre_correct": (mitre_correct(text, c["expected_mitre"])
                                      if c["expected_mitre"] else None),
                    "response": text,
                })
        output["results"] += rows
        s = output["summary"][condition] = summarize(rows, runs)

        print(f"\n=== {condition} | {MODEL} | {len(cases)} alerts x {runs} runs ===")
        for c in cases:
            mine = [r for r in rows if r["id"] == c["id"]]
            print(f"{c['id']}  truth={c['label']:<14}  correct {sum(r['correct'] for r in mine)}/{runs}"
                  f"  {c['alert']['rule']}")
        print(f"Accuracy: {s['correct']}/{s['total']} = {s['accuracy']:.0%}  per run (of {len(cases)}): {s['correct_per_run']}")
        print(f"Attacks caught {s['attacks_caught']}, dismissed {s['attacks_dismissed']} | "
              f"benign cleared {s['benign_cleared']}, escalated {s['benign_escalated']} | unparsed {s['unparsed']}")
        print(f"Correct MITRE ID on attacks: {s['mitre_correct_on_attacks']}/{s['attack_verdicts']}")

    path = EVAL_DIR / f"results_{started:%Y%m%d_%H%M%S}.json"
    path.write_text(json.dumps(output, indent=2), encoding="utf-8")
    print(f"\nRaw results: {path.relative_to(Path(__file__).parent)}")


if __name__ == "__main__":
    main()
