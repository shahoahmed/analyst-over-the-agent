from elasticsearch import ApiError, Elasticsearch, TransportError
from sklearn.ensemble import IsolationForest
from dotenv import load_dotenv
import numpy as np
import json
import os
import sys
from datetime import datetime
from pathlib import Path

load_dotenv()

OUTPUT_FILE = Path(__file__).parent / "scored_alerts.json"


def connect():
    """Build the Elastic client from .env. TLS certificates are verified by default."""
    missing = [k for k in ("ELASTIC_HOST", "ELASTIC_USER", "ELASTIC_PASSWORD") if not os.getenv(k)]
    if missing:
        sys.exit(f"Missing settings: {', '.join(missing)}. Copy .env.example to .env and fill it in.")

    options = {}
    if os.getenv("ELASTIC_VERIFY_CERTS", "true").strip().lower() == "false":
        print("WARNING: TLS certificate checks are off (ELASTIC_VERIFY_CERTS=false).")
        options = {"verify_certs": False, "ssl_show_warn": False}
    elif os.getenv("ELASTIC_CA_CERT"):
        options = {"ca_certs": os.getenv("ELASTIC_CA_CERT")}

    return Elasticsearch(
        os.getenv("ELASTIC_HOST"),
        basic_auth=(os.getenv("ELASTIC_USER"), os.getenv("ELASTIC_PASSWORD")),
        **options,
    )


def get_alerts(es):
    """Return the newest alerts. Errors are raised so a failed query never looks like 'no alerts'."""
    response = es.search(
        index=".alerts-security.alerts-default",
        query={"range": {"@timestamp": {"gte": "now-24h"}}},
        sort=[{"@timestamp": {"order": "desc"}}],
        size=100,
    )
    return response["hits"]["hits"]


def extract_features(alerts):
    features = []
    metadata = []
    for alert in alerts:
        src = alert["_source"]
        try:
            ts = src.get("@timestamp", "")
            hour = datetime.fromisoformat(ts.replace("Z", "+00:00")).hour if ts else 12
        except ValueError:
            hour = 12
        severity_map = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        severity = severity_map.get(src.get("kibana.alert.severity", "low"), 1)
        risk = float(src.get("kibana.alert.risk_score", 0))
        features.append([hour, severity, risk])
        metadata.append({
            "rule": src.get("kibana.alert.rule.name", "Unknown"),
            "severity": src.get("kibana.alert.severity", "unknown"),
            "risk_score": risk,
            "timestamp": ts
        })
    return np.array(features), metadata

def run_scorer():
    print("\n" + "="*55)
    print("AI ALERT SCORER - Isolation Forest")
    print(f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("="*55)
    
    try:
        alerts = get_alerts(connect())
    except (ApiError, TransportError) as e:
        sys.exit(f"Could not read alerts from Elastic: {e}")
    if not alerts:
        print("No alerts found in last 24 hours.")
        return
    
    print(f"Found {len(alerts)} alerts. Scoring with Isolation Forest...")
    features, metadata = extract_features(alerts)
    
    model = IsolationForest(contamination=0.2, random_state=42)
    predictions = model.fit_predict(features)
    scores = model.score_samples(features)
    normalized = 1 - (scores - scores.min()) / (scores.max() - scores.min() + 1e-9)
    
    results = []
    for i, meta in enumerate(metadata):
        results.append({
            **meta,
            "anomaly_score": round(float(normalized[i]), 3),
            "is_anomaly": bool(predictions[i] == -1)
        })
    
    results.sort(key=lambda x: x["anomaly_score"], reverse=True)
    
    print(f"\nTop Alerts by AI Anomaly Score:\n")
    for r in results:
        flag = "ANOMALY" if r["is_anomaly"] else "normal"
        print(f"[{flag}] Score: {r['anomaly_score']} | {r['rule']}")
        print(f"         Severity: {r['severity']} | Risk: {r['risk_score']} | {r['timestamp'][:19]}\n")
    
    with open(OUTPUT_FILE, "w") as f:
        json.dump(results[:5], f, indent=2)
    
    anomaly_count = sum(1 for r in results if r["is_anomaly"])
    print(f"Total alerts scored: {len(results)}")
    print(f"Flagged as anomalies: {anomaly_count}")
    print(f"Top 5 saved to scored_alerts.json for LLM triage")
    print("="*55)

if __name__ == "__main__":
    run_scorer()
