from datetime import datetime
from pathlib import Path
import yaml

from app.agents.base import AgentResult, build_trace


RULES_PATH = Path(__file__).resolve().parents[3] / "data" / "sample_rules" / "starter_rules.yaml"
PLAYBOOKS_PATH = Path(__file__).resolve().parents[3] / "data" / "sample_playbooks" / "starter_playbooks.yaml"
IOCS_PATH = Path(__file__).resolve().parents[3] / "data" / "sample_iocs" / "ioc_feed.json"


def normalize_event(event: dict) -> AgentResult:
    payload = event.get("payload", {})
    normalized = {
        "event_id": f"evt-{int(datetime.utcnow().timestamp()*1000)}",
        "timestamp": event["event_time"],
        "user": payload.get("user"),
        "src_ip": payload.get("src_ip"),
        "src_country": payload.get("src_country"),
        "host": payload.get("host"),
        "action": payload.get("action", event["event_type"]),
        "status": payload.get("status"),
        "process_name": payload.get("process_name"),
        "command_line": payload.get("command_line"),
        "destination_ip": payload.get("destination_ip"),
        "destination_domain": payload.get("destination_domain"),
        "bytes_out": payload.get("bytes_out", 0),
        "tags": payload.get("tags", []),
    }
    return AgentResult(normalized, build_trace("Normalization Agent", "EventIngestRequest", "NormalizedEvent", "Normalized raw event", [normalized["event_id"]]))


def run_detection(normalized: dict, recent_user_failures: int = 0) -> AgentResult:
    rules = yaml.safe_load(RULES_PATH.read_text())
    fired = []
    for rule in rules["rules"]:
        if rule["id"] == "successful-login-after-many-failures":
            if normalized.get("action") == "login" and normalized.get("status") == "success" and recent_user_failures >= rule["logic"]["min_prior_failures"]:
                fired.append(rule)
        elif rule["id"] == "encoded-powershell":
            cmd = (normalized.get("command_line") or "").lower()
            if "powershell" in (normalized.get("process_name") or "").lower() and "-enc" in cmd:
                fired.append(rule)
    return AgentResult({"rules_fired": fired}, build_trace("Detection Agent", "NormalizedEvent", "DetectionFinding", f"Rules fired: {len(fired)}", [normalized["event_id"]]))


def score_anomaly(normalized: dict, context: dict) -> AgentResult:
    score = 0
    reasons = []
    if normalized.get("src_country") and normalized["src_country"] not in context.get("known_countries", []):
        score += 35
        reasons.append("first-seen country login")
    if normalized.get("action") == "login" and context.get("recent_login_count", 0) > 10:
        score += 20
        reasons.append("user login spike")
    if normalized.get("bytes_out", 0) > context.get("bytes_baseline", 50000) * 4:
        score += 25
        reasons.append("unusual outbound bytes")
    confidence = min(1.0, 0.55 + score / 120)
    output = {
        "anomaly_score": min(100, score),
        "confidence": round(confidence, 2),
        "baseline_reference": context,
        "explanation": ", ".join(reasons) if reasons else "within baseline",
    }
    return AgentResult(output, build_trace("Anomaly Agent", "NormalizedEvent", "AnomalyFinding", output["explanation"], [normalized["event_id"]]))


def enrich_ioc(normalized: dict) -> AgentResult:
    import json
    feed = json.loads(IOCS_PATH.read_text())
    matches = []
    for item in feed["iocs"]:
        if item["type"] == "ip" and item["value"] in {normalized.get("src_ip"), normalized.get("destination_ip")}:
            matches.append(item)
        if item["type"] == "domain" and item["value"] == normalized.get("destination_domain"):
            matches.append(item)
    return AgentResult({"ioc_matches": matches}, build_trace("Enrichment Agent", "NormalizedEvent", "EnrichmentData", f"IOC matches: {len(matches)}", [normalized["event_id"]]))


def correlate_and_classify(normalized: dict, detection: dict, anomaly: dict, enrichment: dict) -> AgentResult:
    rules_fired = detection["rules_fired"]
    max_sev = max([r["severity"] for r in rules_fired], default=20)
    rule_conf = max([r["confidence"] for r in rules_fired], default=0.3)
    ioc_rep = max([m.get("reputation", 0) for m in enrichment["ioc_matches"]], default=0)
    corroborating = len(rules_fired) + len(enrichment["ioc_matches"]) + (1 if anomaly["anomaly_score"] > 0 else 0)
    risk = min(100, max_sev * 0.4 + rule_conf * 20 + anomaly["anomaly_score"] * 0.25 + ioc_rep * 20 + corroborating * 3)

    if risk >= 75:
        classification = "confirmed_incident"
    elif risk >= 50:
        classification = "likely_incident"
    elif risk >= 25:
        classification = "suspicious"
    else:
        classification = "benign"

    with PLAYBOOKS_PATH.open() as f:
        playbooks = yaml.safe_load(f)["playbooks"]
    playbook = next((p for p in playbooks if p["id"] == "account-compromise" and normalized.get("action") == "login"), playbooks[0])

    output = {
        "risk_score": round(risk, 2),
        "classification": classification,
        "playbook": playbook,
        "attack_mapping": {
            "tactic": "Credential Access",
            "technique": "T1110",
            "sub_technique": "T1110.001",
            "confidence": 0.82,
            "rationale": "Many failed logins followed by success",
        },
        "evidence_refs": [normalized["event_id"]] + [r["id"] for r in rules_fired],
    }
    return AgentResult(output, build_trace("Incident Classification Agent", "SignalsBundle", "CaseDecision", f"Classified as {classification}", output["evidence_refs"]))


def summarize_case(normalized: dict, decision: dict) -> AgentResult:
    summary = (
        f"User {normalized.get('user')} performed {normalized.get('action')} from {normalized.get('src_country')} "
        f"with risk score {decision['risk_score']} leading to classification {decision['classification']}."
    )
    return AgentResult({"summary": summary}, build_trace("Analyst Summary Agent", "CaseDecision", "AnalystSummary", "Generated deterministic summary", decision["evidence_refs"]))
