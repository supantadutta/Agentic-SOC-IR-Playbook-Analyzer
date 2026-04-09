from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.api.deps import user_context, user_failure_counter
from app.db.session import get_db
from app.models.entities import Case, DetectionRule, Event, Finding, Playbook, ResponseAction
from app.schemas.event import EventIngestRequest
from app.services.pipeline import correlate_and_classify, enrich_ioc, normalize_event, run_detection, score_anomaly, summarize_case

router = APIRouter()


@router.post("/events/ingest")
def ingest_event(payload: EventIngestRequest, db: Session = Depends(get_db)):
    raw = payload.model_dump(mode="json")
    n = normalize_event(raw)

    user = n.output.get("user") or "anonymous"
    if n.output.get("action") == "login" and n.output.get("status") == "failure":
        user_failure_counter[user] += 1
    if n.output.get("action") == "login":
        user_context[user]["recent_login_count"] += 1

    detection = run_detection(n.output, recent_user_failures=user_failure_counter[user])
    anomaly = score_anomaly(n.output, user_context[user])
    enrichment = enrich_ioc(n.output)
    decision = correlate_and_classify(n.output, detection.output, anomaly.output, enrichment.output)
    summary = summarize_case(n.output, decision.output)

    event = Event(source=payload.source, event_type=payload.event_type, event_time=payload.event_time, raw_event=raw, normalized_event=n.output)
    db.add(event)
    db.flush()

    finding = Finding(
        finding_type="compound",
        title=f"Detection for {user}",
        severity=max([r["severity"] for r in detection.output["rules_fired"]], default=20),
        confidence=anomaly.output["confidence"],
        risk_score=decision.output["risk_score"],
        evidence={
            "detection": detection.output,
            "anomaly": anomaly.output,
            "enrichment": enrichment.output,
            "traces": [n.audit_trace, detection.audit_trace, anomaly.audit_trace, enrichment.audit_trace, decision.audit_trace, summary.audit_trace],
        },
        attack_mapping=decision.output["attack_mapping"],
        playbook_name=decision.output["playbook"]["name"],
        classification=decision.output["classification"],
    )
    db.add(finding)
    db.flush()

    case = Case(
        finding_id=finding.id,
        classification=decision.output["classification"],
        summary=summary.output["summary"],
        evidence_refs=decision.output["evidence_refs"],
        status="open",
    )
    db.add(case)
    db.commit()

    return {"event_id": event.id, "finding_id": finding.id, "case_id": case.id, "classification": case.classification}


@router.get("/events")
def list_events(db: Session = Depends(get_db)):
    return db.query(Event).all()


@router.get("/events/{event_id}")
def get_event(event_id: int, db: Session = Depends(get_db)):
    obj = db.get(Event, event_id)
    if not obj:
        raise HTTPException(404, "event not found")
    return obj


@router.get("/detections")
def list_detections(db: Session = Depends(get_db)):
    return db.query(DetectionRule).all()


@router.post("/detections")
def create_detection(payload: dict, db: Session = Depends(get_db)):
    d = DetectionRule(**payload)
    db.add(d)
    db.commit()
    return d


@router.put("/detections/{detection_id}")
def update_detection(detection_id: int, payload: dict, db: Session = Depends(get_db)):
    obj = db.get(DetectionRule, detection_id)
    if not obj:
        raise HTTPException(404, "detection not found")
    for k, v in payload.items():
        setattr(obj, k, v)
    db.commit()
    return obj


@router.post("/detections/test")
def test_detection(payload: dict):
    return {"result": "ok", "matched": bool(payload.get("event"))}


@router.get("/playbooks")
def list_playbooks(db: Session = Depends(get_db)):
    return db.query(Playbook).all()


@router.post("/playbooks")
def create_playbook(payload: dict, db: Session = Depends(get_db)):
    p = Playbook(**payload)
    db.add(p)
    db.commit()
    return p


@router.put("/playbooks/{playbook_id}")
def update_playbook(playbook_id: int, payload: dict, db: Session = Depends(get_db)):
    obj = db.get(Playbook, playbook_id)
    if not obj:
        raise HTTPException(404, "playbook not found")
    for k, v in payload.items():
        setattr(obj, k, v)
    db.commit()
    return obj


@router.post("/playbooks/test")
def test_playbook(payload: dict):
    return {"result": "ok", "selected": payload.get("name")}


@router.get("/findings")
def list_findings(db: Session = Depends(get_db)):
    return db.query(Finding).all()


@router.get("/findings/{finding_id}")
def get_finding(finding_id: int, db: Session = Depends(get_db)):
    obj = db.get(Finding, finding_id)
    if not obj:
        raise HTTPException(404, "finding not found")
    return obj


@router.get("/cases")
def list_cases(db: Session = Depends(get_db)):
    return db.query(Case).all()


@router.get("/cases/{case_id}")
def get_case(case_id: int, db: Session = Depends(get_db)):
    obj = db.get(Case, case_id)
    if not obj:
        raise HTTPException(404, "case not found")
    return obj


@router.post("/cases/{case_id}/escalate")
def escalate_case(case_id: int, db: Session = Depends(get_db)):
    obj = db.get(Case, case_id)
    if not obj:
        raise HTTPException(404, "case not found")
    obj.classification = "confirmed_incident"
    obj.status = "escalated"
    db.commit()
    return obj


@router.post("/cases/{case_id}/status")
def set_case_status(case_id: int, payload: dict, db: Session = Depends(get_db)):
    obj = db.get(Case, case_id)
    if not obj:
        raise HTTPException(404, "case not found")
    obj.status = payload.get("status", obj.status)
    db.commit()
    return obj


@router.post("/cases/{case_id}/actions")
def add_case_action(case_id: int, payload: dict, db: Session = Depends(get_db)):
    if not db.get(Case, case_id):
        raise HTTPException(404, "case not found")
    action = ResponseAction(case_id=case_id, **payload)
    db.add(action)
    db.commit()
    return action


@router.get("/analytics/summary")
def analytics_summary(db: Session = Depends(get_db)):
    findings = db.query(Finding).all()
    return {
        "total_events": db.query(Event).count(),
        "active_findings": len([f for f in findings if f.status == "open"]),
        "likely_incidents": len([f for f in findings if f.classification == "likely_incident"]),
        "confirmed_incidents": len([f for f in findings if f.classification == "confirmed_incident"]),
    }


@router.get("/analytics/attack-matrix")
def attack_matrix(db: Session = Depends(get_db)):
    return [{"technique": f.attack_mapping.get("technique"), "count": 1} for f in db.query(Finding).all()]


@router.get("/analytics/anomalies")
def anomalies(db: Session = Depends(get_db)):
    return [{"finding_id": f.id, "anomaly": f.evidence.get("anomaly")} for f in db.query(Finding).all()]


@router.get("/analytics/risk-trends")
def risk_trends(db: Session = Depends(get_db)):
    return [{"finding_id": f.id, "risk": f.risk_score} for f in db.query(Finding).all()]
