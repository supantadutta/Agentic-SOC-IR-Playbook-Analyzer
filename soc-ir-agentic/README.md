# Agentic SOC IR Playbook Analyzer

Production-style prototype of an explainable SOC incident-response platform.

## Stack
- FastAPI + SQLAlchemy + Alembic + PostgreSQL
- React + TypeScript + Tailwind
- Data-driven detections/playbooks in YAML and IOC feed in JSON

## Run with Docker
```bash
cd soc-ir-agentic
docker compose up --build
```

Backend: http://localhost:8000/docs  
Frontend: http://localhost:5173

## Local backend dev
```bash
cd soc-ir-agentic/backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

## End-to-end demo (Scenario A)
Post 15 login failures then one success from unseen country.
```bash
curl -X POST http://localhost:8000/api/events/ingest -H "Content-Type: application/json" -d '{"source":"auth","event_type":"login","event_time":"2026-01-01T00:00:00Z","payload":{"user":"alice","action":"login","status":"failure","src_country":"US","src_ip":"10.0.0.1","host":"vpn"}}'
```
Repeat failures, then:
```bash
curl -X POST http://localhost:8000/api/events/ingest -H "Content-Type: application/json" -d '{"source":"auth","event_type":"login","event_time":"2026-01-01T00:10:00Z","payload":{"user":"alice","action":"login","status":"success","src_country":"RU","src_ip":"185.220.101.1","host":"vpn"}}'
```

## Testing
```bash
cd soc-ir-agentic/backend
pytest
```
