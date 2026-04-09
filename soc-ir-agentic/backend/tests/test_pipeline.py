from app.services.pipeline import correlate_and_classify, enrich_ioc, normalize_event, run_detection, score_anomaly


def test_scenario_a_likely_incident_flow():
    event = {
        "source": "auth",
        "event_type": "login",
        "event_time": "2026-01-01T00:10:00Z",
        "payload": {
            "user": "alice",
            "action": "login",
            "status": "success",
            "src_country": "RU",
            "src_ip": "185.220.101.1",
            "host": "vpn-gw",
        },
    }
    n = normalize_event(event)
    d = run_detection(n.output, recent_user_failures=15)
    a = score_anomaly(n.output, {"known_countries": ["US"], "recent_login_count": 11, "bytes_baseline": 50000})
    e = enrich_ioc(n.output)
    c = correlate_and_classify(n.output, d.output, a.output, e.output)

    fired_ids = {r["id"] for r in d.output["rules_fired"]}
    assert "successful-login-after-many-failures" in fired_ids
    assert a.output["anomaly_score"] > 0
    assert c.output["classification"] in {"likely_incident", "confirmed_incident"}
    assert c.output["playbook"]["id"] == "account-compromise"


def test_encoded_powershell_rule():
    event = {
        "source": "edr",
        "event_type": "process_start",
        "event_time": "2026-01-01T00:00:00Z",
        "payload": {
            "user": "bob",
            "action": "process_start",
            "process_name": "powershell.exe",
            "command_line": "powershell.exe -enc aQBlAHgA",
        },
    }
    n = normalize_event(event)
    d = run_detection(n.output, recent_user_failures=0)
    fired_ids = {r["id"] for r in d.output["rules_fired"]}
    assert "encoded-powershell" in fired_ids
