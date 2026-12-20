"""The sample website from the first click to a person's decision, through the HTTP API only."""

import time

import pytest

from .conftest import wait_for

PORT_OFFSET = 0
ORDER = [
    "SOURCE_RECEIVED", "SOURCE_ANALYSIS_STARTED", "APPLICATION_BLUEPRINT_CREATED", "TWIN_GENERATION_STARTED", "TWIN_GENERATED",
    "TWIN_VALIDATION_STARTED", "TWIN_VALIDATION_PASSED", "HONEYPOT_ACTIVE", "SUSPICIOUS_EVENT_RECEIVED", "DETECTIVE_ANALYSIS_STARTED",
    "HYPOTHESIS_CREATED", "THREAT_INTELLIGENCE_RETRIEVED", "AUDIT_STARTED", "VULNERABILITY_CONFIRMED", "REMEDIATION_STARTED", "PATCH_CREATED",
    "VERIFICATION_STARTED", "VERIFICATION_PASSED", "LOCAL_PATCH_SAVED", "AWAITING_HUMAN_APPROVAL", "EVOLUTION_ANALYSIS_STARTED",
    "EVOLUTION_RECOMMENDATION_CREATED",
]  # fmt: skip


@pytest.fixture(scope="module")
def run(platform):
    client, _ = platform
    application = client.post("/api/applications/demo").json()
    assert client.post(f"/api/applications/{application['id']}/run").status_code == 202
    workflow = wait_for(client, lambda: next((w for w in client.get("/api/workflows").json() if w["application_id"] == application["id"]), None))
    return client, application, workflow


def test_the_workflow_passes_every_stage_in_order(run):
    _, _, workflow = run
    assert [s["state"] for s in workflow["timeline"]] == ORDER
    assert workflow["status"] == "AWAITING_APPROVAL"


def test_the_finding_is_backed_by_source_and_test_evidence(run):
    client, _, workflow = run
    investigation = client.get(f"/api/investigations/{workflow['investigation_id']}").json()
    audit = investigation["audit"]
    assert (audit["status"], audit["cwe"], audit["file"], audit["function"]) == ("CONFIRMED", "CWE-639", "routes/orders.js", "getOrderById")
    assert any("Semgrep independently flagged routes/orders.js" in e for e in audit["evidence"])
    assert investigation["hypothesis"]["proof"] is False
    references = investigation["intelligence"]["references"]
    assert any("CWE-639" in r["cwe"] for r in references) and all(r["url"].startswith("https://") for r in references)


def test_the_patch_is_verified_and_downloadable(run):
    client, _, _ = run
    [remediation] = client.get("/api/remediations").json()
    assert remediation["verification"] == {"status": "PASSED", "passed": 21, "total": 21}
    patch = client.get(f"/api/remediations/{remediation['id']}/patch/download")
    assert patch.headers["content-disposition"].endswith('.patch"') and "+  if (order.userId !== req.user.id) {" in patch.text
    report = client.get(f"/api/remediations/{remediation['id']}/report/download").text
    assert "Waiting for a person" in report and "The same attack fails after the patch | Yes" in report


def test_a_person_decides_and_nothing_is_merged(run):
    client, _, workflow = run
    [remediation] = client.get("/api/remediations").json()
    assert client.post("/api/pull-requests/create", json={"remediation_id": remediation["id"]}).status_code == 409
    decided = client.post(f"/api/remediations/{remediation['id']}/decision", json={"approve": True}).json()
    assert (decided["decision"], decided["vulnerability"]["remediation_status"]) == ("APPROVED", "APPROVED")
    assert client.post(f"/api/remediations/{remediation['id']}/decision", json={"approve": False}).status_code == 409
    assert client.get(f"/api/workflows/{workflow['id']}").json()["state"] == "PATCH_APPROVED"


def test_an_attack_the_original_already_blocks_is_not_confirmed(run):
    client, application, _ = run
    twin = client.get(f"/api/applications/{application['id']}").json()["twin"]
    client.post(f"/api/twins/{twin['id']}/attack", json={"scenario": "profile"})
    for _ in range(200):
        found = [i for i in client.get("/api/investigations").json() if i["endpoint"] == "GET /api/users/:userId"]
        if found and found[0]["status"] not in ("OPEN", "INVESTIGATING"):
            break
        time.sleep(0.2)
    assert found[0]["status"] == "NOT_CONFIRMED"
    assert len(client.get("/api/vulnerabilities").json()) == 1


def test_probes_are_recorded_without_an_audit(run):
    client, application, _ = run
    twin = client.get(f"/api/applications/{application['id']}").json()["twin"]
    for scenario in ("denials", "enumeration", "admin"):
        client.post(f"/api/twins/{twin['id']}/attack", json={"scenario": scenario})
    time.sleep(2)
    recorded = {i["category"] for i in client.get("/api/investigations").json() if i["status"] == "RECORDED"}
    assert {"Repeated refused requests", "Unusual enumeration", "Broken access control probe"} <= recorded


def test_an_approved_recommendation_shapes_only_the_next_twin(run):
    client, application, _ = run
    report = client.post("/api/evolution/analyze", json={"application_id": application["id"]}).json()
    assert report["metrics"]["detectionPrecision"] == 0.5
    pending = [r for r in client.get("/api/evolution/recommendations").json() if r["status"] == "PENDING" and r["change"]]
    assert pending, "a change of strategy should be proposed after one run"
    client.post(f"/api/evolution/recommendations/{pending[0]['id']}/approve")
    strategy = client.get(f"/api/applications/{application['id']}").json()["strategy"]
    assert pending[0]["change"].items() <= strategy.items()


def test_agents_record_their_runs_and_tools(run):
    client, _, _ = run
    agents = {a["id"]: a for a in client.get("/api/dashboard/agents").json()}
    assert len(agents) == 8 and all(a["executions"] for a in agents.values())
    auditor = client.get("/api/agents/AUDITOR/executions").json()[-1]
    assert [t["tool"] for t in auditor["tools"]] == ["audit.inspect", "scan.source"]
    assert agents["DETECTIVE"]["tools"] == [] and "github.open_pull_request" in agents["ORCHESTRATOR"]["tools"]


def test_the_shield_turns_the_attack_into_a_rule_that_stops_it(run):
    import httpx

    client, application, _ = run
    twin = client.get(f"/api/applications/{application['id']}").json()["twin"]
    shield = client.get(f"/api/honeypots/{twin['id']}/shield").json()
    assert shield["available"], shield
    owner = next(r for r in shield["proposed"] if r["kind"] == "owner")
    assert owner["proof"]["passed"], owner["proof"]
    assert client.post(f"/api/honeypots/{twin['id']}/shield/{owner['id']}/decision", json={"approve": True}).status_code == 200
    assert [r["id"] for r in client.get(f"/api/honeypots/{twin['id']}/shield").json()["active"]] == [owner["id"]]
    view = client.get(f"/api/twins/{twin['id']}").json()
    # The decoy's own made-up customers: one signs in and asks for the other's order.
    first, second = [a for a in view["accounts"] if a["owns"].get("orders")][:2]
    with httpx.Client(base_url=view["url"]) as decoy:
        assert decoy.post("/api/auth/login", json={"email": first["identity"], "password": first["password"]}).status_code == 200
        assert decoy.get(f"/api/orders/{second['owns']['orders'][0]}").status_code == 403, "another account's order is refused in front of the application"
        assert decoy.get(f"/api/orders/{first['owns']['orders'][0]}").status_code == 200, "their own order still opens"
    audit = [a["action"] for a in client.get("/api/audit-log").json()]
    assert "SHIELD_RULE_APPROVED" in audit


def test_reset_removes_everything_the_demo_created(run):
    client, _, _ = run
    application = client.post("/api/sample/reset").json()
    assert application["analysis_status"] == "NOT_ANALYZED"
    assert client.get("/api/twins").json() == [] and client.get("/api/events").json() == []
    assert client.get("/api/dashboard/overview").json()["active_honeypots"] == 0
