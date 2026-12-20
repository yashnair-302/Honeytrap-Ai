"""Every weakness the agents can repair, played through the whole platform against the sample shop."""

import time

import pytest
from fastapi.testclient import TestClient

from backend.api import create_app
from backend.database import Database

from .conftest import LOCAL, make_settings, wait_for

ATTACKS = {
    "idor": ("IDOR", "GET /api/orders/:orderId", "routes/orders.js", "order.userId !== req.user.id"),
    "change": ("IDOR", "PUT /api/orders/:orderId/address", "routes/orders.js", "existingOrder.userId !== req.user.id"),
    "injection": ("SQL_INJECTION", "GET /api/products", "database/queries.js", "WHERE name LIKE ? ORDER BY id').all(`%${text}%`)"),
    "report": ("MISSING_ROLE", "GET /api/reports/customers", "routes/reports.js", "router.get('/customers', requireRole('admin'), "),
    "traversal": ("PATH_TRAVERSAL", "GET /api/guides/:name", "routes/guides.js", "join(guides, basename(req.params.name))"),
}


@pytest.fixture(scope="module")
def attacked(tmp_path_factory):
    settings = make_settings(tmp_path_factory.mktemp("weaknesses"), 380, twin_runtime="process")
    with TestClient(create_app(settings, Database(settings.database)), base_url="http://localhost", client=LOCAL) as client:
        client.post("/api/auth/local")
        application = client.post("/api/applications/demo").json()
        client.post(f"/api/applications/{application['id']}/run")
        wait_for(client, lambda: next(iter(client.get("/api/workflows").json()), None))
        twin = client.get(f"/api/applications/{application['id']}").json()["twin"]
        for scenario in [*ATTACKS][1:]:
            assert client.post(f"/api/twins/{twin['id']}/attack", json={"scenario": scenario}).status_code == 200
        end = time.monotonic() + 180
        while time.monotonic() < end and len([r for r in client.get("/api/remediations").json() if r["status"] == "VERIFIED"]) < len(ATTACKS):
            time.sleep(0.5)
        yield client


@pytest.mark.parametrize("scenario", ATTACKS)
def test_an_attack_on_the_decoy_ends_in_a_tested_patch(attacked, scenario):
    category, endpoint, file, fix = ATTACKS[scenario]
    investigation = next(i for i in attacked.get("/api/investigations").json() if i["category"] == category and i["endpoint"] == endpoint)
    assert investigation["status"] == "CONFIRMED"
    details = attacked.get(f"/api/investigations/{investigation['id']}").json()
    assert details["audit"]["facts"]["reproduced"] and details["audit"]["cwe"] == details["hypothesis"]["cwe"]
    remediation = attacked.get(f"/api/remediations/{details['remediation']['id']}/patch").json()
    assert (remediation["file"], fix in remediation["diff"]) == (file, True), remediation["diff"]
    row = next(r for r in attacked.get("/api/remediations").json() if r["id"] == details["remediation"]["id"])
    assert row["status"] == "VERIFIED" and row["verification"]["status"] == "PASSED" and row["decision"] is None


def test_one_pull_request_text_per_weakness(attacked):
    from agents.messages import PatchResult, Verdict, VerificationResult
    from agents.orchestrator.report import describe_pull_request

    titles = set()
    for i in attacked.get("/api/investigations").json():
        audit = attacked.get(f"/api/investigations/{i['id']}").json()["audit"]
        patch = PatchResult(summary="", problem=None, strategy="", source="", explanation="", file="a.js", function="f", start_line=1, original_code="", patched_code="", original_file="", files=[], regression_test=None, diff="")
        result = VerificationResult(summary="", status="PASSED")
        titles.add(describe_pull_request(Verdict.model_validate(audit), patch, result)[0])
    assert len(titles) == len(ATTACKS) and "[HONEYTRAP AI] Require the administrator role for reports/customers (CWE-862)" in titles
