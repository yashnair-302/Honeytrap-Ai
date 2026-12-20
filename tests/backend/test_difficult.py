"""The agents against code and visitors that are not like the demo. Every case here once fooled, or could have fooled, an agent."""

import asyncio
import json
import threading
import time

import pytest
from fastapi.testclient import TestClient

from agents.detective import DetectiveAgent, campaign
from agents.evolution import EvolutionAgent, measure, options_for, rank
from agents.toolbox import engine_tools
from agents.verification import judge
from backend.api import create_app
from backend.database import Database, HoneypotEvent, Twin
from backend.engine import Engine
from backend.settings import Settings
from cloud import stages

from .asl import Machine
from .conftest import LOCAL, make_settings, wait_for
from .difficult import OTHERS, SAFE, UNSEEN, UNSEEN_OTHERS, VULNERABLE, examine, services, write
from .test_cloud import aws  # noqa: F401  (a fixture)

NO_OWNER = next(c for c in VULNERABLE if c.name == "the query leaves the owner out")


@pytest.fixture(scope="module")
def bench(tmp_path_factory):
    """One engine in its own event loop, shared by all cases."""
    loop = asyncio.new_event_loop()
    threading.Thread(target=loop.run_forever, daemon=True).start()

    async def ignore(*_) -> None: ...

    directory = tmp_path_factory.mktemp("difficult")
    engine = Engine(make_settings(directory, 440, twin_runtime="process"), ignore)
    shared = services(engine_tools(engine))
    yield directory, shared, lambda work: asyncio.run_coroutine_threadsafe(work, loop).result(120)
    asyncio.run_coroutine_threadsafe(engine.stop(), loop).result(20)
    loop.call_soon_threadsafe(loop.stop)


@pytest.mark.parametrize("case", [*VULNERABLE, *SAFE, *UNSEEN, *OTHERS, *UNSEEN_OTHERS], ids=lambda c: f"{c.category}: {c.name}")
def test_the_verdict_and_the_repair_are_right(bench, case):
    directory, shared, run = bench
    name = "".join(c if c.isalnum() else "-" for c in f"{case.category}-{case.name}")
    verdict, repair, _ = run(examine(case, write(case, directory / name), shared, f"wf_{name}"))
    assert (verdict.status, repair) == (case.verdict, case.patch), verdict.root_cause


def test_the_auditor_looks_for_the_same_mistake_elsewhere(bench):
    directory, shared, run = bench
    case = next(c for c in VULNERABLE if c.name == "another account's profile")
    verdict, _, _ = run(examine(case, write(case, directory / "siblings"), shared, "wf_siblings"))
    found = {s["endpoint"]: (s["changes_record"], s["reproduced"]) for s in verdict.facts["siblings"]}
    assert found == {"GET /api/orders/:orderId": (False, True), "PUT /api/orders/:orderId/address": (True, True)}
    assert "2 other endpoints: GET /api/orders/:orderId, PUT" in verdict.root_cause


def test_an_endpoint_the_auditor_cannot_read_is_never_called_safe(bench):
    from agents.auditor import decide

    assert decide({"route_found": False, "unread_routes": 1}) == "INCONCLUSIVE"


# ---- A weakness without a safe automatic patch


def without_owner(tmp_path, monkeypatch):
    source = write(NO_OWNER, tmp_path / "shop")
    monkeypatch.setattr(Settings, "sample_source", property(lambda _: source.directory))


def test_a_person_gets_the_finding_when_no_patch_is_safe(tmp_path, monkeypatch):
    without_owner(tmp_path, monkeypatch)
    settings = make_settings(tmp_path, 400, twin_runtime="process")
    with TestClient(create_app(settings, Database(settings.database)), base_url="http://localhost", client=LOCAL) as client:
        client.post("/api/auth/local")
        application = client.post("/api/applications/demo").json()
        client.post(f"/api/applications/{application['id']}/run")
        workflow = wait_for(client, lambda: next(iter(client.get("/api/workflows").json()), None))
        assert (workflow["status"], workflow["state"], workflow["error"]) == ("NEEDS_HUMAN", "HUMAN_INTERVENTION_REQUIRED", None)
        [remediation] = client.get("/api/remediations").json()
        assert remediation["status"] == "NEEDS_HUMAN" and "orders.user_id" in remediation["error"]

        # The same visitor goes on. Each kind of probe is its own record, and together they are one story.
        twin = client.get(f"/api/applications/{application['id']}").json()["twin"]
        for scenario in ("enumeration", "admin"):
            client.post(f"/api/twins/{twin['id']}/attack", json={"scenario": scenario})
            wait_for_event(client, {"enumeration": "RESOURCE_ENUMERATION", "admin": "ADMINISTRATIVE_PROBE"}[scenario])
        found = {i["category"]: i for i in (client.get(f"/api/investigations/{i['id']}").json() for i in client.get("/api/investigations").json())}
        assert found["Unusual enumeration"]["hypothesis"]["cwe"] == "CWE-639"
        probe = found["Broken access control probe"]["hypothesis"]
        assert probe["severity"] == "HIGH" and any("Part of a series" in e["detail"] for e in probe["evidence"])


def wait_for_event(client, kind: str) -> None:
    for _ in range(200):
        if any(e["event_type"] == kind and e["status"] == "RECORDED" for e in client.get("/api/events").json()):
            return
        time.sleep(0.05)
    raise AssertionError(f"{kind} was not recorded")


def test_the_aws_workflow_ends_the_same_way(aws, tmp_path):  # noqa: F811
    _, store = aws
    visited = []

    def invoke(event):
        visited.append(event["stage"])
        return {"runId": event["runId"], "attempt": 1, "outcome": {"audit": "CONFIRMED", "remediate": "NEEDS_HUMAN"}.get(event["stage"], "OK")}

    assert Machine(invoke).run({"runId": "wf_person"}) == "Succeed:PersonNeeded"
    assert visited == ["begin", "detect", "research", "audit", "remediate"]
    assert Machine(lambda e: {"runId": e["runId"], "attempt": 1, "outcome": "TOO_WEAK"}).run({"runId": "wf_weak"}) == "Succeed:NoChangeNeeded"
    # The real stage, with an event that proves too little.
    event = visit(1, expected_owner=None, indicators=[{"rule": "r", "template": "CROSS_ACCOUNT_ACCESS", "severity": "HIGH"}])
    store.put("wf_stage", "request", {"event": event.public(), "history": [], "source": "", "revision": "", "consent": {}})
    store.create("wf_stage")
    assert stages.handler({"stage": "detect", "runId": "wf_stage", "attempt": 1}, None, store)["outcome"] == "TOO_WEAK"
    assert store.get("wf_stage")["status"] == "CLOSED"


# ---- Verification


def suite(*tests: tuple) -> dict:
    rows = [{"name": t[0], "passed": t[1], "error": t[2] if len(t) > 2 else None} for t in tests]
    return {"suite": "s", "total": len(rows), "passed": sum(t["passed"] for t in rows), "failed": sum(not t["passed"] for t in rows), "tests": rows}


ACCESS = suite(("User A can open 1", True), ("User A is refused 2", True), ("A made-up session is rejected", True))


def side(*attack: tuple, functional: dict | None = None) -> dict:
    return {"exploit": suite(*attack), "access": ACCESS, "functional": functional, "regression": None}


BEFORE = side(("User A can open 1", True), ("EXPLOIT: User A can open 2", True))


@pytest.mark.parametrize(
    "after, stopped",
    [
        (side(("User A can open 1", True), ("EXPLOIT: User A can open 2", False, "Received HTTP 403")), True),
        (side(("User A can open 1", True)), False),  # The attack never ran.
        (side(("User A can open 1", False), ("EXPLOIT: User A can open 2", False)), False),  # Nobody can open anything.
        (side(("User A can open 1", True), ("EXPLOIT: User A can open 2", False, "Received HTTP 500")), False),  # It crashed.
    ],
)
def test_an_attack_that_did_not_run_is_not_a_blocked_attack(after, stopped):
    assert judge(BEFORE, after, [], [])[1].passed is stopped


def test_a_patch_is_not_blamed_for_a_test_that_already_failed():
    attack = [("User A can open 1", True), ("EXPLOIT: User A can open 2", False, "Received HTTP 403")]
    old = {**BEFORE, "functional": suite(("works", True), ("old problem", False))}

    def check(now: dict):
        return next(c for c in judge(old, side(*attack, functional=now), [], []) if "own tests" in c.name)

    assert check(suite(("works", True), ("old problem", False))).passed
    assert "Broken by the patch: works" in check(suite(("works", False), ("old problem", False))).detail
    assert not check(suite(("old problem", True))).passed  # A test that disappeared did not pass.


def test_a_second_copy_of_a_known_scanner_finding_is_new():
    def scans(*lines: int) -> list[dict]:
        return [{"tool": "Semgrep", "status": "COMPLETED", "findings": [{"rule": "r", "file": "a.js", "line": n} for n in lines]}]

    assert judge(BEFORE, BEFORE, scans(1), scans(4))[-1].passed  # The same finding, moved by an inserted line.
    assert not judge(BEFORE, BEFORE, scans(1), scans(1, 9))[-1].passed


# ---- Detective and Evolution


def visit(number: int, **changes) -> HoneypotEvent:
    row = {
        "id": f"evt_{number:05}", "twin_id": "twin", "actor": "user_001", "source_ip": "198.51.100.7", "endpoint": "GET /api/orders/:orderId", "target_resource": f"order_{number}",
        "expected_owner": "user_001", "http_status": 200, "indicators": [], "classification": "NORMAL", "event_type": "NORMAL_ACTIVITY", "severity": "NONE", "user_agent": "Mozilla/5.0",
        "behaviour": {}, "simulated": False, "method": "GET", "path": "/api/orders/1", "created_at": f"2026-12-17T10:{number // 60:02}:{number % 60:02}.000Z",
    }  # fmt: skip
    return HoneypotEvent(**{**row, **changes})


def test_a_record_handed_to_someone_without_a_session_is_investigated():
    crossing = [{"rule": "r", "template": "CROSS_ACCOUNT_ACCESS", "severity": "HIGH"}]
    agent = DetectiveAgent(services({}))
    found = asyncio.run(agent.investigate(visit(1, actor=None, expected_owner="user_002", indicators=crossing), [], None))
    assert found.next_action == "START_AUDIT" and "not signed in" in found.explanation
    refused = asyncio.run(agent.investigate(visit(1, actor=None, expected_owner="user_002", http_status=401, indicators=crossing), [], None))
    assert refused.next_action == "RECORD_ONLY"


def test_a_story_contains_only_what_one_visitor_did_before_this_moment():
    history = [visit(1, event_type="ROUTE_ENUMERATION"), visit(2, event_type="SUSPICIOUS_INPUT", actor="user_002"), visit(3), visit(9, event_type="ADMINISTRATIVE_PROBE")]
    assert campaign(visit(5, event_type="SUSPICIOUS_RESOURCE_ACCESS"), history) == ["ROUTE_ENUMERATION", "SUSPICIOUS_RESOURCE_ACCESS"]


def advice(events, current, rejected=frozenset()):
    strategies = rank([Twin(id="twin", strategy="balanced")], {"twin": events})
    return EvolutionAgent._recommend(events, measure(events, [], []), strategies, current, "", rejected)


def test_evolution_learns_from_attackers_and_not_from_customers():
    own = [visit(n) for n in range(3)]
    assert not any("Alert after" in r.title for r in advice(own, {}))
    foreign = [visit(n, expected_owner=None) for n in range(5)]
    [alert] = [r for r in advice(foreign, {"enumerationThreshold": 8}) if r.change and "enumerationThreshold" in r.change]
    assert alert.title == "Alert after 5 different identifiers instead of 8" and alert.change == {"enumerationThreshold": 5}


def test_evolution_respects_a_no_and_survives_old_settings():
    events = [visit(1)]
    first = next(r for r in advice(events, {}) if r.area == "Synthetic records")
    second = next(r for r in advice(events, {}, frozenset({first.title})) if r.area == "Synthetic records")
    assert second.title != first.title
    assert advice(events, {"key": "removed-strategy"})
    assert options_for({"key": "removed-strategy", "enumerationThreshold": "many"})["rules"] == {"enumerationThreshold": 4}


def test_events_with_the_attack_text_are_still_rejected():
    from agents.messages import IncomingEvent

    good = {"rule": "suspicious-input", "template": "SUSPICIOUS_INPUT", "severity": "MEDIUM", "kind": "SQL_INJECTION"}
    raw = json.loads(json.dumps({"event_id": "evt_kind", "timestamp": "2026-12-17T10:00:00.000Z", "method": "GET", "path": "/", "endpoint": None, "source_ip": None, "user_agent": "", "actor": None, "target_resource": None, "expected_owner": None, "http_status": 200, "indicators": [good]}))
    assert IncomingEvent.model_validate(raw).indicators[0].kind == "SQL_INJECTION"
    with pytest.raises(ValueError):
        IncomingEvent.model_validate({**raw, "indicators": [{**good, "kind": "' OR 1=1 --"}]})
