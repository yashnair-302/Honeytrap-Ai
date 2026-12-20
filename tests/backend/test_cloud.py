"""The AWS code without AWS: moto stands in for DynamoDB, S3 and EventBridge, and the rest is the real thing."""

import base64
import gzip
import json
import threading
import time

import boto3
import pytest
from fastapi.testclient import TestClient
from moto import mock_aws

from backend.api import create_app
from backend.database import Database
from cloud import ingest, stages
from cloud.archive import pack, unpack
from cloud.config import CloudConfig
from cloud.connect import Cloud
from cloud.decoys import FargateDecoys
from cloud.investigations import CloudInvestigations
from cloud.runs import RunStore

from .asl import DEFINITION, Machine
from .conftest import LOCAL, make_settings, wait_for

REGION = "ap-southeast-2"


@pytest.fixture(scope="module")
def aws(tmp_path_factory):
    patch = pytest.MonkeyPatch()
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        patch.setenv(name, "testing")
    patch.setattr(stages, "WORK", tmp_path_factory.mktemp("lambda"))
    with mock_aws():
        config = CloudConfig(region=REGION, table="runs", bucket="artifacts", bus="honeytrap")
        boto3.client("dynamodb", region_name=REGION).create_table(
            TableName="runs", BillingMode="PAY_PER_REQUEST", KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}, {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[{"AttributeName": n, "AttributeType": "S"} for n in ("pk", "sk")],
        )  # fmt: skip
        boto3.client("s3", region_name=REGION).create_bucket(Bucket="artifacts", CreateBucketConfiguration={"LocationConstraint": REGION})
        boto3.client("events", region_name=REGION).create_event_bus(Name="honeytrap")
        yield config, RunStore(config)
    patch.undo()


class Bus:
    """Accepts events as EventBridge does, and starts the state machine for a requested investigation."""

    def __init__(self, store: RunStore) -> None:
        self.entries: list[dict] = []
        self.machines: dict[str, Machine] = {}
        self._store = store

    def put_events(self, Entries: list[dict]) -> dict:  # noqa: N803
        self.entries += Entries
        for entry in Entries:
            if (entry["Source"], entry["DetailType"]) == ("honeytrap.platform", "InvestigationRequested"):
                detail = json.loads(entry["Detail"])
                machine = self.machines[detail["runId"]] = Machine(lambda event: stages.handler(event, None, self._store))
                threading.Thread(target=machine.run, args=(detail,), daemon=True).start()
        return {"FailedEntryCount": 0, "Entries": [{} for _ in Entries]}

    def send_task_success(self, taskToken: str, output: str) -> None:  # noqa: N803
        self.machines[json.loads(output)["runId"]].send_task_success(taskToken, output)


@pytest.fixture(scope="module")
def platform_on_aws(aws, tmp_path_factory):
    config, store = aws
    settings = make_settings(tmp_path_factory.mktemp("cloud"), 100, twin_runtime="process")
    bus = Bus(store)
    cloud = Cloud(config, CloudInvestigations(config, store, events=bus, states=bus, pause=0.1))
    with TestClient(create_app(settings, Database(settings.database), cloud=cloud), base_url="http://localhost", client=LOCAL) as client:
        client.post("/api/auth/local")
        application = client.post("/api/applications/demo").json()
        client.post(f"/api/applications/{application['id']}/run")
        workflow = wait_for(client, lambda: next((w for w in client.get("/api/workflows").json() if w["application_id"] == application["id"]), None))
        yield client, bus, workflow, application


def test_an_investigation_runs_through_the_real_state_machine(platform_on_aws):
    client, bus, workflow, _ = platform_on_aws
    assert workflow["status"] == "AWAITING_APPROVAL", workflow["error"]
    assert bus.machines[workflow["id"]].visited == ["Begin", "Detect", "IsItWorthAnAudit", "ResearchThreats", "AuditSource", "IsConfirmed", "WritePatch", "IsThereAPatch", "VerifyPatch", "DidItPass", "WaitForAPerson"]
    [remediation] = client.get("/api/remediations").json()
    assert remediation["verification"] == {"status": "PASSED", "passed": 21, "total": 21}
    assert "states/home" in workflow["execution"] and workflow["summary"]
    agents = {a["id"]: a["executions"] for a in client.get("/api/dashboard/agents").json()}
    assert all(agents[name] for name in ("DETECTIVE", "THREAT_INTELLIGENCE", "AUDITOR", "REMEDIATION", "VERIFICATION"))


def test_the_execution_waits_for_a_person_and_then_ends(platform_on_aws):
    client, bus, workflow, _ = platform_on_aws
    machine = bus.machines[workflow["id"]]
    assert machine.result is None
    [remediation] = client.get("/api/remediations").json()
    client.post(f"/api/remediations/{remediation['id']}/decision", json={"approve": True})
    for _ in range(100):
        if machine.result:
            break
        time.sleep(0.05)
    assert machine.result == "Succeed:Approved"


def test_a_safe_endpoint_ends_without_a_patch(platform_on_aws):
    client, bus, _, application = platform_on_aws
    twin = client.get(f"/api/applications/{application['id']}").json()["twin"]
    client.post(f"/api/twins/{twin['id']}/attack", json={"scenario": "profile"})
    workflow = wait_for(client, lambda: next((w for w in client.get("/api/workflows").json() if w["state"] == "VULNERABILITY_NOT_CONFIRMED"), None), {"CLOSED"})
    assert bus.machines[workflow["id"]].result == "Succeed:NoChangeNeeded"


def test_a_failing_stage_is_recorded_with_its_reason(aws):
    _, store = aws
    store.put("wf_broken", "request", {"event": {"id": "evt_x"}, "history": [], "source": "missing", "revision": "", "consent": {}})
    store.create("wf_broken")

    def invoke(event):
        if event["stage"] == "detect":
            raise RuntimeError("The decoy event is incomplete")
        return stages.handler(event, None, store)

    assert Machine(invoke).run({"runId": "wf_broken"}) == "Fail:Failed"
    run = store.get("wf_broken")
    assert (run["status"], run["error"]) == ("FAILED", "The decoy event is incomplete")


def test_steps_cannot_be_skipped_on_aws_either(aws):
    _, store = aws
    store.create("wf_order")
    with pytest.raises(Exception, match="cannot go from"):
        store.move("wf_order", "VERIFICATION_PASSED", "VERIFICATION", "No")


def test_every_task_has_a_catch_and_the_model_never_decides():
    tasks = {n: s for n, s in DEFINITION["States"].items() if s["Type"] == "Task"}
    assert all("Catch" in s for n, s in tasks.items() if n != "RecordFailure")
    assert DEFINITION["States"]["IsConfirmed"]["Default"] == "NoChangeNeeded"
    assert DEFINITION["States"]["DidItPass"]["Default"] == "PersonNeeded"


# ---- Events

EVENT = {
    "event_id": "evt_cloud1", "timestamp": "2026-12-17T10:00:00.000Z", "method": "GET", "path": "/api/orders/order_202", "endpoint": "GET /api/orders/:orderId",
    "source_ip": "198.51.100.7", "user_agent": "test", "actor": "user_001", "target_resource": "order_202", "expected_owner": "user_002", "http_status": 200,
    "indicators": [{"rule": "cross-account-get-orders", "template": "CROSS_ACCOUNT_ACCESS", "severity": "HIGH"}],
}  # fmt: skip


def test_events_arrive_from_fargate_logs_and_from_signed_requests(aws):
    config, store = aws
    bus = Bus(store)
    lines = [{"type": "event", "twinId": "twin_a", "event": EVENT}, {"type": "event", "twinId": "twin_a", "event": {**EVENT, "event_id": "evt_bad", "cookie": "x"}}, {"type": "ready", "port": 8080}]
    data = {"logEvents": [{"message": json.dumps(line)} for line in lines] + [{"message": "not json"}]}
    logs = {"awslogs": {"data": base64.b64encode(gzip.compress(json.dumps(data).encode())).decode()}}
    assert ingest.handler(logs, None, config, store, bus) == {"stored": 1}
    assert ingest.handler(logs, None, config, store, bus) == {"stored": 0}, "a repeated delivery changes nothing"
    [(key, event)] = store.events("twin_a")
    assert event == EVENT and store.events("twin_a", key) == []
    detail = json.loads(bus.entries[0]["Detail"])
    assert (bus.entries[0]["DetailType"], detail["suspicious"]) == ("HoneypotEvent", True)

    def post(body):
        return ingest.handler({"body": body}, None, config, store, bus)["statusCode"]

    assert post(json.dumps({"twinId": "twin_b", "event": EVENT})) == 202
    assert post(json.dumps({"twinId": "../x", "event": EVENT})) == 400
    assert post("nonsense") == 400


def test_source_archives_leave_secrets_behind_and_cannot_escape(tmp_path):
    (tmp_path / "app/routes").mkdir(parents=True)
    (tmp_path / "app/routes/a.js").write_text("1")
    (tmp_path / "app/.env").write_text("SECRET=1")
    (tmp_path / "app/key.pem").write_text("k")
    digest, body = pack(tmp_path / "app")
    assert pack(tmp_path / "app")[0] == digest
    out = unpack(body, tmp_path / "out")
    assert sorted(p.name for p in out.rglob("*") if p.is_file()) == ["a.js"]
    import io
    import zipfile

    bad = io.BytesIO()
    with zipfile.ZipFile(bad, "w") as z:
        z.writestr("../evil.js", "x")
    with pytest.raises(ValueError, match="outside"):
        unpack(bad.getvalue(), tmp_path / "out2")


class RefusingFargate:
    """ECS that never starts a task, so a decoy for visitors stops at the first Fargate call."""

    def __init__(self) -> None:
        self.started: list[dict] = []

    def run_task(self, **request: object) -> dict:
        self.started.append(request)
        return {"tasks": [], "failures": [{"reason": "stand-in refuses"}]}

    def list_tasks(self, **_: object) -> dict:
        return {"taskArns": []}

    def stop_task(self, **_: object) -> dict:
        return {}


def test_with_fargate_decoys_validation_still_runs_here_and_only_visitors_go_to_fargate(aws, tmp_path):
    # On the hosted site the Fargate tools wrap the local ones. They once wrapped themselves,
    # so validation recursed until Python stopped it, and no run got past "Build decoy".
    config, store = aws
    settings = make_settings(tmp_path, 110, twin_runtime="process")
    fargate = RefusingFargate()
    decoys_config = CloudConfig(region=REGION, table="runs", bucket="artifacts", bus="honeytrap", cluster="decoys", task="decoy", subnets=["subnet-1"], security_group="sg-1")
    cloud = Cloud(decoys_config, decoys=FargateDecoys(decoys_config, settings.twins, store, ecs=fargate, ec2=fargate, pause=0.01))
    with TestClient(create_app(settings, Database(settings.database), cloud=cloud), base_url="http://localhost", client=LOCAL) as client:
        client.post("/api/auth/local")
        application = client.post("/api/applications/demo").json()
        client.post(f"/api/applications/{application['id']}/run")
        workflow = wait_for(client, lambda: next((w for w in client.get("/api/workflows").json() if w["application_id"] == application["id"]), None))
    assert "recursion" not in (workflow["error"] or "")
    assert "Fargate did not start the decoy: stand-in refuses" in (workflow["error"] or ""), workflow["error"]
    assert len(fargate.started) == 1
