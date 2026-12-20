"""Single AWS parts: decoys on Fargate, the scheduled update, Cognito, secrets, embeddings and the knowledge base."""

import asyncio
import http.server
import json
import shutil
import subprocess
import threading
import time
from types import SimpleNamespace

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from backend.api import create_app
from backend.cognito import Cognito
from backend.database import Database
from backend.embeddings import Embeddings
from backend.engine import Engine
from backend.knowledge import SNAPSHOT, Knowledge, unpack_snapshot
from backend.settings import ROOT
from cloud import refresh, secrets
from cloud.config import CloudConfig
from cloud.decoys import FargateDecoys
from cloud.forward import EventForwarder
from cloud.knowledge_base import KnowledgeBase

from .conftest import LOCAL, make_settings


def docker(*args: str) -> str:
    return subprocess.run(["docker", *args], capture_output=True, text=True, check=True, encoding="utf-8").stdout.strip()


def docker_is_running() -> bool:
    return bool(shutil.which("docker")) and subprocess.run(["docker", "info"], capture_output=True).returncode == 0


# ---- A decoy on "Fargate": the real image, started by a stand-in for ECS


class LocalFargate:
    """Starts the decoy image with Docker the way ECS would, and reads its log like CloudWatch."""

    def __init__(self) -> None:
        docker("build", "--quiet", "--tag", "honeytrap-runner-test", str(ROOT / "infrastructure/decoy"))
        self.container = ""

    def run_task(self, **request) -> dict:
        environment = [f"{e['name']}={e['value']}" for e in request["overrides"]["containerOverrides"][0]["environment"]]
        arguments = [part for e in environment for part in ("--env", e)]
        self.container = docker("run", "--detach", "--cap-drop=ALL", "--publish", "127.0.0.1:5790:8080", *arguments, "honeytrap-runner-test")
        return {"tasks": [{"taskArn": f"arn:aws:ecs:test:task/{self.container}"}], "failures": []}

    def describe_tasks(self, **_) -> dict:
        running = docker("inspect", "--format", "{{.State.Running}}", self.container) == "true"
        return {"tasks": [{"lastStatus": "RUNNING" if running else "STOPPED", "attachments": [{"details": [{"name": "networkInterfaceId", "value": "eni-1"}]}]}]}

    def describe_network_interfaces(self, **_) -> dict:
        return {"NetworkInterfaces": [{"Association": {"PublicIp": "127.0.0.1"}}]}

    def stop_task(self, **_) -> None:
        docker("rm", "--force", self.container)

    def list_tasks(self, **_) -> dict:
        return {"taskArns": []}

    def lines(self) -> list[dict]:
        return [json.loads(line) for line in docker("logs", self.container).splitlines() if line.startswith("{")]


class MemoryStore:
    """The few storage calls a decoy needs, with bundles served over HTTP as S3 would."""

    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}
        self.delivered: list[tuple[str, dict]] = []
        store = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                body = store.objects.get(self.path[1:])
                self.send_response(200 if body else 404)
                self.end_headers()
                self.wfile.write(body or b"")

            def log_message(self, *_) -> None: ...

        self.server = http.server.ThreadingHTTPServer(("0.0.0.0", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def upload(self, key: str, body: bytes) -> None:
        self.objects[key] = body

    def download(self, key: str) -> bytes:
        return self.objects[key]

    def has(self, key: str) -> bool:
        return key in self.objects

    def link(self, key: str, _: int) -> str:
        return f"http://host.docker.internal:{self.server.server_port}/{key}"

    def events(self, twin_id: str, after: str = "EVENT#") -> list[tuple[str, dict]]:
        return [(k, e) for k, e in self.delivered if k > after]


@pytest.mark.skipif(not docker_is_running(), reason="Docker is not running")
def test_a_decoy_runs_in_the_fargate_image_and_reports_through_its_log(tmp_path):
    settings = make_settings(tmp_path, 160, twin_runtime="process")
    store, ecs = MemoryStore(), LocalFargate()
    config = CloudConfig(region="x", table="t", bucket="b", cluster="c", task="t", subnets=["s"], security_group="g")
    decoys = FargateDecoys(config, settings.twins, store, ecs, ecs, pause=0.3)
    received: list[dict] = []

    async def deliver(_: str, event: dict) -> None:
        received.append(event)

    async def scenario() -> None:
        engine = Engine(settings, lambda *_: asyncio.sleep(0))
        try:
            blueprint = await engine.call("analyze", source=str(settings.sample_source), consent={"authorized": True})
            generated = await engine.call("twin.generate", id="twin_cloud", blueprint=blueprint, options={})
            started = await decoys.start("twin_cloud", deliver)
            assert started["runtimeLabel"] == "AWS Fargate"
            live = started["url"].replace(":8080", ":5790")
            await engine.call("twin.attack", id="twin_cloud", blueprint=blueprint, generated=generated, scenario="idor", url=live)
            await asyncio.sleep(0.5)
            seen = [line for line in ecs.lines() if line["type"] == "event"]
            assert all(line["twinId"] == "twin_cloud" for line in seen)
            assert any(i["template"] == "CROSS_ACCOUNT_ACCESS" for line in seen for i in line["event"]["indicators"])
            # What CloudWatch and the Lambda function would have stored reaches the platform.
            store.delivered = [(f"EVENT#{n}", line["event"]) for n, line in enumerate(seen)]
            for _ in range(20):
                if len(received) == len(seen):
                    break
                await asyncio.sleep(0.2)
            assert received == [line["event"] for line in seen]
            # The link and the decoy's own process: no trace of where it came from, and no way out.
            environment = docker("exec", ecs.container, "sh", "-c", "cat /proc/$(pgrep -f server.js | head -1)/environ | tr '\\0' '\\n'")
            assert "BUNDLE_URL" not in environment
        finally:
            await decoys.stop("twin_cloud")
            await engine.stop()

    original = decoys.health

    async def health(twin_id: str) -> dict:  # The published port differs from the container's.
        if url := decoys._running.get(twin_id, {}).get("url"):
            decoys._running[twin_id]["url"] = url.replace(":8080", ":5790")
        return await original(twin_id)

    decoys.health = health
    try:
        asyncio.run(scenario())
    finally:
        subprocess.run(["docker", "rm", "--force", ecs.container], capture_output=True)
        subprocess.run(["docker", "image", "rm", "--force", "honeytrap-runner-test"], capture_output=True)
        store.server.shutdown()
    assert ecs.container not in docker("ps", "--all", "--quiet", "--no-trunc")


# ---- The scheduled update


def test_the_weekly_update_keeps_old_text_and_tells_the_knowledge_base(monkeypatch):
    store, jobs = MemoryStore(), []

    async def collect():
        return {"cwe-639": {"text": "## CWE-639\n" + "A new description of the weakness. " * 5, "retrieved": "2027-01-01T00:00:00.000Z"}}, ["cwe-89"]

    monkeypatch.setattr(refresh, "collect", collect)
    config = CloudConfig(region="x", table="t", bucket="b", knowledge_base="KB", data_source="DS")
    result = refresh.handler({}, None, config, store, SimpleNamespace(start_ingestion_job=lambda **k: jobs.append(k)))
    assert result == {"fetched": 1, "changed": 1, "failed": ["cwe-89"]}
    saved = unpack_snapshot(store.objects[refresh.KEY])
    assert len(saved) == len(unpack_snapshot(SNAPSHOT.read_bytes())) and "A new description" in saved["cwe-639"]["text"]
    assert jobs == [{"knowledgeBaseId": "KB", "dataSourceId": "DS"}]
    knowledge = Knowledge(Database("sqlite://"))
    assert knowledge.load(saved) == 1
    assert "A new description" in knowledge.search("new description weakness", "CWE-639", 3)[0]["text"]


# ---- Cognito


@pytest.fixture
def cognito_client(tmp_path):
    settings = make_settings(tmp_path, 180, twin_runtime="process", cognito_domain="https://people.example", cognito_client_id="client-1", cognito_pool="ap-southeast-2_abc")
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    claims: dict = {}

    def token(request: httpx.Request) -> httpx.Response:
        form = dict(p.split("=", 1) for p in request.content.decode().split("&"))
        assert form["grant_type"] == "authorization_code" and len(form["code_verifier"]) > 40
        return httpx.Response(200, json={"id_token": jwt.encode(claims, private, algorithm="RS256")})

    keys = SimpleNamespace(get_signing_key_from_jwt=lambda _: SimpleNamespace(key=private.public_key()))
    cognito = Cognito(settings, httpx.MockTransport(token), keys)
    with TestClient(create_app(settings, Database("sqlite://"), cognito=cognito), base_url="http://localhost", client=LOCAL, follow_redirects=False) as client:
        yield client, cognito, claims


def _sign_in(client, cognito, claims, **changes):
    address = httpx.URL(client.get("/api/auth/cognito/start").headers["location"])
    assert address.host == "people.example" and address.params["code_challenge_method"] == "S256"
    state = address.params["state"]
    now = int(time.time())
    claims.clear()
    claims.update({"sub": "1", "iss": cognito._issuer, "aud": "client-1", "iat": now, "exp": now + 600, "token_use": "id", "nonce": address.params["nonce"], "cognito:username": "asha", **changes})
    return client.get("/api/auth/cognito/callback", params={"code": "abc", "state": state}), state


def test_cognito_signs_people_in_with_their_role(cognito_client):
    client, cognito, claims = cognito_client
    answer, state = _sign_in(client, cognito, claims, **{"cognito:groups": ["admin"]})
    assert answer.status_code == 200
    assert client.get("/api/auth/status").json()["user"]["role"] == "admin"
    assert client.get("/api/auth/cognito/callback", params={"code": "abc", "state": state}).status_code == 403, "an answer works once"
    _sign_in(client, cognito, claims)
    assert client.get("/api/auth/status").json()["user"]["role"] == "viewer", "leaving the group takes the permission away"


@pytest.mark.parametrize("change", [{"aud": "another-app"}, {"iss": "https://evil.example"}, {"exp": 1}, {"nonce": "x"}, {"token_use": "access"}])
def test_cognito_tokens_for_anything_else_are_refused(cognito_client, change):
    client, cognito, claims = cognito_client
    assert _sign_in(client, cognito, claims, **change)[0].status_code == 502
    assert client.get("/api/auth/status").json()["user"] is None


def test_a_sign_in_started_elsewhere_is_refused(cognito_client):
    client, cognito, _ = cognito_client
    _, state = cognito.begin()
    assert client.get("/api/auth/cognito/callback", params={"code": "abc", "state": state}).status_code == 403


# ---- Secrets, embeddings, knowledge base, forwarding


def test_secrets_are_derived_once_and_never_overwrite_a_setting(monkeypatch):
    for name in secrets.NAMES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ENCRYPTION_KEY", "already-set")
    body = json.dumps({"MASTER_KEY": "m" * 64, "GITHUB_TOKEN": "", "UNKNOWN": "x"})
    client = SimpleNamespace(get_secret_value=lambda **_: {"SecretString": body})
    assert secrets.load("arn:aws:secretsmanager:ap-southeast-2:1:secret:x", client) == ["ADMIN_PASSWORD", "SITE_PASSWORD", "ORIGIN_SECRET"]
    import os

    values = secrets.complete({"MASTER_KEY": "m" * 64})
    assert os.environ["SITE_PASSWORD"] == values["SITE_PASSWORD"] != values["ADMIN_PASSWORD"] and len(values["SITE_PASSWORD"]) == 18
    assert os.environ["ENCRYPTION_KEY"] == "already-set" and "UNKNOWN" not in os.environ
    for name in ("ADMIN_PASSWORD", "SITE_PASSWORD", "ORIGIN_SECRET"):
        monkeypatch.delenv(name)


class FakeTitan:
    """Embeds by counting letters: enough to check the plumbing, not the meaning."""

    def __init__(self, fail: bool = False) -> None:
        self.calls, self.fail = 0, fail

    def invoke_model(self, modelId: str, body: str) -> dict:  # noqa: N803
        self.calls += 1
        if self.fail:
            raise RuntimeError("ThrottlingException")
        text = json.loads(body)["inputText"].lower()
        vector = [text.count(chr(97 + i)) for i in range(26)]
        size = sum(v * v for v in vector) ** 0.5 or 1
        return {"body": SimpleNamespace(read=lambda: json.dumps({"embedding": [v / size for v in vector]}))}


def test_embeddings_join_the_ranking_and_a_failure_costs_one_call():
    titan = FakeTitan()
    knowledge = Knowledge(Database("sqlite://"), Embeddings("titan", "x", titan).many)
    assert knowledge.method == "BM25 keyword ranking with embeddings" and titan.calls > 500
    assert knowledge.search("ownership check", "CWE-639", 3)
    broken = FakeTitan(fail=True)
    knowledge = Knowledge(Database("sqlite://"), Embeddings("titan", "x", broken).many)
    assert (broken.calls, knowledge.method) == (1, "BM25 keyword ranking")
    assert knowledge.search("ownership check", "CWE-639", 3)


def test_the_knowledge_base_answers_and_falls_back():
    local = Knowledge(Database("sqlite://"))
    results = [{"content": {"text": "# IDOR\nCheck the owner."}, "score": 0.8, "metadata": {"key": "cwe-639"}}, {"content": {"text": "?"}, "metadata": {"key": "not-ours"}}]
    config = CloudConfig(region="x", knowledge_base="KB")
    base = KnowledgeBase(config, local, SimpleNamespace(retrieve=lambda **_: {"retrievalResults": results}))
    [found] = base.search("ownership", "CWE-639")
    assert (found["title"][:7], found["heading"], found["organization"]) == ("CWE-639", "IDOR", "MITRE")

    def refuse(**_):
        raise RuntimeError("AccessDenied")

    base = KnowledgeBase(config, local, SimpleNamespace(retrieve=refuse))
    assert base.search("ownership", "CWE-639", 3) and base.method == local.method


def test_forwarded_events_are_signed():
    seen = []

    def answer(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(202)

    session = SimpleNamespace(get_credentials=lambda: SimpleNamespace(get_frozen_credentials=lambda: SimpleNamespace(access_key="AKID", secret_key="secret", token=None)))
    forwarder = EventForwarder("https://api.example", "ap-southeast-2", session, httpx.MockTransport(answer))
    assert asyncio.run(forwarder.send("twin_a", {"x": 1}))
    assert seen[0].headers["authorization"].startswith("AWS4-HMAC-SHA256 Credential=AKID/") and "/ap-southeast-2/execute-api/" in seen[0].headers["authorization"]
