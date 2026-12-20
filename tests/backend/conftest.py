"""Starts the real platform on its own ports and folders, with GitHub replaced by a local stand-in."""

import io
import json
import time
import zipfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from backend.api import create_app
from backend.database import Database
from backend.settings import ROOT, Settings
from backend.sources.github import GitHub

LOCAL = ("127.0.0.1", 50000)
PASSING = {"AWAITING_APPROVAL", "APPROVED", "REJECTED"}


class FakeGitHub:
    """Answers like api.github.com for one repository and records every request."""

    def __init__(self, content_of: dict[str, str] | None = None) -> None:
        self.calls: list[dict[str, Any]] = []
        self.remote: dict[str, str] = content_of or {}
        archive = io.BytesIO()
        with zipfile.ZipFile(archive, "w") as bundle:
            for path in (ROOT / "honeyshop").rglob("*"):
                relative = path.relative_to(ROOT).as_posix()
                if path.is_file() and "node_modules" not in relative and "/dist/" not in relative:
                    bundle.write(path, f"owner-shop-abc123/{relative}")
            bundle.writestr("owner-shop-abc123/.env", "SECRET=do-not-copy")
            bundle.writestr("owner-shop-abc123/../escape.txt", "outside")
        self.archive = archive.getvalue()

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        body = json.loads(request.content) if request.content else None
        self.calls.append({"method": request.method, "path": path, "body": body, "authorization": request.headers.get("authorization")})
        repo = "/repos/owner/shop"
        if path == f"{repo}":
            return httpx.Response(200, json={"full_name": "owner/shop", "private": True, "default_branch": "main", "permissions": {"push": True}, "html_url": "https://github.com/owner/shop"})
        if path.startswith(f"{repo}/git/ref/heads/"):
            return httpx.Response(200, json={"object": {"sha": "abc1234def"}})
        if path.startswith(f"{repo}/zipball/"):
            return httpx.Response(200, content=self.archive)
        if path.startswith(f"{repo}/contents/") and request.method == "GET":
            name = path.removeprefix(f"{repo}/contents/")
            text = self.remote.get(name) or (ROOT / name).read_text(encoding="utf-8")
            return httpx.Response(200, json={"content": __import__("base64").b64encode(text.encode()).decode(), "sha": "file-sha"})
        if path == f"{repo}/pulls":
            return httpx.Response(201, json={"number": 7, "html_url": "https://github.com/owner/shop/pull/7"})
        if path == "/user":
            return httpx.Response(200, json={"login": "tester"})
        return httpx.Response(201, json={})


def make_settings(tmp: Path, offset: int, **extra: Any) -> Settings:
    settings = Settings()
    values = {
        "data": tmp / "data", "twins": tmp / "twins", "database": f"sqlite:///{(tmp / 'test.db').as_posix()}", "port": 5500 + offset,
        "sample_port": 5510 + offset, "decoy_port": 5520 + offset, "step_delay": 0, "ai_provider": "deterministic", "github_token": "test-token",
        "dashboard_url": f"http://localhost:{5500 + offset}", "sample_url": f"http://localhost:{5510 + offset}",
    }  # fmt: skip
    for key, value in {**values, **extra}.items():
        setattr(settings, key, value)
    settings.data.mkdir(parents=True, exist_ok=True)
    settings.twins.mkdir(parents=True, exist_ok=True)
    return settings


@pytest.fixture(scope="module")
def platform(tmp_path_factory: pytest.TempPathFactory, request: pytest.FixtureRequest) -> Iterator[tuple[TestClient, FakeGitHub]]:
    offset = getattr(request.module, "PORT_OFFSET", 0)
    settings = make_settings(tmp_path_factory.mktemp("platform"), offset)
    fake = FakeGitHub(getattr(request.module, "REMOTE", None))
    database = Database(settings.database)
    github = GitHub(settings, database, transport=httpx.MockTransport(fake.handle))
    with TestClient(create_app(settings, database, github), base_url="http://localhost", client=LOCAL) as client:
        assert client.post("/api/auth/local").status_code == 200
        yield client, fake


def wait_for(client: TestClient, workflow_of: Any, done: set[str] = PASSING, seconds: float = 120) -> dict[str, Any]:
    """Waits for a workflow to reach one of the given statuses, or fails with its last step."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        workflow = workflow_of()
        if workflow and (workflow["status"] in done or workflow["status"] in ("FAILED", "CLOSED", "NEEDS_HUMAN")):
            return client.get(f"/api/workflows/{workflow['id']}").json()
        time.sleep(0.25)
    raise AssertionError("The workflow did not finish in time")
