"""A connected repository goes through the same agents, and ends in a pull request, never a merge."""

import io
import zipfile

import pytest

from backend.sources.github import GitHubError, unpack

from .conftest import wait_for

PORT_OFFSET = 40


@pytest.fixture(scope="module")
def connected(platform):
    client, fake = platform
    refused = client.post("/api/repositories/connect", json={"repository": "owner/shop", "folder": "honeyshop", "authorized": False})
    assert refused.status_code == 403
    application = client.post("/api/repositories/connect", json={"repository": "owner/shop", "folder": "honeyshop", "authorized": True}).json()
    client.post(f"/api/applications/{application['id']}/run")
    workflow = wait_for(client, lambda: next((w for w in client.get("/api/workflows").json() if w["application_id"] == application["id"]), None))
    return client, fake, application, workflow


def test_uses_the_same_pipeline_and_opens_a_pull_request(connected):
    client, fake, _, workflow = connected
    states = [s["state"] for s in workflow["timeline"]]
    assert states.index("PULL_REQUEST_CREATED") == states.index("VERIFICATION_PASSED") + 1
    assert "LOCAL_PATCH_SAVED" not in states and workflow["status"] == "AWAITING_APPROVAL"
    writes = [c for c in fake.calls if c["method"] != "GET"]
    branch, change, test, pull = writes
    assert branch["body"]["ref"].startswith("refs/heads/honeytrap/fix-cwe-639-")
    assert change["path"].endswith("/contents/honeyshop/routes/orders.js") and change["body"]["sha"] == "file-sha"
    assert test["path"].endswith("/contents/honeyshop/tests/orders-ownership.test.js") and "sha" not in test["body"]
    assert pull["body"]["base"] == "main" and "A person must review this change" in pull["body"]["body"]
    assert not any("merge" in c["path"] for c in fake.calls)
    [opened] = client.get("/api/pull-requests").json()
    assert opened["url"] == "https://github.com/owner/shop/pull/7"


def test_the_token_never_leaves_the_server(connected):
    client, fake, application, _ = connected
    assert all(c["authorization"] == "Bearer test-token" for c in fake.calls if c["path"].startswith("/repos"))
    for path in ("/api/applications", f"/api/applications/{application['id']}", "/api/settings", "/api/github/status", "/api/pull-requests", "/api/remediations"):
        assert "test-token" not in client.get(path).text


def test_secrets_and_escaping_paths_were_not_unpacked(connected, tmp_path):
    client, _, application, _ = connected
    blueprint = client.get(f"/api/applications/{application['id']}/blueprint").json()
    assert blueprint["content"]["application"] == "HoneyShop"
    assert ".env" not in blueprint["content"]["configuration"]
    bundle = io.BytesIO()
    with zipfile.ZipFile(bundle, "w") as z:
        z.writestr("root/ok.js", "1")
        z.writestr("root/../../outside.js", "2")
        z.writestr("root/config/.env.production", "KEY=1")
        z.writestr("root/key.pem", "-----BEGIN PRIVATE KEY-----")
    assert unpack(bundle, tmp_path / "x") == {"files": 1, "skipped": 3, "bytes": 1}
    assert not (tmp_path / "outside.js").exists()


REMOTE_DIFFERENT = {"honeyshop/routes/orders.js": "// changed by someone after the audit\n"}


def test_does_not_overwrite_code_that_changed_on_github(tmp_path):
    from fastapi.testclient import TestClient

    from backend.api import create_app
    from backend.database import Database
    import httpx

    from .conftest import LOCAL, FakeGitHub, make_settings
    from backend.sources.github import GitHub

    settings = make_settings(tmp_path, 60)
    fake = FakeGitHub(REMOTE_DIFFERENT)
    database = Database(settings.database)
    github = GitHub(settings, database, transport=httpx.MockTransport(fake.handle))
    with TestClient(create_app(settings, database, github), base_url="http://localhost", client=LOCAL) as client:
        client.post("/api/auth/local")
        application = client.post("/api/repositories/connect", json={"repository": "owner/shop", "folder": "honeyshop", "authorized": True}).json()
        client.post(f"/api/applications/{application['id']}/run")
        workflow = wait_for(client, lambda: next(iter(client.get("/api/workflows").json()), None))
        assert "LOCAL_PATCH_SAVED" in [s["state"] for s in workflow["timeline"]]
        assert not [c for c in fake.calls if c["method"] != "GET"]
        [remediation] = client.get("/api/remediations").json()
        assert "differs from the audited source" in remediation["error"]


def test_rejects_names_that_are_not_repositories():
    from backend.sources.github import GitHub

    for name in ("owner", "../etc/passwd", "owner/name/extra", "owner/..", "a b/c"):
        with pytest.raises(GitHubError):
            GitHub._name(name)
