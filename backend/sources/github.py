"""Connects authorised GitHub repositories, downloads their source and opens pull requests.

Sign-in uses the device flow of a GitHub App: the person approves on github.com,
so no password or client secret passes through here, and the token can reach only
the repositories the app was installed on. Tokens are encrypted at rest and are
never logged or sent to the browser.
"""

import base64
import io
import json
import re
import shutil
import stat
import time
import zipfile
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

import httpx

from ..database import Credential, Database
from ..security import decrypt, encrypt
from ..settings import Settings

NAME = re.compile(r"^[\w.-]{1,100}/[\w.-]{1,100}$")
BRANCH = re.compile(r"^(?!/|.*(?:\.\.|//|@\{|\\))[\w./-]{1,200}$")
MAX_ARCHIVE = 60 * 1024 * 1024
MAX_UNPACKED = 200 * 1024 * 1024
MAX_FILES = 20_000
# Never needed for analysis, and sometimes a mistake someone committed.
# Files that may hold secrets. Their names are kept, never their contents, so a live decoy can put a synthetic stand-in there.
SECRET_FILE = re.compile(r"(^|/)\.env(?!\.example)[^/]*$|\.(pem|key|p12|pfx)$", re.I)
LEFT_OUT = ".honeytrap-left-out.json"
SKIPPED = re.compile(r"(^|/)(node_modules|\.git|dist|build|vendor)/|(^|/)\.env(?!\.example)[^/]*$|\.(pem|key|p12|pfx|db|sqlite3?)$", re.I)
_CREDENTIAL = "github"
# Whose GitHub sign-in to use: set for each request to the person signed in, so one
# person's GitHub key is never used for, or shown to, anybody else.
acting_as: ContextVar[str | None] = ContextVar("acting_as", default=None)


def _credential() -> str:
    who = acting_as.get()
    return f"{_CREDENTIAL}:{who}" if who else _CREDENTIAL


class GitHubError(Exception):
    """GitHub refused or could not be reached. The message is safe to show."""


@dataclass
class Device:
    code: str
    expires: float
    interval: int


class GitHub:
    def __init__(self, settings: Settings, database: Database, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._settings = settings
        self._database = database
        self._transport = transport
        self._devices: dict[str, Device] = {}  # one sign-in in progress per person

    # ---- Sign-in

    @property
    def _stored(self) -> Credential | None:
        return self._database.first(Credential, name=_credential())

    @property
    def _token(self) -> str | None:
        stored = self._stored
        return (decrypt(stored.value) if stored else None) or self._settings.github_token or None

    def status(self) -> dict[str, Any]:
        stored = self._stored
        return {
            "signedIn": self._token is not None,
            "account": stored.details.get("login") if stored else None,
            "method": "GitHub sign-in" if stored else "Token from .env" if self._settings.github_token else None,
            "appConfigured": bool(self._settings.github_client_id),
            # In the open demo only public repositories may be connected, so no private code is shared.
            "privateAllowed": not self._settings.open_dashboard,
        }

    def _client(self, **options: Any) -> httpx.AsyncClient:
        return httpx.AsyncClient(timeout=30, transport=self._transport, headers={"user-agent": "honeytrap-ai"}, **options)

    async def begin_sign_in(self) -> dict[str, Any]:
        if not self._settings.github_client_id:
            raise GitHubError("Set GITHUB_APP_CLIENT_ID in .env first. docs/setup.md explains how to create the GitHub App.")
        async with self._client() as client:
            answer = await client.post(
                f"{self._settings.github_web}/login/device/code", data={"client_id": self._settings.github_client_id, "scope": "public_repo" if self._settings.open_dashboard else "repo"}, headers={"accept": "application/json"}
            )
        data = answer.json() if answer.is_success else {}
        if "device_code" not in data:
            raise GitHubError("GitHub did not accept the app. Check the client ID and that device flow is enabled.")
        device = self._devices[_credential()] = Device(data["device_code"], time.monotonic() + data.get("expires_in", 900), data.get("interval", 5))
        return {"userCode": data["user_code"], "url": data["verification_uri"], "interval": device.interval}

    async def finish_sign_in(self) -> dict[str, Any]:
        """Asks once whether the person has approved yet."""
        device = self._devices.get(_credential())
        if not device or time.monotonic() > device.expires:
            raise GitHubError("The sign-in code expired. Start again.")
        async with self._client() as client:
            answer = await client.post(
                f"{self._settings.github_web}/login/oauth/access_token",
                data={"client_id": self._settings.github_client_id, "device_code": device.code, "grant_type": "urn:ietf:params:oauth:grant-type:device_code"},
                headers={"accept": "application/json"},
            )
        data = answer.json()
        if data.get("error") in ("authorization_pending", "slow_down"):
            return {"signedIn": False}
        if "access_token" not in data:
            self._devices.pop(_credential(), None)
            raise GitHubError("The sign-in was not approved")
        self._devices.pop(_credential(), None)
        self.sign_out()
        row = self._database.add(Credential(name=_credential(), value=encrypt(data["access_token"]), details={}))
        user = await self._call("GET", "/user")
        self._database.update(row, details={"login": user["login"]})
        return {"signedIn": True, "account": user["login"]}

    def sign_out(self) -> None:
        self._database.remove(Credential, name=_credential())

    # ---- Reading

    async def _call(self, method: str, path: str, body: Any = None) -> Any:
        headers = {"accept": "application/vnd.github+json", "x-github-api-version": "2022-11-28"}
        if token := self._token:
            headers["authorization"] = f"Bearer {token}"
        try:
            async with self._client() as client:
                answer = await client.request(method, self._settings.github_api + path, json=body, headers=headers)
        except httpx.HTTPError as error:
            raise GitHubError(f"GitHub could not be reached ({type(error).__name__})") from None
        if answer.is_success:
            return answer.json() if answer.content else None
        try:
            message = answer.json().get("message", "")
        except ValueError:
            message = ""
        if answer.status_code == 404:
            message = message or "not found, or this sign-in cannot see it"
        raise GitHubError(f"GitHub answered {answer.status_code} to {method} {path.split('?')[0]}{f': {message}' if message else ''}")

    @staticmethod
    def _name(full_name: str) -> str:
        if not NAME.match(full_name) or ".." in full_name:
            raise GitHubError("Write the repository as owner/name")
        return full_name

    async def repositories(self) -> list[dict[str, Any]]:
        """What the signed-in account can reach. Empty without a sign-in; public repositories can still be typed in."""
        if not self._token:
            return []
        found = await self._call("GET", "/user/repos?per_page=100&sort=pushed")
        return [{"fullName": r["full_name"], "private": r["private"], "defaultBranch": r["default_branch"], "description": r.get("description")} for r in found]

    async def repository(self, full_name: str) -> dict[str, Any]:
        found = await self._call("GET", f"/repos/{self._name(full_name)}")
        return {
            "full_name": found["full_name"],
            "private": found["private"],
            "default_branch": found["default_branch"],
            "can_write": bool((found.get("permissions") or {}).get("push")) and self._token is not None,
            "details": {"description": found.get("description"), "language": found.get("language"), "pushedAt": found.get("pushed_at"), "url": found.get("html_url")},
        }

    async def branches(self, full_name: str) -> list[dict[str, str]]:
        found = await self._call("GET", f"/repos/{self._name(full_name)}/branches?per_page=100")
        return [{"name": b["name"], "revision": b["commit"]["sha"]} for b in found]

    async def revision(self, full_name: str, branch: str) -> str:
        if not BRANCH.match(branch):
            raise GitHubError("That branch name is not valid")
        return (await self._call("GET", f"/repos/{self._name(full_name)}/git/ref/heads/{branch}"))["object"]["sha"]

    async def download(self, full_name: str, revision: str, directory: Path) -> dict[str, int]:
        """Unpacks one commit. Links, secrets and anything that points outside the folder are left out."""
        headers = {"authorization": f"Bearer {self._token}"} if self._token else {}
        buffer = io.BytesIO()
        try:
            # httpx drops the authorization header when GitHub redirects to its download host.
            async with self._client(follow_redirects=True) as client:
                async with client.stream("GET", f"{self._settings.github_api}/repos/{self._name(full_name)}/zipball/{revision}", headers=headers) as answer:
                    if not answer.is_success:
                        raise GitHubError(f"GitHub answered {answer.status_code} to the source download")
                    async for part in answer.aiter_bytes():
                        buffer.write(part)
                        if buffer.tell() > MAX_ARCHIVE:
                            raise GitHubError(f"The repository is larger than {MAX_ARCHIVE // 1024 // 1024} MB")
        except httpx.HTTPError as error:
            raise GitHubError(f"The source download failed ({type(error).__name__})") from None
        return unpack(buffer, directory)

    # ---- Writing. Only ever a new branch and a pull request.

    async def open_pull_request(
        self, full_name: str, base: str, subfolder: str, files: list[dict[str, str]], originals: dict[str, str], branch: str, title: str, body: str
    ) -> dict[str, Any]:
        """`originals` holds the audited text of every file that is changed, so nothing newer is overwritten."""
        if not self._token:
            raise GitHubError("Sign in to GitHub first")
        repository = f"/repos/{self._name(full_name)}"
        start = await self.revision(full_name, base)
        existing: dict[str, tuple[str, str]] = {}
        for file in files:
            if file["path"] not in originals:
                continue
            path = self._path(subfolder, file["path"])
            current = await self._call("GET", f"{repository}/contents/{path}?ref={start}")
            remote = base64.b64decode(current["content"]).decode()
            if remote.replace("\r\n", "\n") != originals[file["path"]]:
                raise GitHubError(f"{path} on {base} differs from the audited source, so it must be analysed again")
            existing[file["path"]] = (current["sha"], remote)

        await self._call("POST", f"{repository}/git/refs", {"ref": f"refs/heads/{branch}", "sha": start})
        for file in files:
            sha, remote = existing.get(file["path"], (None, ""))
            content = file["content"].replace("\n", "\r\n") if "\r\n" in remote else file["content"]
            change = {"message": title, "content": base64.b64encode(content.encode()).decode(), "branch": branch, **({"sha": sha} if sha else {})}
            await self._call("PUT", f"{repository}/contents/{self._path(subfolder, file['path'])}", change)
        pull = await self._call("POST", f"{repository}/pulls", {"title": title, "body": body, "head": branch, "base": base})
        return {"number": pull["number"], "url": pull["html_url"]}

    @staticmethod
    def _path(subfolder: str, path: str) -> str:
        full = PurePosixPath(subfolder or ".") / path
        if full.is_absolute() or ".." in full.parts:
            raise GitHubError("That path is outside the repository")
        return str(full)

    async def pull_request_state(self, full_name: str, number: int) -> str:
        pull = await self._call("GET", f"/repos/{self._name(full_name)}/pulls/{int(number)}")
        return "merged" if pull.get("merged_at") else pull["state"]


def unpack(archive: io.BytesIO, directory: Path) -> dict[str, int]:
    shutil.rmtree(directory, ignore_errors=True)
    directory.mkdir(parents=True)
    root = directory.resolve()
    files = skipped = size = 0
    secrets: list[str] = []
    with zipfile.ZipFile(archive) as bundle:
        for entry in bundle.infolist():
            _, _, name = entry.filename.partition("/")  # GitHub puts everything in one folder.
            if not name or entry.is_dir():
                continue
            target = (root / name).resolve()
            if stat.S_ISLNK(entry.external_attr >> 16) or SKIPPED.search(name) or not target.is_relative_to(root):
                skipped += 1
                if SECRET_FILE.search(name) and target.is_relative_to(root) and not re.search(r"(^|/)(node_modules|\.git|dist|build|vendor)/", name):
                    secrets.append(name)
                continue
            files, size = files + 1, size + entry.file_size
            if files > MAX_FILES or size > MAX_UNPACKED:
                raise GitHubError("The repository is too large to analyse")
            target.parent.mkdir(parents=True, exist_ok=True)
            with bundle.open(entry) as source, target.open("wb") as copy:
                shutil.copyfileobj(source, copy)
    if secrets:
        (root / LEFT_OUT).write_text(json.dumps({"secrets": sorted(secrets)[:100]}), encoding="utf-8")
    return {"files": files, "skipped": skipped, "bytes": size}
