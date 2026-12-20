"""The HTTP and WebSocket interface used by the dashboard."""

import asyncio
import base64
import contextlib
import hashlib
import json
import logging
import os
import re
import secrets
import sys
from collections import Counter
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Path, Query, Request, Response, WebSocket, WebSocketDisconnect
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, RedirectResponse
from pydantic import BaseModel, Field, field_validator

from agents.messages import PatchResult, VerificationResult
from agents.models import LanguageModel
from agents.orchestrator import SCENARIOS, Conflict, Orchestrator
from agents.orchestrator.report import remediation_report

from cloud.connect import connect as connect_cloud
from cloud.knowledge_base import library

from . import scanners
from .bus import Bus
from .cognito import Cognito, CognitoError
from .database import (
    AgentExecution,
    AgentLog,
    Application,
    AuditLog,
    Base,
    Blueprint,
    CodePatch,
    Database,
    EvolutionRecommendation,
    EvolutionReport,
    HoneypotEvent,
    IntelligenceDocument,
    IntelligenceSource,
    Investigation,
    Preference,
    PullRequest,
    Remediation,
    RepositoryConnection,
    SecurityScan,
    SourceAnalysis,
    SyntheticEntity,
    Twin,
    TwinDeployment,
    User,
    UserSession,
    Visitor,
    Verification,
    Vulnerability,
    Workflow,
    WorkflowTransition,
    now,
)
from .embeddings import Embeddings
from .engine import EngineError
from .knowledge import Knowledge
from .security import RateLimit, hash_password, token_hash, verify_password
from .settings import ROOT, Settings, settings
from .sources import Sources
from .sources.github import GitHub, GitHubError, acting_as

log = logging.getLogger("honeytrap.api")
COOKIE = "honeytrap_session"
STATE_COOKIE = "honeytrap_cognito"
GUEST = "guest"
LOCAL_USER = "local-operator"
DIST = ROOT / "frontend/dist"
_LOOPBACK = {"127.0.0.1", "::1"}


class Login(BaseModel):
    username: str = Field(min_length=1, max_length=60)
    password: str = Field(min_length=1, max_length=200)


class NewUser(BaseModel):
    username: str = Field(pattern=r"^[\w.@-]{3,60}$")
    password: str = Field(min_length=10, max_length=200)
    role: Literal["admin", "viewer"] = "viewer"


class Connect(BaseModel):
    repository: str = Field(max_length=210)
    branch: str | None = Field(default=None, max_length=200)
    folder: str = Field(default="", max_length=200, pattern=r"^[\w./-]*$")
    # Analysis of someone else's code is refused, so a person has to state this.
    authorized: bool

    @field_validator("folder")
    @classmethod
    def inside_repository(cls, value: str) -> str:
        if ".." in value.split("/"):
            raise ValueError("The folder must be inside the repository")
        return value


class ApplicationChoice(BaseModel):
    application_id: str = Field(max_length=40)


class Scenario(BaseModel):
    scenario: Literal["idor", "change", "injection", "report", "traversal", "profile", "enumeration", "denials", "admin", "customer"] = "idor"


class Decision(BaseModel):
    approve: bool


class VisitorAnswer(BaseModel):
    """Who a visitor really was. Null takes the answer back."""

    answer: Literal["CUSTOMER", "ATTACKER"] | None


class AgentPreferences(BaseModel):
    # Agents that should work with built-in rules even when a model is available.
    rules_only: list[Literal["TWIN_GENERATOR", "DETECTIVE", "THREAT_INTELLIGENCE", "AUDITOR", "REMEDIATION", "VERIFICATION", "EVOLUTION", "ORCHESTRATOR"]]


class RemediationChoice(BaseModel):
    remediation_id: str = Field(max_length=40)


def inline_script_hashes() -> str:
    """Fingerprints of the few inline scripts Next.js writes into the page, so the policy allows those and no others."""
    page = DIST / "index.html"
    if not page.exists():
        return ""
    scripts = re.findall(r"<script>([\s\S]*?)</script>", page.read_text(encoding="utf-8"))
    return " ".join(f"'sha256-{base64.b64encode(hashlib.sha256(s.encode()).digest()).decode()}'" for s in dict.fromkeys(scripts))


def create_app(config: Settings = settings, database: Database | None = None, github: GitHub | None = None, model: LanguageModel | None = None, cloud: Any = None, cognito: Cognito | None = None) -> FastAPI:
    db = database or Database(config.database)
    bus = Bus()
    hub = github or GitHub(config, db)
    cloud = cloud or connect_cloud(config)
    identity = cognito or Cognito.from_settings(config)
    embeddings = Embeddings.from_settings(config)
    knowledge = Knowledge(db, embeddings.many if embeddings else None)
    core = Orchestrator(config, db, bus, model or LanguageModel.from_environment(), knowledge, hub, Sources(config, db, hub), cloud)
    core.services.tools["knowledge.search"] = library(cloud.config, knowledge).search
    sign_in_limit = RateLimit(10, 300)
    write_limit = RateLimit(120, 60)
    guest_limit = RateLimit(30, 3600)  # new guest accounts per address and hour

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        # A hosted copy has no person at the server, so its first administrator comes from the settings.
        if config.admin_password and not db.first(User, username=config.admin_username):
            db.add(User(username=config.admin_username, password_hash=hash_password(config.admin_password), role="admin"))
        await core.start()
        yield
        await core.stop()

    app = FastAPI(title="HONEYTRAP AI", version="2.0.0", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.core = core

    # ---- Protection that applies to every request

    allowed_hosts = {"localhost", "127.0.0.1", urlparse(config.dashboard_url).hostname}

    scripts = inline_script_hashes()
    # The hosted previews open at /__open/... and are redirected to the shop and decoy addresses, which the frame rule must name too.
    redirected = [u for u in config.frame_sources.split() if re.fullmatch(r"https?://[\w.:-]+", u)]
    frames = " ".join(["'self'", "http://localhost:*", "http://127.0.0.1:*", *(u for u in (config.sample_url, config.decoy_url) if u), *redirected])
    policy = (
        f"default-src 'self'; script-src 'self' {scripts}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; "
        f"worker-src 'self' blob:; connect-src 'self' ws: wss:; frame-src {frames}; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )

    def same_site(origin: str | None) -> bool:
        return origin is None or urlparse(origin).hostname in allowed_hosts

    @app.middleware("http")
    async def protect(request: Request, call_next: Any) -> Response:
        # A page on another site can neither post here nor reach this server through a renamed host.
        if request.url.hostname not in allowed_hosts:
            return JSONResponse({"error": "Unknown host"}, 421)
        if request.method not in ("GET", "HEAD") and not same_site(request.headers.get("origin")):
            return JSONResponse({"error": "Requests from other sites are refused"}, 403)
        response = await call_next(request)
        response.headers.update({"x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "x-frame-options": "DENY", "content-security-policy": policy})
        if request.url.path.startswith("/api/"):
            response.headers["cache-control"] = "no-store"
        return response

    @app.exception_handler(RequestValidationError)
    async def invalid(_: Request, error: RequestValidationError) -> JSONResponse:
        details = [f"{'.'.join(str(p) for p in e['loc'][1:]) or 'request'}: {e['msg']}" for e in error.errors()[:8]]
        return JSONResponse({"error": "The request is not valid", "details": details}, 422)

    @app.exception_handler(HTTPException)
    async def refused(_: Request, error: HTTPException) -> JSONResponse:
        return JSONResponse({"error": error.detail}, error.status_code)

    def answer(kind: type[Exception], status: int) -> None:
        @app.exception_handler(kind)
        async def handler(_: Request, error: Exception) -> JSONResponse:
            return JSONResponse({"error": str(error).strip("'\"")}, status)

    for kind, status in ((LookupError, 404), (Conflict, 409), (GitHubError, 502), (CognitoError, 502), (EngineError, 500)):
        answer(kind, status)

    @app.exception_handler(Exception)
    async def unexpected(_: Request, error: Exception) -> JSONResponse:
        log.exception("Request failed", exc_info=error)
        return JSONResponse({"error": "Something went wrong on the server. The log has the details."}, 500)

    # ---- Sign-in

    def user_of(token: str | None) -> User | None:
        session = db.first(UserSession, token_hash=token_hash(token)) if token else None
        return db.get(User, session.user_id) if session and session.expires_at > now() else None

    def is_guest(user: User) -> bool:
        return user.username == GUEST or user.username.startswith(f"{GUEST}-")

    def not_guest(user: User) -> None:
        """People and agent settings stay with the real administrator in the open demo."""
        if is_guest(user):
            raise HTTPException(403, "This is not available in the open demo")

    async def signed_in(request: Request) -> User:
        user = user_of(request.cookies.get(COOKIE))
        if not user:
            raise HTTPException(401, "Sign in to continue")
        # Whatever this request does on GitHub, it does with this person's own sign-in only.
        acting_as.set(user.username)
        if request.method != "GET":
            if user.role != "admin":
                raise HTTPException(403, "This account can look but not change anything")
            if not write_limit.allow(user.id):
                raise HTTPException(429, "Too many requests. Wait a minute and try again.")
        return user

    def start_session(request: Request, response: Response, user: User) -> dict[str, Any]:
        token = secrets.token_urlsafe(32)
        expires = datetime.now(UTC) + timedelta(hours=config.session_hours)
        db.remove(UserSession, UserSession.expires_at < now())
        db.add(UserSession(token_hash=token_hash(token), user_id=user.id, expires_at=expires.isoformat(timespec="milliseconds").replace("+00:00", "Z")))
        secure = request.headers.get("x-forwarded-proto", request.url.scheme) == "https"
        response.set_cookie(COOKIE, token, max_age=config.session_hours * 3600, httponly=True, samesite="strict", secure=secure)
        core.record(user.username, "SIGNED_IN")
        return user.public()

    def local_allowed(request: Request) -> bool:
        """The person at this computer may skip the password. Never true for a hosted copy or another machine."""
        return config.local and config.allow_local_sign_in and bool(request.client) and request.client.host in _LOOPBACK and "x-forwarded-for" not in request.headers

    auth = APIRouter(prefix="/api/auth")

    @auth.get("/status")
    async def status(request: Request, response: Response) -> Any:
        user = user_of(request.cookies.get(COOKIE))
        if user is None and config.open_dashboard and guest_limit.allow(request.client.host if request.client else "unknown"):
            # The open demo: each visitor gets a guest account of their own, so their GitHub sign-in stays theirs.
            user = db.add(User(username=f"{GUEST}-{secrets.token_hex(4)}", password_hash="!", role="admin"))
            start_session(request, response, user)
        return {"user": user.public() if user else None, "localSignIn": local_allowed(request), "cognito": identity is not None, "open": config.open_dashboard}

    @auth.post("/login")
    async def login(body: Login, request: Request, response: Response) -> Any:
        if not sign_in_limit.allow(request.client.host if request.client else "unknown"):
            raise HTTPException(429, "Too many attempts. Try again in a few minutes.")
        user = db.first(User, username=body.username)
        # The same work is done for an unknown name, so the answer time gives nothing away.
        stored = user.password_hash if user and ":" in user.password_hash else hash_password("no such user")
        if not await asyncio.to_thread(verify_password, body.password, stored) or not user:
            core.record("anonymous", "SIGN_IN_REFUSED")
            raise HTTPException(401, "That name and password do not match")
        return start_session(request, response, user)

    @auth.post("/local")
    async def local(request: Request, response: Response) -> Any:
        if not local_allowed(request):
            raise HTTPException(403, "Use a name and password")
        user = db.first(User, username=LOCAL_USER) or db.add(User(username=LOCAL_USER, password_hash="!", role="admin"))
        return start_session(request, response, user)

    @auth.get("/cognito/start")
    async def cognito_start(request: Request) -> Any:
        if not identity:
            raise HTTPException(404, "Cognito is not configured")
        if not sign_in_limit.allow(f"cognito:{request.client.host if request.client else 'unknown'}"):
            raise HTTPException(429, "Too many attempts. Try again in a few minutes.")
        address, state = identity.begin()
        response = RedirectResponse(address, 303)
        # Lax, because Cognito sends the browser back from another site. It ties the answer to this browser.
        response.set_cookie(STATE_COOKIE, state, max_age=600, httponly=True, samesite="lax", secure=config.dashboard_url.startswith("https"), path="/api/auth/cognito")
        return response

    @auth.get("/cognito/callback")
    async def cognito_callback(request: Request, code: Annotated[str, Query(max_length=2000)], state: Annotated[str, Query(max_length=200)]) -> Any:
        if not identity or not secrets.compare_digest(request.cookies.get(STATE_COOKIE, ""), state):
            raise HTTPException(403, "This sign-in was not started in this browser")
        name, role = await identity.finish(code, state)
        user = db.first(User, username=name) or db.add(User(username=name, password_hash="!", role=role))
        if user.role != role:
            db.update(user, role=role)
        # A page, not a redirect: a SameSite=Strict cookie is not sent along a redirect that began on another site.
        response = Response('<!doctype html><meta http-equiv="refresh" content="0;url=/"><title>Signed in</title><a href="/">Continue</a>', media_type="text/html")
        response.delete_cookie(STATE_COOKIE, path="/api/auth/cognito")
        start_session(request, response, user)
        return response

    @auth.post("/logout")
    async def logout(request: Request, response: Response) -> Any:
        if token := request.cookies.get(COOKIE):
            db.remove(UserSession, token_hash=token_hash(token))
        response.delete_cookie(COOKIE)
        return {"signedOut": True}

    # ---- Everything below needs a session; changes need an administrator

    api = APIRouter(prefix="/api", dependencies=[Depends(signed_in)])
    Person = Annotated[User, Depends(signed_in)]
    Limit = Annotated[int, Query(ge=1, le=500)]

    def found(model: type[Base], row_id: str, what: str) -> Any:
        row = db.get(model, row_id)
        if not row:
            raise LookupError(f"{what} not found")
        return row

    def application_name(row: Any) -> dict[str, Any]:
        application = db.get(Application, row.application_id)
        return {"application_name": application.name if application else None, "mode": application.mode if application else None}

    def accepted(message: str) -> JSONResponse:
        return JSONResponse({"accepted": True, "message": message}, 202)

    # ---- Applications

    def application_view(row: Application) -> dict[str, Any]:
        twin = core.latest_twin(row.id)
        connection = db.get(RepositoryConnection, row.repository_id)
        blueprint = core.latest_blueprint(row.id)
        return {
            **row.public(), "busy": core.busy(row.id), "repository": connection.public() if connection else None,
            "twin": {"id": twin.id, "status": twin.status, "url": twin.url} if twin else None,
            "generatable": blueprint.generatable if blueprint else None, "confidence": blueprint.confidence if blueprint else None,
        }  # fmt: skip

    @api.post("/applications/demo")
    async def add_demo(user: Person) -> Any:
        if not core.sample["running"]:
            await core.start_sample()
        return application_view(core.add_demo(user.username))

    @api.get("/applications")
    async def applications() -> Any:
        return [application_view(a) for a in db.list(Application)]

    @api.get("/applications/{row_id}")
    async def application(row_id: str) -> Any:
        row = core.application(row_id)
        return {**application_view(row), "analyses": [a.public() for a in db.list(SourceAnalysis, application_id=row.id, limit=30)]}

    @api.delete("/applications/{row_id}")
    async def remove_application(row_id: str, user: Person) -> Any:
        await core.remove(row_id, user.username)
        return {"removed": True}

    @api.post("/applications/{row_id}/analyze")
    async def analyze(row_id: str) -> Any:
        core.application(row_id)
        if core.busy(row_id):
            raise Conflict("This application is already being worked on")
        core.background(row_id, core.analyze(row_id))
        return accepted("Analysis started")

    @api.post("/applications/{row_id}/run")
    async def run_everything(row_id: str, user: Person) -> Any:
        core.application(row_id)
        if core.busy(row_id):
            raise Conflict("This application is already being worked on")
        core.background(row_id, core.run_everything(row_id, user.username))
        return accepted("The complete run started")

    @api.post("/applications/{row_id}/zap")
    async def zap(row_id: str, user: Person) -> Any:
        await core.zap_scan(row_id, user.username)
        return accepted("OWASP ZAP is scanning an isolated copy. This takes a few minutes.")

    @api.get("/applications/{row_id}/scans")
    async def scans(row_id: str) -> Any:
        core.application(row_id)
        return [s.public() for s in db.list(SecurityScan, application_id=row_id, limit=20)]

    @api.get("/applications/{row_id}/analysis")
    async def analysis(row_id: str) -> Any:
        core.application(row_id)
        row = db.first(SourceAnalysis, application_id=row_id)
        if not row:
            raise LookupError("This application has not been analysed")
        return row.public()

    @api.get("/applications/{row_id}/blueprint")
    async def blueprint(row_id: str) -> Any:
        row = core.latest_blueprint(core.application(row_id).id)
        if not row:
            raise LookupError("This application has no blueprint yet")
        # Page layouts and styles are only needed by the generator and are large.
        content = {k: v for k, v in row.content.items() if k not in ("components", "helpers", "stylesheet")}
        return {**row.public("content"), "content": content, "component_count": len(row.content.get("components", {}))}

    # ---- Sample website

    @api.get("/sample")
    async def sample() -> Any:
        manifest = json.loads((config.sample_source / "honeytrap.json").read_text(encoding="utf-8"))
        accounts = [{k: a[k] for k in ("label", "userId", "email", "password", "resources")} for a in manifest["testAccounts"]]
        return {**core.sample, "name": manifest["application"], "accounts": accounts, "note": "Synthetic accounts that exist only in the sample website"}

    @api.post("/sample/start")
    async def start_sample() -> Any:
        return await core.start_sample()

    @api.post("/sample/stop")
    async def stop_sample() -> Any:
        return await core.stop_sample()

    @api.post("/sample/reset")
    async def reset_sample(user: Person) -> Any:
        return application_view(await core.reset_demo(user.username))

    # ---- GitHub

    @api.get("/github/status")
    async def github_status() -> Any:
        return hub.status()

    @api.post("/github/sign-in")
    async def github_sign_in(user: Person) -> Any:
        return await hub.begin_sign_in()

    @api.post("/github/sign-in/check")
    async def github_check(user: Person) -> Any:
        result = await hub.finish_sign_in()
        if result["signedIn"]:
            core.record(user.username, "GITHUB_SIGNED_IN", result["account"])
        return result

    @api.post("/github/sign-out")
    async def github_sign_out(user: Person) -> Any:
        hub.sign_out()
        core.record(user.username, "GITHUB_SIGNED_OUT")
        return hub.status()

    @api.get("/github/repositories")
    async def github_repositories() -> Any:
        return await hub.repositories()

    @api.get("/github/branches")
    async def github_branches(repository: Annotated[str, Query(max_length=210)]) -> Any:
        return await hub.branches(repository)

    @api.post("/repositories/connect")
    async def connect(body: Connect, user: Person) -> Any:
        if not body.authorized:
            raise HTTPException(403, "Confirm that you own this repository or may analyse it")
        return application_view(await core.add_repository(user.username, body.repository.strip(), body.branch, body.folder.strip("/")))

    @api.get("/repositories")
    async def repositories() -> Any:
        return [r.public() for r in db.list(RepositoryConnection)]

    @api.get("/repositories/{row_id}")
    async def repository(row_id: str) -> Any:
        return found(RepositoryConnection, row_id, "Repository").public()

    @api.get("/repositories/{row_id}/branches")
    async def branches(row_id: str) -> Any:
        return await hub.branches(found(RepositoryConnection, row_id, "Repository").full_name)

    # ---- Digital twins

    def twin_view(row: Twin, full: bool = False) -> dict[str, Any]:
        made = row.generated or {}
        view = {**row.public("generated"), **application_name(row), "counts": {k: len(made.get(k, [])) for k in ("pages", "endpoints", "rules", "files", "unsupported")}}
        if full:
            # The decoy's passwords are for people testing it. They open nothing else.
            view |= {k: made.get(k, []) for k in ("pages", "endpoints", "rules", "files", "unsupported", "accounts")}
            view["entities"] = [e.public() for e in db.list(SyntheticEntity, twin_id=row.id)]
            view["deployments"] = [d.public() for d in db.list(TwinDeployment, twin_id=row.id, limit=20)]
        return view

    @api.post("/twins/generate")
    async def generate(body: ApplicationChoice) -> Any:
        core.application(body.application_id)
        if core.busy(body.application_id):
            raise Conflict("This application is already being worked on")
        return twin_view(await core.generate(body.application_id))

    @api.get("/twins")
    async def twins(application_id: str | None = None) -> Any:
        return [twin_view(t) for t in db.list(Twin, **({"application_id": application_id} if application_id else {}))]

    @api.get("/twins/{row_id}")
    async def twin(row_id: str) -> Any:
        return twin_view(found(Twin, row_id, "Digital twin"), full=True)

    @api.get("/twins/{row_id}/status")
    async def twin_status(row_id: str) -> Any:
        row = found(Twin, row_id, "Digital twin")
        health = await core.services.tools["twin.health"](id=row.id)
        return {"id": row.id, "status": row.status, "url": row.url, **health}

    @api.get("/twins/{row_id}/files/{name:path}")
    async def twin_file(row_id: str, name: str) -> Any:
        row = found(Twin, row_id, "Digital twin")
        # Only names from the generator's own list are ever opened.
        if name not in (row.generated or {}).get("files", []):
            raise LookupError("File not found")
        return PlainTextResponse((config.twins / row.id / name).read_text(encoding="utf-8"))

    def twin_action(name: str, message: str, work: Any) -> None:
        @api.post(f"/twins/{{row_id}}/{name}", name=f"twin_{name}")
        async def action(row_id: str, user: Person) -> Any:
            row = found(Twin, row_id, "Digital twin")
            if row.application_id in core._building:
                raise Conflict("This application is already being worked on")
            return twin_view(await work(row_id, user.username))

    twin_action("validate", "Validation", lambda i, _: core.validate(i))
    twin_action("deploy", "Deployment", lambda i, _: core.deploy(i))
    twin_action("stop", "Stop", core.stop_twin)
    twin_action("restart", "Restart", core.restart_twin)

    @api.post("/twins/{row_id}/attack")
    async def attack(row_id: str, body: Scenario, user: Person) -> Any:
        return await core.attack(row_id, body.scenario, user.username)

    @api.get("/scenarios")
    async def scenarios() -> Any:
        return list(SCENARIOS)

    # ---- Honeypots: decoys that are, or were, in front of visitors

    def honeypot_view(row: Twin) -> dict[str, Any]:
        events = db.count(HoneypotEvent, twin_id=row.id)
        return {"id": row.id, **application_name(row), "status": row.status, "url": row.url, "strategy": row.strategy, "events": events, "suspicious": db.count(HoneypotEvent, twin_id=row.id, classification="SUSPICIOUS"), "created_at": row.created_at}

    @api.get("/honeypots")
    async def honeypots() -> Any:
        return [honeypot_view(t) for t in db.list(Twin) if db.first(TwinDeployment, twin_id=t.id, purpose="LIVE")]

    @api.get("/honeypots/{row_id}/events")
    async def honeypot_events(row_id: str, limit: Limit = 200) -> Any:
        found(Twin, row_id, "Honeypot")
        return [e.public() for e in db.list(HoneypotEvent, twin_id=row_id, limit=limit)]

    @api.get("/honeypots/{row_id}/status")
    async def honeypot_status(row_id: str) -> Any:
        return {**honeypot_view(found(Twin, row_id, "Honeypot")), "health": await core.services.tools["twin.health"](id=row_id)}

    # ---- The shield: rules in front of a live decoy that stop an attack whatever the application is built with
    @api.get("/honeypots/{row_id}/shield")
    async def shield(row_id: str) -> Any:
        twin = found(Twin, row_id, "Honeypot")
        return await core.engine.call("twin.shield", 30, id=twin.id)

    @api.post("/honeypots/{row_id}/shield/{rule}/decision")
    async def decide_shield(row_id: str, rule: Annotated[str, Path(max_length=120, pattern=r"^shield_[\w,]+$")], body: Decision, user: Person) -> Any:
        twin = found(Twin, row_id, "Honeypot")
        answer = await core.engine.call("twin.shield.decide", 30, id=twin.id, rule=rule, decision="approve" if body.approve else "withdraw")
        core.record(user.username, "SHIELD_RULE_APPROVED" if body.approve else "SHIELD_RULE_WITHDRAWN", f"{rule} in front of {twin.id}")
        core.changed("twin", id=twin.id)
        return answer

    @api.get("/events")
    async def events(limit: Limit = 200) -> Any:
        return [{**e.public(), **application_name(e)} for e in db.list(HoneypotEvent, limit=limit)]

    @api.get("/visitors")
    async def visitors(limit: Limit = 200) -> Any:
        rows = sorted(db.list(Visitor, limit=2000), key=lambda v: v.last_seen or "", reverse=True)[:limit]
        return [{**v.public(), **application_name(v)} for v in rows]

    @api.get("/visitors/lessons")
    async def visitor_lessons() -> Any:
        return core.lessons()

    @api.post("/visitors/{row_id}/answer")
    async def answer_visitor(row_id: str, body: VisitorAnswer, user: Person) -> Any:
        return core.answer_visitor(row_id, body.answer, user.username).public()

    # ---- Threat intelligence

    @api.get("/intelligence/search")
    async def search(q: Annotated[str, Query(max_length=300)] = "", cwe: Annotated[str | None, Query(pattern=r"^CWE-\d{1,5}$")] = None, limit: Annotated[int, Query(ge=1, le=20)] = 10) -> Any:
        return {"query": q, "method": core.knowledge.method, "results": core.knowledge.search(q, cwe, limit)}

    @api.get("/intelligence/vulnerabilities")
    async def weaknesses() -> Any:
        return core.knowledge.weaknesses()

    @api.get("/intelligence/sources")
    async def intelligence_sources() -> Any:
        rows = sorted(db.list(IntelligenceSource), key=lambda s: (s.organization, s.title))
        return {"refreshing": core.knowledge.refreshing, "refresh_days": config.knowledge_refresh_days, "passages": db.count(IntelligenceDocument), "method": core.knowledge.method, "sources": [s.public() for s in rows]}

    @api.post("/intelligence/refresh")
    async def refresh(user: Person) -> Any:
        if core.knowledge.refreshing:
            raise Conflict("An update is already running")
        core.record(user.username, "INTELLIGENCE_REFRESH_STARTED")
        core.background("intelligence", core.intelligence.refresh())
        return accepted("The library is being updated")

    # ---- Investigations and vulnerabilities

    @api.get("/investigations")
    async def investigations() -> Any:
        return [{**i.public("hypothesis", "intelligence", "audit"), **application_name(i), "event_count": len(i.event_ids)} for i in db.list(Investigation)]

    def remediation_for(investigation_id: str) -> dict[str, Any]:
        vulnerability = db.first(Vulnerability, investigation_id=investigation_id)
        remediation = db.first(Remediation, vulnerability_id=vulnerability.id) if vulnerability else None
        return {"vulnerability": vulnerability.public() if vulnerability else None, "remediation": remediation.public() if remediation else None}

    @api.get("/investigations/{row_id}")
    async def investigation(row_id: str) -> Any:
        row = found(Investigation, row_id, "Investigation")
        return {**row.public(), **application_name(row), **remediation_for(row.id), "events": [e.public() for i in row.event_ids[:50] if (e := db.get(HoneypotEvent, i))]}

    @api.get("/investigations/{row_id}/evidence")
    async def evidence(row_id: str) -> Any:
        row = found(Investigation, row_id, "Investigation")
        audit = row.audit or {}
        return {
            "detective": (row.hypothesis or {}).get("evidence", []), "references": (row.intelligence or {}).get("references", []),
            "source": audit.get("evidence", []), "tests": audit.get("test_evidence", []), "scans": audit.get("scans", []),
        }  # fmt: skip

    @api.get("/vulnerabilities")
    async def vulnerabilities() -> Any:
        return [{**v.public(), **application_name(v), "remediation_id": r.id if (r := db.first(Remediation, vulnerability_id=v.id)) else None} for v in db.list(Vulnerability)]

    # ---- Remediation and verification

    def remediation_row(row_id: str) -> Remediation:
        """Accepts a remediation or the vulnerability it belongs to."""
        row = db.get(Remediation, row_id) or db.first(Remediation, vulnerability_id=row_id)
        if not row:
            raise LookupError("Remediation not found")
        return row

    def remediation_view(row: Remediation) -> dict[str, Any]:
        patch = db.first(CodePatch, remediation_id=row.id)
        tested = db.first(Verification, remediation_id=row.id)
        pull = db.first(PullRequest, remediation_id=row.id)
        vulnerability = db.get(Vulnerability, row.vulnerability_id)
        return {
            **row.public(), **application_name(row), "vulnerability": vulnerability.public() if vulnerability else None,
            "patch": patch.public("original_file", "files") if patch else None, "verification": {k: getattr(tested, k) for k in ("status", "passed", "total")} if tested else None,
            "pull_request": pull.public("body") if pull else None,
        }  # fmt: skip

    @api.get("/remediations")
    async def remediations() -> Any:
        return [remediation_view(r) for r in db.list(Remediation)]

    @api.post("/remediations/{row_id}/start")
    async def start_remediation(row_id: str, user: Person) -> Any:
        await core.retry_remediation(row_id, user.username)
        return accepted("Remediation started")

    @api.get("/remediations/{row_id}/status")
    async def remediation_status(row_id: str) -> Any:
        return remediation_view(remediation_row(row_id))

    @api.get("/remediations/{row_id}/patch")
    async def patch(row_id: str) -> Any:
        row = db.first(CodePatch, remediation_id=remediation_row(row_id).id)
        if not row:
            raise LookupError("There is no patch yet")
        return row.public()

    def download(text: str, name: str, kind: str) -> Response:
        return Response(text, media_type=kind, headers={"content-disposition": f'attachment; filename="{name}"'})

    @api.get("/remediations/{row_id}/patch/download")
    async def patch_file(row_id: str) -> Any:
        remediation = remediation_row(row_id)
        row = db.first(CodePatch, remediation_id=remediation.id)
        if not row:
            raise LookupError("There is no patch yet")
        return download(row.diff, f"{remediation.id}.patch", "text/x-diff")

    @api.get("/remediations/{row_id}/report/download")
    async def report_file(row_id: str) -> Any:
        remediation = remediation_row(row_id)
        _, _, verdict = core._evidence_for(remediation)
        row = db.first(CodePatch, remediation_id=remediation.id)
        tested = db.first(Verification, remediation_id=remediation.id)
        if not row or not tested:
            raise LookupError("The report is ready once the patch has been tested")
        patched = PatchResult(explanation=row.summary, function=verdict.function or "", **row.public("id", "created_at", "remediation_id", "attempt", "summary"))
        result = VerificationResult.model_validate(tested.public("id", "created_at", "remediation_id", "patch_id"))
        name = core.application(remediation.application_id).name
        return download(remediation_report(name, verdict, patched, result, core.model.label, remediation.decision), f"{remediation.id}-report.md", "text/markdown")

    @api.post("/remediations/{row_id}/decision")
    async def decide(row_id: str, body: Decision, user: Person) -> Any:
        return remediation_view(await core.decide(remediation_row(row_id).id, body.approve, user.username))

    @api.get("/verifications")
    async def verifications() -> Any:
        rows = db.list(Verification)
        return [{**v.public("before", "after", "log"), **application_name(r)} for v in rows if (r := db.get(Remediation, v.remediation_id))]

    @api.post("/verifications/{row_id}/run")
    async def run_verification(row_id: str, user: Person) -> Any:
        remediation = remediation_row(row_id)
        row = db.first(CodePatch, remediation_id=remediation.id)
        if not row or remediation.status == "RUNNING":
            raise Conflict("There is no finished patch to test")
        _, _, verdict = core._evidence_for(remediation)
        patched = PatchResult(explanation=row.summary, function=verdict.function or "", **row.public("id", "created_at", "remediation_id", "attempt", "summary"))
        core.record(user.username, "VERIFICATION_REPEATED", remediation.id)
        result = await core.verifier.verify(verdict, patched, core.sources.current(core.application(remediation.application_id)), remediation.workflow_id or "repeat", row.attempt)
        core._save_verification(remediation, row, result)
        return {"status": result.status, "passed": result.passed, "total": result.total}

    @api.get("/verifications/{row_id}/results")
    async def verification_results(row_id: str) -> Any:
        row = db.get(Verification, row_id) or db.first(Verification, remediation_id=remediation_row(row_id).id)
        if not row:
            raise LookupError("There are no test results yet")
        return row.public()

    # ---- Pull requests

    @api.post("/pull-requests/create")
    async def create_pull(body: RemediationChoice, user: Person) -> Any:
        return (await core.create_pull_request(body.remediation_id, user.username)).public()

    @api.get("/pull-requests")
    async def pulls() -> Any:
        return [{**p.public("body"), **application_name(p)} for p in db.list(PullRequest)]

    @api.get("/pull-requests/{row_id}")
    async def pull(row_id: str) -> Any:
        row = found(PullRequest, row_id, "Pull request")
        if row.number and row.state == "open":
            with contextlib.suppress(GitHubError):
                db.update(row, state=await hub.pull_request_state(row.repository, row.number))
        return row.public()

    # ---- Evolution

    @api.get("/evolution/reports")
    async def reports() -> Any:
        return [{**r.public(), **application_name(r)} for r in db.list(EvolutionReport, limit=50)]

    @api.get("/evolution/recommendations")
    async def recommendations() -> Any:
        return [{**r.public(), **application_name(r)} for r in db.list(EvolutionRecommendation, EvolutionRecommendation.status != "SUPERSEDED")]

    @api.post("/evolution/analyze")
    async def evolve(body: ApplicationChoice) -> Any:
        return (await core.evolve(body.application_id)).public()

    @api.post("/evolution/recommendations/{row_id}/approve")
    async def approve(row_id: str, user: Person) -> Any:
        return core.decide_recommendation(row_id, True, user.username).public()

    @api.post("/evolution/recommendations/{row_id}/reject")
    async def reject(row_id: str, user: Person) -> Any:
        return core.decide_recommendation(row_id, False, user.username).public()

    # ---- Workflows

    def timeline(workflow_id: str) -> list[dict[str, Any]]:
        steps = db.list(WorkflowTransition, workflow_id=workflow_id, limit=500)
        return [s.public() for s in sorted(steps, key=lambda s: s.sequence)]

    @api.get("/workflows")
    async def workflows() -> Any:
        return [{**w.public(), **application_name(w)} for w in db.list(Workflow)]

    @api.get("/workflows/{row_id}")
    async def workflow(row_id: str) -> Any:
        row = found(Workflow, row_id, "Workflow")
        return {**row.public(), **application_name(row), "timeline": timeline(row.id)}

    @api.post("/workflows/{row_id}/resume")
    async def resume(row_id: str, user: Person) -> Any:
        await core.resume(row_id, user.username)
        return accepted("The work continues")

    @api.get("/workflows/{row_id}/timeline")
    async def workflow_timeline(row_id: str) -> Any:
        return timeline(found(Workflow, row_id, "Workflow").id)

    # ---- Dashboard

    @api.get("/dashboard/overview")
    async def overview() -> Any:
        verified = db.count(Verification, status="PASSED")
        return {
            "protected_applications": db.count(Application, analysis_status="ANALYZED"), "connected_repositories": db.count(RepositoryConnection),
            "demo_applications": db.count(Application, mode="DEMO"), "digital_twins": db.count(Twin, Twin.status != "FAILED"), "active_honeypots": db.count(Twin, status="LIVE"),
            "events": db.count(HoneypotEvent), "suspicious": db.count(HoneypotEvent, classification="SUSPICIOUS"), "investigations": db.count(Investigation),
            "confirmed": db.count(Vulnerability), "patches": db.count(CodePatch), "verifications": {"passed": verified, "other": db.count(Verification) - verified},
            "pull_requests": db.count(PullRequest), "waiting_for_approval": db.count(Remediation, status="VERIFIED", decision=None),
            "sample": core.sample, "model": core.model.status(), "activity": [a.public() for a in db.list(AuditLog, limit=30)],
        }  # fmt: skip

    @api.get("/dashboard/agents")
    async def agents() -> Any:
        result = []
        for agent in core.agents:
            runs = db.list(AgentExecution, agent=agent.id, limit=20)
            last = runs[0] if runs else None
            result.append(
                {
                    **agent.describe(), "rules_only": agent.id in core.services.rules_only, "status": "WORKING" if last and last.status == "RUNNING" else "FAILED" if last and last.status == "FAILED" else "READY",
                    "current_task": last.task if last and last.status == "RUNNING" else None, "last_execution": last.public() if last else None,
                    "executions": db.count(AgentExecution, agent=agent.id), "failures": db.count(AgentExecution, agent=agent.id, status="FAILED"),
                }  # fmt: skip
            )
        return result

    @api.get("/agents/{agent_id}/executions")
    async def executions(agent_id: str, limit: Limit = 50) -> Any:
        return [r.public() for r in db.list(AgentExecution, agent=agent_id, limit=limit)]

    @api.get("/agents/{agent_id}/logs")
    async def agent_logs(agent_id: str, limit: Limit = 100) -> Any:
        return [r.public() for r in db.list(AgentLog, agent=agent_id, limit=limit)]

    @api.get("/dashboard/security-metrics")
    async def metrics() -> Any:
        rows = db.list(HoneypotEvent, limit=5000)
        minutes: dict[str, Counter[str]] = {}
        for row in reversed(rows):
            minutes.setdefault(row.created_at[:16] + "Z", Counter())[row.classification] += 1
        suspicious = [r for r in rows if r.classification == "SUSPICIOUS"]
        return {
            "timeline": [{"minute": m, "normal": c["NORMAL"], "suspicious": c["SUSPICIOUS"]} for m, c in list(minutes.items())[-60:]],
            "severity": {s: sum(r.severity == s for r in suspicious) for s in ("HIGH", "MEDIUM", "LOW")},
            "types": [{"type": t, "count": n} for t, n in Counter(r.event_type for r in suspicious).most_common()],
            "verdicts": dict(Counter(i.status for i in db.list(Investigation, limit=1000))),
        }  # fmt: skip

    @api.get("/audit-log")
    async def audit_log(limit: Limit = 100) -> Any:
        return [a.public() for a in db.list(AuditLog, limit=limit)]

    # ---- Settings: what is connected, never any secret

    @api.get("/settings")
    async def show_settings(user: Person) -> Any:
        not_guest(user)  # how the platform is set up is for the administrator
        model = core.model.status()
        runtime = await core.engine.call("runtime")
        in_docker = runtime["name"] == "docker"
        # Configured and not failing counts as connected: on AWS the investigations ask the model from the pipeline, not from here.
        state = "NOT_CONFIGURED" if model["mode"] == "deterministic" else "ERROR" if model["healthy"] is False else "CONNECTED"
        ready = db.count(IntelligenceSource, status="READY")
        tools = scanners.installed()

        def entry(name: str, status: str, detail: str, setting: str = "") -> dict[str, str]:
            return {"name": name, "status": status, "detail": detail, "setting": setting}

        used = f"{model['questions']} of at most {model['maximumQuestions']} questions asked."
        rules = "Agents use built-in rules. No model is called and no text is presented as written by AI."
        gemini = f"{model['model']} through the Gemini API. {used}" if model["mode"] == "gemini" else "Not used. Set AI_PROVIDER=gemini, GEMINI_MODEL_ID and a key."
        bedrock = f"{model['model']} in {config.bedrock_region}. {used}" if model["mode"] == "bedrock" else rules if model["mode"] == "deterministic" else "Not used: the agents use Google Gemini."
        account = hub.status()
        return {
            "integrations": [
                entry("Google Gemini", state if model["mode"] == "gemini" else "NOT_CONFIGURED", gemini, "AI_PROVIDER, GEMINI_MODEL_ID, GEMINI_KEY_PARAMETER"),
                entry("Amazon Bedrock", state if model["mode"] in ("bedrock", "deterministic") else "NOT_CONFIGURED", bedrock, "AI_PROVIDER, BEDROCK_MODEL_ID, BEDROCK_REGION"),
                entry("Strands Agents", state if model["mode"] != "deterministic" else "INSTALLED", "Runs every model call, with at most 3 turns. Only Threat Intelligence may call a tool: a search of the local library." if model["mode"] != "deterministic" else "Installed. Used once a model is switched on.", "AI_PROVIDER"),
                entry("GitHub", "CONNECTED" if account["signedIn"] else "NOT_CONFIGURED", f"Signed in with: {account['method']}" if account["signedIn"] else "Public repositories can be analysed. Sign in for private ones and for pull requests.", "GITHUB_APP_CLIENT_ID"),
                entry("Container runtime", "CONNECTED", "Docker. Each decoy runs the application itself in its own container, on a network with no way out.", "LIVE_DECOYS")
                if os.environ.get("LIVE_DECOYS") == "docker" else
                entry("Container runtime", "CONNECTED" if in_docker else "LOCAL" if config.twin_runtime == "process" else "FALLBACK", "Docker. Each decoy has its own container and a network with no way out." if in_docker else "Restricted Node.js processes, as TWIN_RUNTIME asks." if config.twin_runtime == "process" else "Docker is not running, so decoys run as restricted Node.js processes on this computer.", "TWIN_RUNTIME"),
                entry("Database", "CONNECTED", {"sqlite": "SQLite file on this computer", "postgresql": "PostgreSQL"}.get(db.kind, db.kind), "DATABASE_URL"),
                entry("Knowledge base", "CONNECTED" if ready else "NOT_CONFIGURED", f"{ready} official documents, searched on this computer with {core.knowledge.method}", "knowledge-base/"),
                entry("Security scanners", "CONNECTED" if any(tools.values()) else "NOT_CONFIGURED", "In use: " + ", ".join(k for k, v in tools.items() if v), "npm run setup:tools"),
                *cloud.status(),
                entry("Amazon Cognito", "CONNECTED" if identity else "NOT_CONFIGURED", "People can sign in through the user pool" if identity else "The platform's own accounts are used", "COGNITO_DOMAIN"),
                entry("Embeddings", "NOT_CONFIGURED" if not embeddings else {None: "UNTESTED", True: "CONNECTED", False: "ERROR"}[embeddings.healthy], f"{embeddings.model} is added to the keyword ranking" if embeddings else "Search uses keyword ranking alone", "BEDROCK_EMBEDDING_MODEL_ID"),
            ],
            "model": model, "github": account, "environment": config.environment, "session_hours": config.session_hours, "python": sys.version.split()[0],
        }  # fmt: skip

    @api.post("/settings/agents")
    async def agent_preferences(body: AgentPreferences, user: Person) -> Any:
        not_guest(user)
        content = {"rules_only": sorted(set(body.rules_only))}
        row = db.get(Preference, "agents")
        if row:
            db.update(row, content=content)
        else:
            db.add(Preference(id="agents", content=content))
        core.services.rules_only = set(content["rules_only"])
        core.record(user.username, "AGENT_SETTINGS_CHANGED", f"Built-in rules only: {', '.join(content['rules_only']) or 'none'}")
        core.changed("agents")
        return content

    @api.get("/users")
    async def users() -> Any:
        return [u.public() for u in db.list(User)]

    @api.post("/users")
    async def add_user(body: NewUser, user: Person) -> Any:
        not_guest(user)
        if db.first(User, username=body.username):
            raise Conflict("That name is taken")
        row = db.add(User(username=body.username, password_hash=await asyncio.to_thread(hash_password, body.password), role=body.role))
        core.record(user.username, "USER_ADDED", f"{row.username} ({row.role})")
        return row.public()

    @api.delete("/users/{row_id}")
    async def remove_user(row_id: str, user: Person) -> Any:
        not_guest(user)
        if row_id == user.id:
            raise Conflict("You cannot remove the account you are using")
        row = found(User, row_id, "User")
        db.remove(User, id=row.id)
        core.record(user.username, "USER_REMOVED", row.username)
        return {"removed": True}

    # ---- Live updates

    @app.websocket("/api/ws")
    async def live(socket: WebSocket) -> None:
        if not user_of(socket.cookies.get(COOKIE)) or not same_site(socket.headers.get("origin")):
            await socket.close(4401)
            return
        await socket.accept()
        queue = bus.subscribe()

        async def forward() -> None:
            await socket.send_json({"topic": "hello"})
            while True:
                await socket.send_json(await queue.get())

        sending = asyncio.create_task(forward())
        try:
            while True:
                await socket.receive_text()  # Only to notice when the browser leaves.
        except WebSocketDisconnect:
            pass
        finally:
            sending.cancel()
            bus.unsubscribe(queue)

    # ---- Health and dashboard files

    @app.get("/api/health")
    async def health() -> Any:
        return {"ok": True}

    app.include_router(auth)
    app.include_router(api)

    @app.api_route("/api/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
    async def no_such_endpoint(path: str) -> Any:
        raise HTTPException(404, "There is no such endpoint")

    @app.get("/{path:path}")
    async def dashboard(path: str) -> Any:
        wanted = (DIST / path).resolve()
        if path and wanted.is_relative_to(DIST) and wanted.is_file():
            return FileResponse(wanted, headers={"cache-control": "public, max-age=31536000, immutable"} if path.startswith("_next/static/") else None)
        if not (DIST / "index.html").exists():
            return PlainTextResponse('The dashboard has not been built. Run "npm run build".', 503)
        return FileResponse(DIST / "index.html", headers={"cache-control": "no-store"})

    return app
