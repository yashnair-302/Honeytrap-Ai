"""Agent 8. Runs the other seven in order and is the only one that moves a workflow on.

Privileged actions (starting containers, writing to GitHub) exist only here.
The same code path serves the sample website and GitHub repositories. With AWS
configured, an investigation runs in Step Functions and is followed from here.
"""

import asyncio
import difflib
import json
import logging
import shutil
from collections import defaultdict
from collections.abc import Coroutine
from itertools import count
from typing import Any, ClassVar

from pydantic import BaseModel, Field, ValidationError

from backend.bus import Bus
from backend.database import (
    AgentExecution, AgentLog, Application, AuditLog, Blueprint, CodePatch, Database, EvolutionRecommendation,
    EvolutionReport, HoneypotEvent, Investigation, new_id, now, Preference, PullRequest, Remediation,
    RepositoryConnection, SecurityScan, SourceAnalysis, SyntheticEntity, Twin, TwinDeployment, Verification,
    Visitor, Vulnerability, Workflow, WorkflowTransition,
)
from backend.engine import Engine
from backend.knowledge import Knowledge, unpack_snapshot
from backend.security import redact
from backend.settings import Settings
from backend.sources import Sources
from backend.sources.github import GitHub, GitHubError, acting_as

from ..auditor import AuditorAgent
from ..base import Agent, Run, Services
from ..detective import DetectiveAgent, behaviour, classify, probes, suspicion
from ..detective.visitors import ATTACKER, CUSTOMER, judge, judge_signs, learn, lessons, visits_of
from ..evolution import EvolutionAgent, options_for
from ..messages import Hypothesis, IncomingEvent, Intelligence, Message, PatchResult, Verdict, VerificationResult
from ..models import LanguageModel, untrusted
from ..patterns import pattern
from ..remediation import RemediationAgent, attack_behaviour, may_retry, patch_evidence, unpatchable
from ..threat_intelligence import ThreatIntelligenceAgent
from ..toolbox import engine_tools
from ..twin_generator import TwinGeneratorAgent
from ..verification import VerificationAgent
from .report import describe_pull_request
from .states import check

log = logging.getLogger("honeytrap.orchestrator")
SNAPSHOT_KEY = "knowledge/snapshot.json.gz"
SCENARIOS = ("idor", "change", "injection", "report", "traversal", "profile", "enumeration", "denials", "admin", "customer")
STABLE = ("APPLICATION_BLUEPRINT_CREATED", "TWIN_GENERATED", "TWIN_VALIDATION_PASSED", "HONEYPOT_ACTIVE")


class RunSummary(BaseModel):
    summary: str = Field(min_length=20, max_length=700)


class Conflict(Exception):
    """The request makes sense, but not right now. The message says what to do first."""


class Orchestrator(Agent):
    id = "ORCHESTRATOR"
    name = "Central Orchestrator"
    role = "Runs the other agents in order, keeps the workflow state and audit trail, and asks a person before anything leaves the system."
    instructions = (
        "You summarise a finished security workflow for a busy engineer. Use only the recorded steps, keep their outcome exactly as it is, "
        "and say what a person has to do next. You do not decide anything: moves between stages follow a fixed table."
    )
    tools: ClassVar[frozenset[str]] = frozenset({"twin.start", "twin.stop", "twin.health", "twin.remove", "twin.attack", "sample.start", "sample.stop", "github.open_pull_request", "workspaces.remove", "zap.scan", "decoy.reproduce", "decoy.testPatch"})
    receives = "Requests from people and events from decoys"
    returns = "Workflow with its full history"

    def __init__(self, settings: Settings, database: Database, bus: Bus, model: LanguageModel, knowledge: Knowledge, github: GitHub, sources: Sources, cloud: Any = None) -> None:
        super().__init__(Services(database, bus, model))
        self._points: dict[str, float] | None = None
        # Per workflow: the live decoy and the attack repeated on it, to test a patch on it later.
        self._decoys: dict[str, dict[str, Any]] = {}
        self.settings, self.db, self.bus, self.model = settings, database, bus, model
        self.knowledge, self.github, self.sources = knowledge, github, sources
        self.engine = Engine(settings, self._on_engine_event)
        # Set when investigations, decoys or both are configured to run on AWS.
        self.cloud = cloud
        self.services.tools |= engine_tools(self.engine)
        self.services.tools |= {
            "knowledge.search": knowledge.search, "knowledge.refresh": self._refresh_knowledge,
            "github.open_pull_request": github.open_pull_request,
        }  # fmt: skip
        if cloud and cloud.decoys:
            # A copy: the cloud tools call the local ones they replace, so they must not see themselves.
            self.services.tools |= cloud.decoys.tools(dict(self.services.tools), self.ingest)
        self.services.rules_only = set((database.get(Preference, "agents") or Preference(id="agents", content={})).content.get("rules_only", []))
        self.generator = TwinGeneratorAgent(self.services)
        self.detective = DetectiveAgent(self.services)
        self.intelligence = ThreatIntelligenceAgent(self.services)
        self.auditor = AuditorAgent(self.services)
        self.remediator = RemediationAgent(self.services)
        self.verifier = VerificationAgent(self.services)
        self.evolution = EvolutionAgent(self.services)
        self.agents: list[Agent] = [self.generator, self.detective, self.intelligence, self.auditor, self.remediator, self.verifier, self.evolution, self]
        self._building: set[str] = set()
        self._investigating: defaultdict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self._tasks: defaultdict[str, set[asyncio.Task[Any]]] = defaultdict(set)
        self.sample: dict[str, Any] = {"running": False, "url": settings.sample_url, "error": None}

    # ---- Bookkeeping ------------------------------------------------------------

    def changed(self, topic: str, **data: Any) -> None:
        self.bus.publish(topic, **data)

    def record(self, actor: str, action: str, detail: str = "") -> None:
        self.db.add(AuditLog(actor=actor, action=action, detail=redact(detail)[:2000]))
        log.info("%s %s %s", actor, action, redact(detail)[:300])
        self.changed("audit")

    async def move(self, workflow: Workflow, state: str, agent: str, message: str, evidence: list[str] | None = None, status: str | None = None) -> None:
        """Checks and records one step. Nothing else in the program changes a workflow's state."""
        check(workflow.state, state)
        steps = self.db.count(WorkflowTransition, workflow_id=workflow.id)
        self.db.add(WorkflowTransition(workflow_id=workflow.id, sequence=steps + 1, state=state, agent=agent, message=redact(message)[:2000], evidence=[redact(e)[:400] for e in evidence or []]))
        self.db.update(workflow, state=state, updated_at=now(), **({"status": status} if status else {}))
        self.record(agent, state, f"{workflow.id}: {message}")
        self.changed("workflow", id=workflow.id, state=state)
        if self.settings.step_delay:
            await asyncio.sleep(self.settings.step_delay)

    async def fail(self, workflow: Workflow, error: Exception) -> None:
        reason = str(error) or type(error).__name__
        log.warning("Workflow %s failed: %s", workflow.id, reason)
        self.db.update(workflow, error=redact(reason)[:2000])
        if workflow.state != "FAILED":
            await self.move(workflow, "FAILED", self.id, reason, status="FAILED")

    def background(self, application_id: str, work: Coroutine[Any, Any, Any]) -> asyncio.Task[Any]:
        async def guarded() -> Any:
            try:
                return await work
            except Conflict as error:
                log.info("Background work stopped: %s", error)
            except Exception:
                log.exception("Background work failed")

        task = asyncio.create_task(guarded())
        self._tasks[application_id].add(task)
        task.add_done_callback(self._tasks[application_id].discard)
        return task

    def application(self, application_id: str | None) -> Application:
        found = self.db.get(Application, application_id)
        if not found:
            raise LookupError("Application not found")
        return found

    def _twin(self, twin_id: str | None) -> Twin:
        found = self.db.get(Twin, twin_id)
        if not found:
            raise LookupError("Digital twin not found")
        return found

    def latest_blueprint(self, application_id: str) -> Blueprint | None:
        return self.db.first(Blueprint, application_id=application_id)

    def latest_twin(self, application_id: str) -> Twin | None:
        return self.db.first(Twin, application_id=application_id)

    async def _refresh_knowledge(self) -> dict[str, int]:
        return await self.knowledge.refresh(lambda title: self.changed("intelligence", title=title))

    # ---- Start and stop ------------------------------------------------------------

    async def start(self) -> None:
        """Decoys do not survive a restart, so open work is closed and finished results stay readable."""
        for scan in self.db.list(SecurityScan, status="RUNNING"):
            self.db.update(scan, status="FAILED", detail="The server restarted during the scan", finished_at=now())
        for twin in self.db.list(Twin, Twin.status.in_(("LIVE", "VALIDATING", "DEPLOYING"))):
            self.db.update(twin, status="STOPPED", url=None)
        for deployment in self.db.list(TwinDeployment, TwinDeployment.status.in_(("RUNNING", "STARTING"))):
            self.db.update(deployment, status="STOPPED", stopped_at=now())
        for workflow in self.db.list(Workflow, Workflow.status.in_(("RUNNING", "MONITORING"))):
            self.db.update(workflow, status="INTERRUPTED", error="The server restarted before this finished")
        for run in self.db.list(AgentExecution, status="RUNNING"):
            self.db.update(run, status="FAILED", error="The server restarted", finished_at=now())
        if self.cloud and self.cloud.decoys and (stopped := await self.cloud.decoys.stop_everything()):
            self.record(self.id, "OLD_DECOYS_STOPPED", f"{stopped} left over on Fargate")
        await self.start_sample()
        self.background("schedule", self._keep_knowledge_current())

    async def _keep_knowledge_current(self) -> None:
        """The local counterpart of the EventBridge schedule: checks every hour whether an update is due."""
        while True:
            if self.cloud and self.cloud.investigations:
                await self._load_snapshot()
            if self.knowledge.due(self.settings.knowledge_refresh_days) and not self.knowledge.refreshing:
                self.record(self.id, "INTELLIGENCE_REFRESH_SCHEDULED", f"Documents are older than {self.settings.knowledge_refresh_days} days")
                await self.intelligence.refresh()
            await asyncio.sleep(3600)

    async def _load_snapshot(self) -> None:
        """Takes over documents that the scheduled Lambda function has updated."""
        store = self.cloud.investigations.store
        try:
            if await asyncio.to_thread(store.has, SNAPSHOT_KEY):
                count = self.knowledge.load(unpack_snapshot(await asyncio.to_thread(store.download, SNAPSHOT_KEY)))
                if count:
                    self.record(self.id, "INTELLIGENCE_LOADED_FROM_AWS", f"{count} documents")
        except Exception:
            log.exception("The security documents on AWS could not be read; the local ones stay in use")

    async def stop(self) -> None:
        for tasks in list(self._tasks.values()):
            for task in list(tasks):
                task.cancel()
        if self.cloud and self.cloud.decoys:
            await self.cloud.decoys.stop_everything()
        await self.engine.stop()

    async def start_sample(self) -> dict[str, Any]:
        try:
            started = await self.services.tools["sample.start"](source=str(self.settings.sample_source))
            error = None if started["frontendBuilt"] else "The sample website's pages have not been built. Run: npm run build"
            self.sample = {"running": True, "url": self.settings.sample_url, "error": error}
        except Exception as error:
            self.sample = {"running": False, "url": self.settings.sample_url, "error": str(error)}
        self.changed("sample")
        return self.sample

    async def stop_sample(self) -> dict[str, Any]:
        await self.services.tools["sample.stop"]()
        self.sample = {"running": False, "url": self.settings.sample_url, "error": None}
        self.changed("sample")
        return self.sample

    async def _on_engine_event(self, name: str, data: dict[str, Any]) -> None:
        try:
            if name == "honeypot.event":
                await self.ingest(data["twinId"], data["event"])
            elif name == "twin.stopped" and (twin := self.db.get(Twin, data["twinId"])) and twin.status == "LIVE":
                self._close_deployment(twin, "The decoy stopped by itself")
                self.db.update(twin, status="STOPPED", url=None)
                self.changed("twin", id=twin.id)
            elif name == "sample.stopped" and self.sample["running"]:
                self.sample = {**self.sample, "running": False, "error": "The sample website stopped by itself"}
                self.changed("sample")
        except Exception:
            log.exception("An engine event could not be handled")

    # ---- Onboarding ------------------------------------------------------------------

    def add_demo(self, user: str) -> Application:
        existing = self.db.first(Application, mode="DEMO")
        if existing:
            return existing
        application = self.db.add(Application(name="HoneyShop", mode="DEMO", revision="built-in", authorized_by=user, strategy={"key": "balanced"}))
        self.record(user, "DEMO_APPLICATION_ADDED", application.name)
        self.changed("application", id=application.id)
        return application

    async def add_repository(self, user: str, full_name: str, branch: str | None, subfolder: str) -> Application:
        found = await self.github.repository(full_name)
        if found["private"] and self.settings.open_dashboard:
            raise Conflict("Private repositories cannot be connected to the open demo, because everyone using it would see their code")
        branch = branch or found["default_branch"]
        revision = await self.github.revision(found["full_name"], branch)
        if self.db.first(RepositoryConnection, full_name=found["full_name"], branch=branch, subfolder=subfolder):
            raise Conflict("That repository, branch and folder is already connected")
        connection = self.db.add(RepositoryConnection(**found, branch=branch, subfolder=subfolder))
        name = found["full_name"].split("/")[1]
        application = self.db.add(Application(name=name, mode="GITHUB", repository_id=connection.id, branch=branch, revision=revision, authorized_by=user, strategy={"key": "balanced"}))
        self.record(user, "REPOSITORY_CONNECTED", f"{found['full_name']}@{branch}. The user confirmed they may analyse it")
        self.changed("application", id=application.id)
        return application

    # ---- Analyse, generate, validate, deploy ----------------------------------------

    def _claim(self, application: Application) -> None:
        if application.id in self._building:
            raise Conflict("This application is already being worked on")
        self._building.add(application.id)

    def _open_workflow(self, application: Application) -> Workflow | None:
        """The application's latest workflow that is still on its way to a live decoy."""
        workflow = self.db.first(Workflow, application_id=application.id, investigation_id=None)
        return workflow if workflow and workflow.status in ("READY", "RUNNING") else None

    async def analyze(self, application_id: str) -> Workflow:
        application = self.application(application_id)
        self._claim(application)
        try:
            return await self._analyze(application)
        finally:
            self._building.discard(application.id)

    async def _analyze(self, application: Application) -> Workflow:
        workflow = self.db.add(Workflow(application_id=application.id, ai_mode=self.model.label))
        analysis = self.db.add(SourceAnalysis(application_id=application.id))
        self.db.update(application, analysis_status="ANALYZING")
        try:
            source, note = await self.sources.fetch(application)
            await self.move(workflow, "SOURCE_RECEIVED", self.id, note, [f"Authorised by {application.authorized_by}"])
            await self.move(workflow, "SOURCE_ANALYSIS_STARTED", self.generator.id, "Reading routes, pages, data models and access rules")
            result = await self.generator.analyze(source, workflow.id)
            content = result.content
            blueprint = self.db.add(Blueprint(application_id=application.id, analysis_id=analysis.id, confidence=result.confidence, generatable=result.generatable, content=content))
            facts = content["source"]
            self.db.update(analysis, status="COMPLETED", finished_at=now(), revision=source.revision, sha256=facts["sha256"], files=facts["files"], bytes=facts["bytes"])
            names = [content["framework"]["backend"], content["framework"]["frontend"] if content["pages"] or content.get("decoyMode") == "live" else None]
            self.db.update(
                application, name=content["application"], revision=source.revision, framework=" + ".join(filter(None, names)) or "Not recognised",
                language=content["framework"]["language"], analysis_status="ANALYZED", last_analyzed_at=now(),
            )  # fmt: skip
            evidence = [
                f"{facts['files']} source files read", f"{len(content['securitySensitiveEndpoints'])} security-sensitive endpoints",
                f"{len(content['unsupported'])} unsupported features", f"Confidence {result.confidence:.0%}", *result.reasons,
            ]  # fmt: skip
            await self.move(workflow, "APPLICATION_BLUEPRINT_CREATED", self.generator.id, result.summary, evidence, status="READY")
            self.changed("application", id=application.id, blueprint=blueprint.id)
        except Exception as error:
            self.db.update(analysis, status="FAILED", finished_at=now(), error=str(error)[:2000])
            self.db.update(application, analysis_status="FAILED")
            await self.fail(workflow, error)
        return workflow

    async def generate(self, application_id: str) -> Twin:
        application = self.application(application_id)
        workflow = self._open_workflow(application)
        blueprint = self.latest_blueprint(application.id)
        if not blueprint or not workflow or workflow.state != "APPLICATION_BLUEPRINT_CREATED":
            raise Conflict("Analyse the application first")
        if not blueprint.generatable:
            raise Conflict(f"A decoy cannot be generated: {'; '.join(blueprint.content['missing'])}")
        self._claim(application)
        try:
            return await self._generate(application, workflow, blueprint)
        finally:
            self._building.discard(application.id)

    async def _generate(self, application: Application, workflow: Workflow, blueprint: Blueprint) -> Twin:
        strategy = application.strategy or {"key": "balanced"}
        twin = self.db.add(Twin(id=new_id("twin"), application_id=application.id, blueprint_id=blueprint.id, status="GENERATING", strategy=strategy.get("key", "balanced")))
        self.db.update(workflow, twin_id=twin.id, status="RUNNING")
        try:
            await self.move(workflow, "TWIN_GENERATION_STARTED", self.generator.id, "Writing pages, APIs, synthetic records and monitoring rules")
            result = await self.generator.generate(twin.id, blueprint.content, options_for(strategy), workflow.id, self.sources.current(application))
            self.db.update(twin, generated=result.generated, status="GENERATED")
            for entity in result.generated["entities"]:
                self.db.add(SyntheticEntity(twin_id=twin.id, entity=entity["entity"], table=entity["table"], rows=entity["rows"]))
            made = result.generated
            evidence = [f"{len(made['pages'])} pages", f"{len(made['endpoints'])} endpoints", f"{len(made['rules'])} monitoring rules", f"Strategy: {twin.strategy}"]
            if made.get("mode") == "live":
                evidence = [f"Built with {made['stack']['how']}", f"Listens on port {made['stack']['port']}", f"{len(made['endpoints'])} addresses known from the source", f"{len(made['rules'])} monitoring rules, learned from traffic"]
                if made.get("standIns"):
                    evidence.append(f"Synthetic stand-ins for secret files that were never downloaded: {', '.join(made['standIns'][:5])}")
            await self.move(workflow, "TWIN_GENERATED", self.generator.id, result.summary, evidence, status="READY")
        except Exception as error:
            self.db.update(twin, status="FAILED")
            await self.fail(workflow, error)
        self.changed("twin", id=twin.id)
        return twin

    async def _start_container(self, twin: Twin, purpose: str) -> tuple[TwinDeployment, str]:
        async def work(run: Run) -> Any:
            deployment = self.db.add(TwinDeployment(twin_id=twin.id, purpose=purpose, log=[]))
            self._note(deployment, f"Starting for {'validation' if purpose == 'VALIDATION' else 'visitors'}")
            try:
                started = await run.use("twin.start", id=twin.id, live=purpose == "LIVE")
            except Exception as error:
                self._note(deployment, f"Failed: {error}")
                self.db.update(deployment, status="FAILED", stopped_at=now())
                raise
            self.db.update(deployment, status="RUNNING", runtime=started["runtimeLabel"], container=started["container"], image=started["image"], port=started["port"])
            if started["image"]:
                self._note(deployment, f"Built image {started['image']} ({started['imageBytes'] // 1_000_000} MB)")
            url = started.get("url") or self.settings.public_decoy_url(started["port"])
            self._note(deployment, f"{started['runtimeLabel']} ready at {url}")
            return _Deployed(summary=f"{started['runtimeLabel']} started", reference=deployment.id, deployment=deployment, url=url)

        result = await self.run(f"Start the decoy for {purpose.lower()}", work, reference=twin.id)
        return result.deployment, result.url

    def _note(self, deployment: TwinDeployment, message: str) -> None:
        self.db.update(deployment, log=[*deployment.log, {"at": now(), "message": redact(message)[:400]}])
        self.changed("twin", id=deployment.twin_id)

    def _close_deployment(self, twin: Twin, reason: str) -> None:
        for deployment in self.db.list(TwinDeployment, twin_id=twin.id, status="RUNNING"):
            self.db.update(deployment, status="STOPPED", stopped_at=now())
            self._note(deployment, reason)

    async def _halt(self, twin: Twin, reason: str) -> None:
        # Marked first, so the stop is not mistaken for a crash.
        if twin.status == "LIVE":
            self.db.update(twin, status="STOPPED", url=None)
        await self.services.tools["twin.stop"](id=twin.id)
        self._close_deployment(twin, reason)

    def _workflow_of(self, twin: Twin) -> Workflow | None:
        return self.db.first(Workflow, twin_id=twin.id, investigation_id=None)

    async def validate(self, twin_id: str) -> Twin:
        """Starts the decoy in its isolated environment, checks it, and stops it again."""
        twin = self._twin(twin_id)
        application = self.application(twin.application_id)
        workflow = self._workflow_of(twin)
        if not twin.generated or twin.status in ("LIVE", "FAILED") or not workflow or workflow.state not in ("TWIN_GENERATED", "TWIN_VALIDATION_PASSED"):
            raise Conflict("Generate a decoy first, and stop it if it is live")
        self._claim(application)
        try:
            return await self._validate(application, twin, workflow)
        finally:
            self._building.discard(application.id)

    async def _validate(self, application: Application, twin: Twin, workflow: Workflow) -> Twin:
        try:
            self.db.update(twin, status="VALIDATING")
            self.db.update(workflow, status="RUNNING")
            await self.move(workflow, "TWIN_VALIDATION_STARTED", self.generator.id, "Starting the decoy in isolation and testing it")
            blueprint = self.db.get(Blueprint, twin.blueprint_id)
            assert blueprint
            deployment, _ = await self._start_container(twin, "VALIDATION")
            source = self.sources.current(application)
            try:
                result = await self.generator.validate(twin.id, blueprint.content, twin.generated, source, workflow.id)
                if not result.passed:
                    self._note(deployment, "Some checks failed, so they are repeated once")
                    result = await self.generator.validate(twin.id, blueprint.content, twin.generated, source, workflow.id)
            finally:
                await self._halt(twin, "Validation finished")
            self.db.update(twin, validation={"passed": result.passed, "checks": result.checks, "counts": result.counts, "environment": deployment.runtime})
            failed = [c for c in result.checks if not c["passed"] and c.get("required", True)]
            if failed:
                raise RuntimeError("Validation failed: " + "; ".join(f"{c['name']} ({c['detail']})" for c in failed))
            self.db.update(twin, status="VALIDATED")
            evidence = [f"{c['name']}: {c['detail']}" for c in result.checks]
            required = [c for c in result.checks if c.get("required", True)]
            await self.move(workflow, "TWIN_VALIDATION_PASSED", self.generator.id, f"All {len(required)} required checks passed", evidence, status="READY")
        except Exception as error:
            self.db.update(twin, status="FAILED", url=None)
            await self.fail(workflow, error)
        self.changed("twin", id=twin.id)
        return twin

    async def deploy(self, twin_id: str) -> Twin:
        """Puts a validated decoy in front of visitors. It replaces the application's previous decoy."""
        twin = self._twin(twin_id)
        application = self.application(twin.application_id)
        if not (twin.validation or {}).get("passed") or twin.status not in ("VALIDATED", "STOPPED"):
            raise Conflict("Validate this decoy first" if twin.status != "LIVE" else "This decoy is already live")
        self._claim(application)
        workflow = self._workflow_of(twin)
        try:
            for other in self.db.list(Twin, application_id=application.id, status="LIVE"):
                await self._halt(other, "Replaced by a newer decoy")
            self.db.update(twin, status="DEPLOYING")
            deployment, url = await self._start_container(twin, "LIVE")
            health = await self.services.tools["twin.health"](id=twin.id)
            if not health["responding"]:
                raise RuntimeError("The decoy started but does not answer")
            self.db.update(twin, status="LIVE", url=url)
            self._note(deployment, f"Answering in {health['milliseconds']} ms")
            if workflow and workflow.state == "TWIN_VALIDATION_PASSED":
                await self.move(workflow, "HONEYPOT_ACTIVE", self.id, f"The decoy is live and monitored ({deployment.runtime})", [url], status="MONITORING")
            else:
                self.record(self.id, "HONEYPOT_RESTARTED", twin.id)
        except Exception as error:
            await self._halt(twin, "Deployment failed")
            self.db.update(twin, status="FAILED", url=None)
            if workflow and workflow.status not in ("AWAITING_APPROVAL", "CLOSED", "APPROVED", "REJECTED"):
                await self.fail(workflow, error)
        finally:
            self._building.discard(application.id)
        self.changed("twin", id=twin.id)
        return twin

    async def stop_twin(self, twin_id: str, user: str) -> Twin:
        twin = self._twin(twin_id)
        await self._halt(twin, f"Stopped by {user}")
        self.record(user, "HONEYPOT_STOPPED", twin.id)
        self.changed("twin", id=twin.id)
        return twin

    async def restart_twin(self, twin_id: str, user: str) -> Twin:
        await self.stop_twin(twin_id, user)
        return await self.deploy(twin_id)

    # ---- Monitoring -------------------------------------------------------------------

    async def ingest(self, twin_id: str, raw: dict[str, Any]) -> HoneypotEvent | None:
        twin = self._twin(twin_id)
        try:
            incoming = IncomingEvent.model_validate(raw)
        except ValidationError as error:
            self.record(self.id, "EVENT_REJECTED", f"{twin.id}: {error.error_count()} invalid fields")
            return None
        if self.db.get(HoneypotEvent, incoming.event_id):
            return None
        blueprint = self.db.get(Blueprint, twin.blueprint_id)
        account_table = ((blueprint.content if blueprint else {}).get("authentication") or {}).get("principalTable")
        event = HoneypotEvent(twin_id=twin.id, application_id=twin.application_id, **classify(incoming, twin.generated.get("rules", []), account_table))
        event.behaviour = behaviour(event, self._visits(twin, event))
        self.db.add(event)
        self._meet(event, twin)
        self.changed("event", id=event.id, classification=event.classification)
        if self.cloud and self.cloud.forwarder and twin.application_id:
            self.background("forward", self.cloud.forwarder.send(twin.id, incoming.model_dump()))
        if event.classification == "SUSPICIOUS" and twin.application_id:
            self.background(twin.application_id, self._respond(event, twin))
        return event

    def _visits(self, twin: Twin, event: HoneypotEvent) -> list[HoneypotEvent]:
        """This visitor's history and the newest visits of all. Separate, so a flood of noise cannot push out the first."""
        own = self.db.list(HoneypotEvent, twin_id=twin.id, actor=event.actor, limit=300) if event.actor else []
        recent = self.db.list(HoneypotEvent, twin_id=twin.id, limit=300)
        return [*own, *(e for e in recent if e.id not in {o.id for o in own})]

    # ---- Customers and attackers

    @property
    def points(self) -> dict[str, float]:
        """What each sign counts for, after everything people have said about visitors."""
        if self._points is None:
            self._points = learn([(a["signs"], a["answer"] == ATTACKER) for a in self._answers().values()])
        return self._points

    def _answers(self) -> dict[str, dict[str, Any]]:
        row = self.db.get(Preference, "visitor-answers")
        return dict(row.content) if row else {}

    def _meet(self, event: HoneypotEvent, twin: Twin) -> None:
        """Updates who this visitor seems to be. What a person has said about them stays."""
        history = self._visits(twin, event)
        visits = visits_of(event, history)
        judgement = judge(visits, self.points)
        key = event.actor or f"ip:{event.source_ip or 'unknown'}"
        known = self.db.first(Visitor, twin_id=twin.id, key=key) or self.db.add(Visitor(twin_id=twin.id, application_id=twin.application_id, key=key))
        self.db.update(
            known, verdict=known.answer or judgement.verdict, score=judgement.score, signs=judgement.signs, requests=judgement.requests,
            user_agent=event.user_agent, simulated=known.simulated or event.simulated, last_seen=event.created_at,
        )  # fmt: skip
        if event.actor and any(e.actor is None for e in visits):
            # The visitor without a session has signed in, so there is one visitor and not two.
            anonymous = self.db.first(Visitor, twin_id=twin.id, key=f"ip:{event.source_ip or 'unknown'}", answer=None)
            if anonymous and anonymous.requests <= sum(e.actor is None for e in visits):
                self.db.remove(Visitor, id=anonymous.id)
        self.changed("visitor", id=known.id)

    def answer_visitor(self, visitor_id: str, answer: str | None, user: str) -> Visitor:
        """An administrator says who a visitor was. The agents learn from it and judge everybody again."""
        visitor = self.db.get(Visitor, visitor_id)
        if not visitor:
            raise LookupError("Visitor not found")
        answers = self._answers()
        answers.pop(visitor.id, None)
        if answer:
            answers[visitor.id] = {"signs": sorted(visitor.signs), "answer": answer, "by": user}
        content = dict(list(answers.items())[-500:])
        if row := self.db.get(Preference, "visitor-answers"):
            self.db.update(row, content=content)
        else:
            self.db.add(Preference(id="visitor-answers", content=content))
        self._points = None
        self.db.update(visitor, answer=answer, answered_by=user if answer else None)
        for other in self.db.list(Visitor, limit=2000):
            judgement = judge_signs(other.signs, self.points)
            self.db.update(other, verdict=other.answer or judgement[0], score=judgement[1])
        self.record(user, "VISITOR_ANSWERED", f"{visitor.id}: {answer or 'answer withdrawn'}")
        self.changed("visitor", id=visitor.id)
        return self.db.get(Visitor, visitor_id) or visitor

    def lessons(self) -> dict[str, Any]:
        answers = self._answers().values()
        return {
            "answers": len(answers), "customers": sum(a["answer"] == CUSTOMER for a in answers), "attackers": sum(a["answer"] == ATTACKER for a in answers),
            "changes": lessons(self.points),
        }  # fmt: skip

    async def _respond(self, event: HoneypotEvent, twin: Twin) -> None:
        """Decides what a suspicious event leads to: an existing investigation, a note, or a new audit."""
        async with self._investigating[twin.application_id or ""]:
            suspected = suspicion(event)
            for known in self.db.list(Investigation, application_id=twin.application_id):
                first = self.db.get(HoneypotEvent, known.event_ids[0]) if known.event_ids else None
                if not first or first.twin_id != twin.id or known.status == "FAILED" or suspicion(first) != suspected:
                    continue
                # A suspicion is a question about one endpoint, and a first visit that was too weak for an audit must not
                # silence a stronger one. Other probes of one kind are one story, whatever they hit.
                same = known.endpoint == event.endpoint and known.status != "RECORDED" if suspected else first.event_type == event.event_type and probes(first) == probes(event)
                if same:
                    self.db.update(known, event_ids=[*known.event_ids, event.id])
                    self.db.update(event, investigation_id=known.id, status="LINKED")
                    self.changed("investigation", id=known.id)
                    return
            await self._investigate(event, twin)

    async def _investigate(self, event: HoneypotEvent, twin: Twin) -> None:
        application = self.application(twin.application_id)
        investigation = self.db.add(Investigation(application_id=application.id, event_ids=[event.id], endpoint=event.endpoint, category=event.event_type, severity=event.severity))
        self.db.update(event, investigation_id=investigation.id, status="INVESTIGATING")
        history = self._visits(twin, event)
        if not suspicion(event):
            hypothesis = await self.detective.investigate(event, history, None, self.points)
            found = await self.intelligence.research(hypothesis, None)
            self._save_hypothesis(investigation, hypothesis, found, "RECORDED")
            self.db.update(event, status="RECORDED")
            self.changed("investigation", id=investigation.id)
            return

        await self._audit_event(application, investigation, event, twin, history)

    async def _audit_event(self, application: Application, investigation: Investigation, event: HoneypotEvent, twin: Twin, history: list[HoneypotEvent]) -> None:
        workflow = self.db.first(Workflow, twin_id=twin.id, status="MONITORING", investigation_id=None)
        if not workflow:
            workflow = self.db.add(Workflow(application_id=application.id, twin_id=twin.id, ai_mode=self.model.label))
            await self.move(workflow, "HONEYPOT_ACTIVE", self.id, "A new investigation on a decoy that was already live")
        self.db.update(workflow, investigation_id=investigation.id, status="RUNNING")
        self.db.update(investigation, workflow_id=workflow.id)
        try:
            pursue = self._pursue_on_aws if self.cloud and self.cloud.investigations else self._pursue
            decoy = await self._decoy_proof(event, twin)
            # The same attack is used again to test a patch on the decoy.
            self._decoys[workflow.id] = {"twin": twin, "proof": decoy}
            await pursue(application, workflow, investigation, event, history, decoy)
            # A weakness that could not be confirmed, or one that is real but has no code patch that passed, may still have a repair that needs no model.
            if (workflow.status == "CLOSED" and investigation.status in ("NOT_CONFIRMED", "INCONCLUSIVE")) or workflow.status == "NEEDS_HUMAN":
                await self._rule_fix(application, workflow, investigation)
            await self._summarise(workflow)
        except Exception as error:
            self.db.update(investigation, status="FAILED")
            await self.fail(workflow, error)
        self.db.update(event, status="RESOLVED")
        self.changed("investigation", id=investigation.id)

    def _add_vulnerability(self, application: Application, investigation: Investigation, verdict: Verdict) -> Vulnerability:
        return self.db.add(
            Vulnerability(
                application_id=application.id, investigation_id=investigation.id, name=verdict.name, severity=verdict.severity, cwe=verdict.cwe, owasp=verdict.owasp,
                endpoint=verdict.endpoint, file=verdict.file, function=verdict.function, line=verdict.line, confidence=verdict.confidence, root_cause=verdict.root_cause,
            )  # fmt: skip
        )

    def _save_hypothesis(self, investigation: Investigation, hypothesis: Hypothesis, found: Intelligence | None, status: str) -> None:
        self.db.update(
            investigation, hypothesis=hypothesis.model_dump(), intelligence=found.model_dump() if found else None, status=status,
            category=hypothesis.category, severity=hypothesis.severity, confidence=hypothesis.confidence,
        )  # fmt: skip

    async def _decoy_proof(self, event: HoneypotEvent, twin: Twin) -> dict[str, Any] | None:
        """A live decoy runs the application's own code, so the attack is repeated on it while it is here to ask.

        The audit may run on AWS, where the decoy cannot be reached, so the result travels with the investigation.
        """
        if (twin.generated or {}).get("mode") != "live" or not event.endpoint:
            return None
        rules = {i.get("rule") for i in event.indicators}
        sql = next((i for i in event.indicators if i.get("rule") == "live-input" and i.get("kind") == "SQL_INJECTION"), None)
        category = "SQL_INJECTION" if sql else "IDOR" if rules & {"live-cross-account", "live-unowned-record"} else None
        if not category:
            return None
        try:
            proof = await self.services.tools["decoy.reproduce"](twin=twin.id, category=category, endpoint=event.endpoint, input=sql and sql.get("field"))
        except Exception as error:
            log.warning("The attack could not be repeated on the live decoy: %s", error)
            return {"category": category, "endpoint": event.endpoint, "tests": None, "problem": str(error)[:300]}
        if proof.get("tests") is None:
            self.record(self.id, "ATTACK_REPEATED_ON_DECOY", f"{category} on {event.endpoint} could not be repeated on the live decoy: {proof.get('problem') or 'no reason given'}")
            return proof
        outcome = "worked" if any(t["name"].startswith("EXPLOIT") and t["passed"] for t in proof["tests"]) else "did not work"
        self.record(self.id, "ATTACK_REPEATED_ON_DECOY", f"{category} on {event.endpoint}: the attack {outcome} again on the live decoy")
        return proof

    async def _pursue(
        self, application: Application, workflow: Workflow, investigation: Investigation, event: HoneypotEvent, history: list[HoneypotEvent], decoy: dict[str, Any] | None = None,
    ) -> None:  # fmt: skip
        rules = [f"Rule {i['rule']}" for i in event.indicators]
        await self.move(workflow, "SUSPICIOUS_EVENT_RECEIVED", self.id, f"{event.method} {event.path} was flagged on the decoy", rules)
        await self.move(workflow, "DETECTIVE_ANALYSIS_STARTED", self.detective.id, "Looking at what the visitor did, and who they seem to be")
        hypothesis = await self.detective.investigate(event, history, workflow.id, self.points)
        self._save_hypothesis(investigation, hypothesis, None, "INVESTIGATING")
        await self.move(workflow, "HYPOTHESIS_CREATED", self.detective.id, hypothesis.summary, [e.detail for e in hypothesis.evidence])
        if hypothesis.next_action != "START_AUDIT":
            self.db.update(investigation, status="RECORDED")
            await self.move(workflow, "AUDIT_INCONCLUSIVE", self.id, "The evidence is too weak to justify an audit. New evidence will start another one.", status="CLOSED")
            return

        found = await self.intelligence.research(hypothesis, workflow.id)
        self._save_hypothesis(investigation, hypothesis, found, "INVESTIGATING")
        await self.move(workflow, "THREAT_INTELLIGENCE_RETRIEVED", self.intelligence.id, found.summary, [f"{r.title}: {r.relevance}" for r in found.references[:6]])

        await self.move(workflow, "AUDIT_STARTED", self.auditor.id, "Reading the original source and testing an isolated copy")
        verdict = await self.auditor.audit(hypothesis, found, self.sources.current(application), workflow.id, decoy=decoy)
        self.db.update(investigation, audit=verdict.model_dump(), status=verdict.status, confidence=verdict.confidence)
        if verdict.status != "CONFIRMED":
            state = "VULNERABILITY_NOT_CONFIRMED" if verdict.status == "NOT_CONFIRMED" else "AUDIT_INCONCLUSIVE"
            await self.move(workflow, state, self.auditor.id, verdict.root_cause, verdict.evidence, status="CLOSED")
            return
        vulnerability = self._add_vulnerability(application, investigation, verdict)
        await self.move(workflow, "VULNERABILITY_CONFIRMED", self.auditor.id, verdict.summary, verdict.evidence)
        if await self._remediate(application, workflow, vulnerability, verdict, attack_behaviour(event, history)):
            await self.evolve(application.id, workflow)

    async def _summarise(self, workflow: Workflow) -> None:
        """Closes a run with a few sentences for the person who has to decide."""
        steps = sorted(self.db.list(WorkflowTransition, workflow_id=workflow.id, limit=500), key=lambda s: s.sequence)
        facts = [f"{s.state}: {s.message}" for s in steps if s.sequence and s.state not in ("SOURCE_ANALYSIS_STARTED", "TWIN_GENERATION_STARTED")]
        outcome = {
            "AWAITING_APPROVAL": "A confirmed weakness has a tested patch. Review it under Remediation and approve or reject it.",
            "CLOSED": "The original application was checked and no change is needed." if any(s.state == "VULNERABILITY_NOT_CONFIRMED" for s in steps) else "The audit could not reach a conclusion, so a person should look at the endpoint.",
            "NEEDS_HUMAN": "The weakness is real, but no automatic patch passed the tests. A person has to write the fix.",
        }.get(workflow.status, "The run ended.")  # fmt: skip
        found = next((s.message for s in reversed(steps) if s.state in ("VULNERABILITY_CONFIRMED", "VULNERABILITY_NOT_CONFIRMED", "AUDIT_INCONCLUSIVE")), "")

        async def work(run: Run) -> Any:
            answer = await run.ask(f"Summarise this run in at most three sentences.\n{untrusted(json.dumps(facts))}", RunSummary)
            return Message(summary=answer.summary if answer else f"{found.rstrip('.')}. {outcome}".lstrip(". "))

        result = await self.run("Summarise the run", work, workflow=workflow.id, received=f"{len(steps)} recorded steps")
        self.db.update(workflow, summary=result.summary)
        self.changed("workflow", id=workflow.id)

    async def _pursue_on_aws(
        self, application: Application, workflow: Workflow, investigation: Investigation, event: HoneypotEvent, history: list[HoneypotEvent], decoy: dict[str, Any] | None = None,
    ) -> None:  # fmt: skip
        """Hands the investigation to Step Functions and repeats every step it reports.

        Each step passes this platform's own state table again, so a wrong answer
        from AWS cannot skip a stage. Pull requests and decisions stay here.
        """
        aws = self.cloud.investigations
        run_id = workflow.id
        await aws.start(run_id, event, history, self.sources.current(application), sorted(self.services.rules_only), self.points, self.repair_history(), decoy)
        self.record(self.id, "INVESTIGATION_SENT_TO_AWS", run_id)
        found: dict[str, Any] = {}

        async def step(item: dict[str, Any]) -> None:
            state = item["state"]
            if state == "HYPOTHESIS_CREATED":
                found["hypothesis"] = Hypothesis.model_validate(await aws.result(run_id, "hypothesis"))
                self._save_hypothesis(investigation, found["hypothesis"], None, "INVESTIGATING")
            elif state == "THREAT_INTELLIGENCE_RETRIEVED":
                self._save_hypothesis(investigation, found["hypothesis"], Intelligence.model_validate(await aws.result(run_id, "intelligence")), "INVESTIGATING")
            elif state in ("VULNERABILITY_CONFIRMED", "VULNERABILITY_NOT_CONFIRMED", "AUDIT_INCONCLUSIVE"):
                found["verdict"] = verdict = Verdict.model_validate(await aws.result(run_id, "verdict"))
                self.db.update(investigation, audit=verdict.model_dump(), status=verdict.status, confidence=verdict.confidence)
                if verdict.status == "CONFIRMED":
                    found["vulnerability"] = self._add_vulnerability(application, investigation, verdict)
            elif state == "REMEDIATION_STARTED":
                found["attempt"] = found.get("attempt", 0) + 1
                if "remediation" not in found:
                    found["remediation"] = self.db.add(Remediation(application_id=application.id, vulnerability_id=found["vulnerability"].id, workflow_id=workflow.id))
                    self.db.update(found["vulnerability"], remediation_status="RUNNING")
                self.db.update(found["remediation"], attempts=found["attempt"])
            elif state == "PATCH_CREATED":
                found["patch"] = PatchResult.model_validate(await aws.result(run_id, f"patch-{found['attempt']}"))
                found["row"] = self._save_patch(found["remediation"], found["patch"], found["attempt"])
            elif state in ("VERIFICATION_PASSED", "VERIFICATION_FAILED"):
                found["tested"] = VerificationResult.model_validate(await aws.result(run_id, f"verification-{found['attempt']}"))
                if state == "VERIFICATION_PASSED":
                    # AWS could only read the patch; the decoy here can run it.
                    found["tested"] = await self._test_on_decoy(workflow, found["verdict"], found["patch"], found["tested"])
                    if found["tested"].status != "PASSED":
                        self._save_verification(found["remediation"], found["row"], found["tested"])
                        await self.move(workflow, "VERIFICATION_FAILED", self.verifier.id, found["tested"].summary, found["tested"].log[-6:])
                        return
                    item = {**item, "message": found["tested"].summary, "evidence": found["tested"].log[-6:]}
                self._save_verification(found["remediation"], found["row"], found["tested"])
            await self.move(workflow, state, item["agent"], item["message"], item["evidence"])

        run = await aws.follow(run_id, step)
        self.db.update(workflow, execution=aws.console(run["execution"]) if run.get("execution") else None)
        for row in await aws.executions(run_id):
            logs = row.pop("logs", [])
            self.db.add(AgentExecution(**row))
            for line in logs:
                self.db.add(AgentLog(**line, execution_id=row["id"]))
        if run["status"] == "FAILED":
            raise RuntimeError(run.get("error") or "The investigation on AWS failed")
        if run["status"] == "CLOSED":
            self.db.update(workflow, status="CLOSED")
        elif run["status"] == "NEEDS_HUMAN":
            self.db.update(workflow, status="NEEDS_HUMAN")
            feedback = found["tested"].feedback if "tested" in found else next((s.message for s in reversed(self.db.list(WorkflowTransition, workflow_id=workflow.id, oldest_first=True)) if s.state == "HUMAN_INTERVENTION_REQUIRED"), None)
            self.db.update(found["remediation"], status="NEEDS_HUMAN", error=feedback)
            self.db.update(found["vulnerability"], remediation_status="NEEDS_HUMAN")
        elif found.get("tested") and found["tested"].status != "PASSED" and found["tested"].before.get("decoy"):
            # AWS passed it by reading, and the decoy showed otherwise when it ran.
            await self.move(workflow, "HUMAN_INTERVENTION_REQUIRED", self.id, found["tested"].feedback or "The patch did not pass when it ran on the decoy", status="NEEDS_HUMAN")
            self.db.update(found["remediation"], status="NEEDS_HUMAN", error=found["tested"].feedback)
            self.db.update(found["vulnerability"], remediation_status="NEEDS_HUMAN")
        else:
            if found["tested"].status != "PASSED":
                raise RuntimeError("AWS asked for approval of a patch that did not pass its tests")
            await self._propose(application, workflow, found["vulnerability"], found["remediation"], found["verdict"], found["patch"], found["tested"])
            await self.evolve(application.id, workflow)

    # ---- Remediate and verify ------------------------------------------------------------

    async def _test_on_decoy(self, workflow: Workflow, verdict: Verdict, patch: PatchResult, result: VerificationResult) -> VerificationResult:
        """A patch passed only by reading is run on the live decoy: rebuilt with the patch, attacked again, then put back.

        Any other result, or a decoy that cannot run the application's own code, is returned unchanged.
        """
        known = self._decoys.get(workflow.id) or {}
        twin, proof = known.get("twin"), known.get("proof") or {}
        if result.status != "PASSED" or not result.summary.endswith("by reading the patched copy") or not twin or (twin.generated or {}).get("mode") != "live":
            return result
        category = proof.get("category") or verdict.facts.get("category", "IDOR")
        self.record(self.verifier.id, "PATCH_TESTED_ON_DECOY", f"Rebuilding the decoy with the patch to attack it again, then putting it back ({category} on {verdict.endpoint})")
        try:
            test = await self.services.tools["decoy.testPatch"](twin=twin.id, files=patch.files, category=category, endpoint=verdict.endpoint, input=proof.get("input"))
        except Exception as error:
            log.warning("The patch could not be tested on the decoy: %s", error)
            return result.model_copy(update={"log": [*result.log, f"Not run on the decoy: {str(error)[:300]}"]})
        tested = self.verifier.on_decoy(test, result)
        self.record(self.verifier.id, "PATCH_TESTED_ON_DECOY", f"{tested.status.replace('_', ' ').capitalize()}: {tested.summary}")
        return tested

    async def _rule_fix(self, application: Application, workflow: Workflow, investigation: Investigation) -> None:
        """After an audit that could neither confirm nor repair the attack, as for a stack the code reader does not read:
        the repairs that need no language model, limited to the kind of attack the decoy saw, then the usual check and approval."""
        category = (investigation.hypothesis or {}).get("category") or investigation.category
        source = self.sources.current(application)
        found = await self.remediator.rule_fix(source, workflow.id, category)
        fixes = found["matching"]
        if not fixes:
            return
        paths = {f["file"] for f in fixes}
        files = [f for f in found["files"] if f["path"] in paths]
        originals = {f["path"]: found["originals"][f["path"]] for f in files}
        diff = "".join(
            line for f in files for line in difflib.unified_diff(originals[f["path"]].splitlines(keepends=True), f["content"].splitlines(keepends=True), f"a/{f['path']}", f"b/{f['path']}")
        )
        # The same repair is offered once: again only after a person rejected it.
        for earlier in self.db.list(CodePatch, limit=2000):
            if earlier.diff == diff and (row := self.db.get(Remediation, earlier.remediation_id)) and row.decision != "REJECTED":
                self.record(self.id, "RULE_REPAIR_ALREADY_OFFERED", f"{category}: the same repair is already waiting in {row.id}")
                return
        try:
            known = pattern(category)
            name, cwe, owasp, severity, secure = known.name, known.cwe, known.owasp, known.severity, known.secure_pattern
        except ValueError:
            first = fixes[0]
            name, cwe, owasp, severity, secure = first["message"].split(",")[0], first["cwe"] or "CWE-20", "", "MEDIUM", first["message"]
        first = fixes[0]
        where = ", ".join(sorted(f"{f['file']}:{f['line']}" for f in fixes))
        verdict = Verdict(
            summary=f"Found by rule: {cwe} in {where}", status="CONFIRMED", name=name, severity=severity, cwe=cwe, owasp=owasp, endpoint=investigation.endpoint or "",
            file=first["file"], line=first["line"], function="",
            root_cause=f"The decoy saw {category.replace('_', ' ').lower()}, and the source has the matching weakness in {where}: {first['message']}",
            evidence=[f"{f['by']}: {f['file']}:{f['line']} {f['message']}" for f in fixes], confidence=0.8, recommended_fix=secure,
        )  # fmt: skip
        found_by_rule = self.db.add(
            Investigation(
                application_id=application.id, event_ids=investigation.event_ids, endpoint=investigation.endpoint, category=investigation.category, severity=severity,
                workflow_id=workflow.id, audit=verdict.model_dump(), status="CONFIRMED", confidence=verdict.confidence, hypothesis=investigation.hypothesis,
            )  # fmt: skip
        )
        vulnerability = self._add_vulnerability(application, found_by_rule, verdict)
        remediation = self.db.add(Remediation(application_id=application.id, vulnerability_id=vulnerability.id, workflow_id=workflow.id, attempts=1))
        self.db.update(vulnerability, remediation_status="RUNNING")
        self.db.update(workflow, status="RUNNING")
        try:
            await self.move(workflow, "REMEDIATION_STARTED", self.remediator.id, "The code reader cannot repair this stack, so the repairs that need no language model were applied to a separate copy")
            main = files[0]
            before_lines, after_lines = originals[main["path"]].splitlines(), main["content"].splitlines()
            line = next((f["line"] for f in fixes if f["file"] == main["path"]), 1)
            patch = PatchResult(
                summary=f"{len(fixes)} repairs in {len(files)} files", problem=None, strategy="Pass the values as SQL parameters" if category == "SQL_INJECTION" else "Apply the rule's own repair",
                source="Rules (no language model)", explanation=f"Repaired {where}. {first['message']}", file=main["path"], function="", start_line=line,
                original_code=before_lines[line - 1] if line <= len(before_lines) else "", patched_code=after_lines[line - 1] if line <= len(after_lines) else "",
                original_file=originals[main["path"]], files=files, regression_test=None, diff=diff, rule_text=secure,
                originals={k: v for k, v in originals.items() if k != main["path"]},
            )  # fmt: skip
            row = self._save_patch(remediation, patch, 1)
            await self.move(workflow, "PATCH_CREATED", self.remediator.id, patch.summary, verdict.evidence[:8])
            await self.move(workflow, "VERIFICATION_STARTED", self.verifier.id, "Checking the repaired copy again with the same rules")
            tested = await self.verifier.check_rule_fix(found, paths, workflow.id)
            self._save_verification(remediation, row, tested)
            proof = [f"{'Passed' if c.passed else 'Not passed'}: {c.name}" for c in tested.checks]
            if tested.status == "PASSED":
                await self.move(workflow, "VERIFICATION_PASSED", self.verifier.id, tested.summary, proof)
                await self._propose(application, workflow, vulnerability, remediation, verdict, patch, tested)
                return
            await self.move(workflow, "VERIFICATION_FAILED", self.verifier.id, tested.feedback or tested.summary, proof)
            await self.move(workflow, "HUMAN_INTERVENTION_REQUIRED", self.id, "The rule-based repair did not pass its check, so a person has to take over", status="NEEDS_HUMAN")
            self.db.update(remediation, status="NEEDS_HUMAN", error=tested.feedback)
            self.db.update(vulnerability, remediation_status="NEEDS_HUMAN")
        except Exception as error:
            self.db.update(remediation, status="FAILED", error=str(error)[:2000])
            self.db.update(vulnerability, remediation_status="FAILED")
            raise
        finally:
            self.changed("remediation", id=remediation.id)

    def repair_history(self) -> dict[str, dict[str, int]]:
        """How often each repair move passed or failed verification, over every investigation so far. The planner learns from it."""
        moves = {p.id: p.move for p in self.db.list(CodePatch, limit=5000) if p.move}
        counts: dict[str, dict[str, int]] = {}
        for result in self.db.list(Verification, limit=5000):
            move = moves.get(result.patch_id)
            if move and result.status != "INCONCLUSIVE":
                counts.setdefault(move, {"passed": 0, "failed": 0})["passed" if result.status == "PASSED" else "failed"] += 1
        return counts

    async def _remediate(self, application: Application, workflow: Workflow, vulnerability: Vulnerability, verdict: Verdict, behaviour: dict[str, Any] | None = None) -> bool:
        source = self.sources.current(application)
        tried: list[str] = []
        history = self.repair_history()
        remediation = self.db.add(Remediation(application_id=application.id, vulnerability_id=vulnerability.id, workflow_id=workflow.id))
        self.db.update(vulnerability, remediation_status="RUNNING")
        feedback: str | None = None
        if reason := unpatchable(verdict):
            await self.move(workflow, "HUMAN_INTERVENTION_REQUIRED", self.id, reason, status="NEEDS_HUMAN")
            self.db.update(remediation, status="NEEDS_HUMAN", error=reason)
            self.db.update(vulnerability, remediation_status="NEEDS_HUMAN")
            return False
        try:
            for attempt in count(1):
                self.db.update(remediation, attempts=attempt)
                await self.move(workflow, "REMEDIATION_STARTED", self.remediator.id, "Writing a patch in a separate copy" + (f", attempt {attempt}" if attempt > 1 else ""))
                patch = await self.remediator.patch(verdict, source, workflow.id, attempt, feedback, tried, history, behaviour)
                if not patch.files:
                    feedback = patch.problem
                    break
                row = self._save_patch(remediation, patch, attempt)
                await self.move(workflow, "PATCH_CREATED", self.remediator.id, patch.summary, patch_evidence(patch))
                await self.move(workflow, "VERIFICATION_STARTED", self.verifier.id, "Testing untouched and patched copies")
                result = await self.verifier.verify(verdict, patch, source, workflow.id, attempt)
                result = await self._test_on_decoy(workflow, verdict, patch, result)
                self._save_verification(remediation, row, result)
                proof = [f"{'Passed' if c.passed else 'Not passed'}: {c.name}" for c in result.checks]
                if result.status == "PASSED":
                    await self.move(workflow, "VERIFICATION_PASSED", self.verifier.id, result.summary, proof)
                    await self._propose(application, workflow, vulnerability, remediation, verdict, patch, result)
                    return True
                feedback = result.feedback
                if patch.move:
                    tried.append(patch.move)
                await self.move(workflow, "VERIFICATION_FAILED", self.verifier.id, f"{result.status.replace('_', ' ').capitalize()}: {feedback or result.summary}", proof or result.log)
                if not may_retry(attempt, patch):
                    break
            reason = f"{attempt} patches did not pass, so a person has to take over" if patch.files else patch.problem
            await self.move(workflow, "HUMAN_INTERVENTION_REQUIRED", self.id, reason or "A person has to take over", status="NEEDS_HUMAN")
            self.db.update(remediation, status="NEEDS_HUMAN", error=feedback)
            self.db.update(vulnerability, remediation_status="NEEDS_HUMAN")
        except Exception as error:
            self.db.update(remediation, status="FAILED", error=str(error)[:2000])
            self.db.update(vulnerability, remediation_status="FAILED")
            raise
        finally:
            self.changed("remediation", id=remediation.id)
        return False

    def _save_patch(self, remediation: Remediation, patch: PatchResult, attempt: int) -> CodePatch:
        return self.db.add(
            CodePatch(
                remediation_id=remediation.id, attempt=attempt, source=patch.source, strategy=patch.strategy, summary=patch.explanation, file=patch.file, start_line=patch.start_line,
                original_code=patch.original_code, patched_code=patch.patched_code, original_file=patch.original_file, files=patch.files,
                regression_test=patch.regression_test, diff=patch.diff, problem=patch.problem, move=patch.move, rule=patch.rule_text, plan=patch.plan,
            )  # fmt: skip
        )

    def _save_verification(self, remediation: Remediation, patch: CodePatch, result: VerificationResult) -> None:
        values = result.model_dump(include={"status", "before", "after", "checks", "scans", "passed", "total", "log", "explanation"})
        self.db.add(Verification(remediation_id=remediation.id, patch_id=patch.id, **values))
        self.changed("verification", id=remediation.id)

    async def _propose(
        self, application: Application, workflow: Workflow, vulnerability: Vulnerability, remediation: Remediation, verdict: Verdict, patch: PatchResult, result: VerificationResult
    ) -> None:
        self.db.update(remediation, status="VERIFIED")
        self.db.update(vulnerability, remediation_status="VERIFIED")
        connection = self.db.get(RepositoryConnection, application.repository_id)
        pull = None
        note = "The verified patch and report can be downloaded"
        if connection and connection.can_write:
            # Opened with the GitHub sign-in of the person who connected the repository, never anyone else's.
            mine = acting_as.set(application.authorized_by)
            try:
                pull = await self._open_pull_request(application, connection, remediation, verdict, patch, result)
            except GitHubError as error:
                # The fix is still good, so it is kept and the reason is shown.
                self.db.update(remediation, error=str(error))
                note = f"No pull request was opened ({error}). {note}"
            finally:
                acting_as.reset(mine)
        elif connection:
            note = f"This sign-in may not write to {connection.full_name}. {note}"
        if pull:
            await self.move(workflow, "PULL_REQUEST_CREATED", self.id, f"Pull request #{pull.number} opened", [pull.url or "", f"Branch {pull.branch}"])
        else:
            await self.move(workflow, "LOCAL_PATCH_SAVED", self.id, note)
        await self.move(workflow, "AWAITING_HUMAN_APPROVAL", self.id, "A person must review this change. Nothing is merged or deployed automatically.", status="AWAITING_APPROVAL")

    async def _open_pull_request(
        self, application: Application, connection: RepositoryConnection, remediation: Remediation, verdict: Verdict, patch: PatchResult, result: VerificationResult
    ) -> PullRequest:
        title, body = describe_pull_request(verdict, patch, result)
        branch = f"honeytrap/fix-{verdict.cwe.lower()}-{remediation.id[-6:]}"

        async def work(run: Run) -> Any:
            opened = await run.use(
                "github.open_pull_request", full_name=connection.full_name, base=connection.branch, subfolder=connection.subfolder, files=patch.files,
                originals={patch.file: patch.original_file, **patch.originals}, branch=branch, title=title, body=body,
            )  # fmt: skip
            row = self.db.add(PullRequest(remediation_id=remediation.id, application_id=application.id, repository=connection.full_name, branch=branch, title=title, body=body, **opened))
            self.db.update(remediation, branch=branch, error=None)
            return _Opened(summary=f"Opened #{row.number}", reference=row.id, pull=row)

        pull = (await self.run("Open a pull request", work, workflow=remediation.workflow_id, reference=remediation.id)).pull
        self.changed("pull", id=pull.id)
        return pull

    def _evidence_for(self, remediation: Remediation) -> tuple[Vulnerability, Investigation, Verdict]:
        vulnerability = self.db.get(Vulnerability, remediation.vulnerability_id)
        investigation = self.db.get(Investigation, vulnerability.investigation_id if vulnerability else None)
        if not vulnerability or not investigation or not investigation.audit:
            raise LookupError("The audit behind this remediation is missing")
        return vulnerability, investigation, Verdict.model_validate(investigation.audit)

    async def create_pull_request(self, remediation_id: str, user: str) -> PullRequest:
        """Opens the pull request for a verified patch that could not be published earlier."""
        remediation = self.db.get(Remediation, remediation_id)
        if not remediation:
            raise LookupError("Remediation not found")
        if existing := self.db.first(PullRequest, remediation_id=remediation.id):
            return existing
        application = self.application(remediation.application_id)
        connection = self.db.get(RepositoryConnection, application.repository_id)
        if remediation.status != "VERIFIED" or remediation.decision == "REJECTED":
            raise Conflict("Only a verified patch that was not rejected can become a pull request")
        if not connection:
            raise Conflict("The sample website has no repository. Download the patch instead.")
        self.db.update(connection, can_write=(await self.github.repository(connection.full_name))["can_write"])
        if not connection.can_write:
            raise Conflict(f"This sign-in may not write to {connection.full_name}")
        _, _, verdict = self._evidence_for(remediation)
        row = self.db.first(CodePatch, remediation_id=remediation.id)
        tested = self.db.first(Verification, remediation_id=remediation.id, status="PASSED")
        assert row and tested
        patch = PatchResult(explanation=row.summary, function=verdict.function or "", **row.public("id", "created_at", "remediation_id", "attempt", "summary"))
        result = VerificationResult.model_validate(tested.public("id", "created_at", "remediation_id", "patch_id"))
        self.record(user, "PULL_REQUEST_REQUESTED", remediation.id)
        return await self._open_pull_request(application, connection, remediation, verdict, patch, result)

    async def retry_remediation(self, vulnerability_id: str, user: str) -> None:
        vulnerability = self.db.get(Vulnerability, vulnerability_id)
        if not vulnerability:
            raise LookupError("Vulnerability not found")
        if vulnerability.remediation_status not in ("NEEDS_HUMAN", "NOT_STARTED"):
            raise Conflict("This vulnerability already has a patch, or one is being written")
        investigation = self.db.get(Investigation, vulnerability.investigation_id)
        workflow = self.db.get(Workflow, investigation.workflow_id if investigation else None)
        if not workflow or not investigation or not investigation.audit:
            raise Conflict("The audit behind this vulnerability is missing")
        self.record(user, "REMEDIATION_RETRIED", vulnerability.id)
        self.db.update(workflow, status="RUNNING")
        self.background(vulnerability.application_id or "", self._remediate(self.application(vulnerability.application_id), workflow, vulnerability, Verdict.model_validate(investigation.audit)))

    async def decide(self, remediation_id: str, approve: bool, user: str) -> Remediation:
        """Records a person's decision. Approval marks the patch as accepted; merging stays with them."""
        remediation = self.db.get(Remediation, remediation_id)
        if not remediation:
            raise LookupError("Remediation not found")
        if remediation.status != "VERIFIED" or remediation.decision:
            raise Conflict("There is no verified patch waiting for a decision")
        decision = "APPROVED" if approve else "REJECTED"
        self.db.update(remediation, decision=decision, decided_by=user, decided_at=now())
        vulnerability = self.db.get(Vulnerability, remediation.vulnerability_id)
        if vulnerability:
            self.db.update(vulnerability, remediation_status=decision)
        workflow = self.db.get(Workflow, remediation.workflow_id)
        if workflow:
            message = f"{user} approved the patch. Merging and deploying remain a manual step." if approve else f"{user} rejected the patch"
            await self.move(workflow, f"PATCH_{decision}", self.id, message, status=decision)
            if workflow.execution and self.cloud and self.cloud.investigations:
                await self.cloud.investigations.decide(workflow.id, decision, user)
        self.changed("remediation", id=remediation.id)
        return remediation

    # ---- Evolution -------------------------------------------------------------------------

    async def evolve(self, application_id: str, workflow: Workflow | None = None) -> EvolutionReport:
        application = self.application(application_id)
        if workflow:
            await self.move(workflow, "EVOLUTION_ANALYSIS_STARTED", self.evolution.id, "Measuring how visitors used the decoy")
        twins = self.db.list(Twin, application_id=application.id)
        result = await self.evolution.analyze(
            self.db.list(HoneypotEvent, application_id=application.id, limit=5000), self.db.list(Investigation, application_id=application.id), twins,
            twins[0].generated.get("endpoints", []) if twins else [], application.strategy or {}, workflow.id if workflow else None,
            {(v.twin_id or "", v.key): v.verdict for v in self.db.list(Visitor, application_id=application.id, limit=5000)},
            frozenset(r.title for r in self.db.list(EvolutionRecommendation, application_id=application.id, status="REJECTED")),
        )  # fmt: skip
        report = self.db.add(EvolutionReport(application_id=application.id, workflow_id=workflow.id if workflow else None, metrics=result.metrics, strategies=result.strategies, summary=result.summary))
        # Newer measurements replace advice nobody has acted on yet.
        for old in self.db.list(EvolutionRecommendation, application_id=application.id, status="PENDING"):
            self.db.update(old, status="SUPERSEDED")
        for item in result.recommendations:
            self.db.add(EvolutionRecommendation(report_id=report.id, application_id=application.id, **item.model_dump()))
        if workflow:
            await self.move(workflow, "EVOLUTION_RECOMMENDATION_CREATED", self.evolution.id, result.summary, [r.title for r in result.recommendations])
        self.changed("evolution", id=report.id)
        return report

    def decide_recommendation(self, recommendation_id: str, approve: bool, user: str) -> EvolutionRecommendation:
        found = self.db.get(EvolutionRecommendation, recommendation_id)
        if not found:
            raise LookupError("Recommendation not found")
        if found.status != "PENDING":
            raise Conflict("This recommendation has already been decided or replaced")
        self.db.update(found, status="APPROVED" if approve else "REJECTED", decided_by=user, decided_at=now())
        if approve and found.change:
            application = self.application(found.application_id)
            self.db.update(application, strategy={**(application.strategy or {}), **found.change})
        self.record(user, f"RECOMMENDATION_{found.status}", found.title)
        self.changed("evolution", id=found.report_id)
        return found

    # ---- Demonstration and cleaning up --------------------------------------------------------

    async def attack(self, twin_id: str, scenario: str, user: str) -> dict[str, Any]:
        """Plays a visitor against our own decoy. It can reach nothing else."""
        twin = self._twin(twin_id)
        blueprint = self.db.get(Blueprint, twin.blueprint_id)
        if twin.status != "LIVE" or not blueprint:
            raise Conflict("Deploy the decoy first")
        result = await self.services.tools["twin.attack"](id=twin.id, blueprint=blueprint.content, generated=twin.generated, scenario=scenario)
        self.record(user, "ATTACK_SIMULATED", f"{scenario}: {', '.join(f'{r["path"]} ({r["status"]})' for r in result['requests'])}")
        return result

    async def run_everything(self, application_id: str, user: str) -> Workflow:
        """The complete run: analysis, decoy, attack, audit, patch and tests, using the same steps as the buttons."""
        workflow = await self.analyze(application_id)
        twin = await self._finish_building(application_id, workflow) if workflow.status != "FAILED" else None
        if twin and twin.status == "LIVE":
            before = self.db.count(HoneypotEvent, twin_id=twin.id, classification="SUSPICIOUS")
            await self.attack(twin.id, "idor", user)
            # Events arrive through the decoy's output, slightly after its responses; through CloudWatch it takes longer.
            for _ in range(6000 if self.cloud and self.cloud.decoys else 250):
                if self.db.count(HoneypotEvent, twin_id=twin.id, classification="SUSPICIOUS") > before:
                    break
                await asyncio.sleep(0.02)
            await self.settled(application_id)
        return self.db.get(Workflow, workflow.id) or workflow

    async def settled(self, application_id: str) -> None:
        """Waits until every queued investigation has finished."""
        await asyncio.sleep(0)
        me = asyncio.current_task()
        while others := [t for t in self._tasks[application_id] if t is not me and not t.done()]:
            await asyncio.wait(others)

    # ---- Recovery ---------------------------------------------------------------------------------

    async def resume(self, workflow_id: str, user: str) -> None:
        """Continues work that a restart or an error cut short, from the last stage that finished."""
        workflow = self.db.get(Workflow, workflow_id)
        if not workflow:
            raise LookupError("Workflow not found")
        if workflow.status not in ("INTERRUPTED", "FAILED"):
            raise Conflict("Only interrupted or failed work can be resumed")
        application = self.application(workflow.application_id)
        if self.busy(application.id):
            raise Conflict("This application is already being worked on")
        self.record(user, "WORKFLOW_RESUMED", f"{workflow.id} from {workflow.state}")
        investigation = self.db.get(Investigation, workflow.investigation_id)
        event = self.db.get(HoneypotEvent, investigation.event_ids[0]) if investigation and investigation.event_ids else None
        twin = self.db.get(Twin, workflow.twin_id)
        if investigation and event and twin:
            # Evidence has to come from one uninterrupted run, so the investigation is repeated in a new workflow.
            self.db.update(workflow, status="RESUMED")
            self.background(application.id, self._repeat(application, investigation, event, twin))
        elif workflow.status == "INTERRUPTED" and workflow.state in STABLE:
            self.db.update(workflow, status="READY", error=None)
            self.background(application.id, self._finish_building(application.id, workflow))
        else:
            self.db.update(workflow, status="RESUMED")
            self.background(application.id, self._build(application.id))

    async def zap_scan(self, application_id: str, user: str) -> None:
        """Attacks an isolated copy of the application with OWASP ZAP and keeps the report."""
        application = self.application(application_id)
        blueprint = self.latest_blueprint(application.id)
        if not blueprint:
            raise Conflict("Analyse the application first")
        if self.db.first(SecurityScan, application_id=application.id, status="RUNNING"):
            raise Conflict("A ZAP scan is already running")
        row = self.db.add(SecurityScan(application_id=application.id, tool="OWASP ZAP"))
        self.record(user, "ZAP_SCAN_STARTED", application.name)

        async def work(run: Run) -> Any:
            source = self.sources.current(application)
            endpoints = [{k: e[k] for k in ("method", "path", "bodyFields", "kind")} for e in blueprint.content["endpoints"]]
            try:
                result = await run.use("zap.scan", id=row.id, source=str(source.directory), consent=source.consent, application=application.name, endpoints=endpoints)
            except Exception as error:
                self.db.update(row, status="FAILED", detail=str(error)[:1000], finished_at=now())
                raise
            self.db.update(row, status=result["status"], detail=result["detail"], findings=result["findings"], finished_at=now())
            return Message(summary=f"{result['status'].lower().replace('_', ' ')}: {len(result['findings'])} findings", reference=row.id)

        async def scan() -> None:
            await self.run("Scan an isolated copy with OWASP ZAP", work, reference=row.id, received=application.name)
            self.changed("scan", id=row.id)

        self.background(application.id, scan())

    async def _repeat(self, application: Application, investigation: Investigation, event: HoneypotEvent, twin: Twin) -> None:
        async with self._investigating[application.id]:
            self.db.remove(Vulnerability, investigation_id=investigation.id)
            await self._audit_event(application, investigation, event, twin, self.db.list(HoneypotEvent, twin_id=twin.id, limit=300))

    async def _build(self, application_id: str) -> Twin | None:
        workflow = await self.analyze(application_id)
        return await self._finish_building(application_id, workflow) if workflow.status != "FAILED" else None

    async def _finish_building(self, application_id: str, workflow: Workflow) -> Twin | None:
        """Does whatever is left between the blueprint and a live decoy."""
        twin = self.db.get(Twin, workflow.twin_id)
        if workflow.state == "APPLICATION_BLUEPRINT_CREATED":
            twin = await self.generate(application_id)
        if twin and twin.status == "GENERATED":
            twin = await self.validate(twin.id)
        if twin and twin.status in ("VALIDATED", "STOPPED"):
            twin = await self.deploy(twin.id)
        return twin

    def busy(self, application_id: str) -> bool:
        return application_id in self._building or self._investigating[application_id].locked()

    async def remove(self, application_id: str, user: str) -> None:
        """Deletes an application's records, decoys and copies. The original source is never touched."""
        application = self.application(application_id)
        me = asyncio.current_task()
        tasks = [t for t in self._tasks[application.id] if t is not me]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self._building.discard(application.id)
        for twin in self.db.list(Twin, application_id=application.id, limit=1000):
            self.db.update(twin, status="STOPPED")
            await self.services.tools["twin.remove"](id=twin.id)
        for workflow in self.db.list(Workflow, application_id=application.id, limit=1000):
            await self.services.tools["workspaces.remove"](workflowId=workflow.id)
            runs = [r.id for r in self.db.list(AgentExecution, workflow_id=workflow.id, limit=1000)]
            self.db.remove(AgentLog, AgentLog.execution_id.in_(runs))
            self.db.remove(AgentExecution, workflow_id=workflow.id)
        if application.mode == "GITHUB":
            shutil.rmtree(self.settings.data / "sources" / application.id, ignore_errors=True)
        self.db.remove(Application, id=application.id)
        if application.repository_id:
            self.db.remove(RepositoryConnection, id=application.repository_id)
        self.record(user, "APPLICATION_REMOVED", application.name)
        self.changed("application")

    async def reset_demo(self, user: str) -> Application:
        """Back to a clean sample website with nothing analysed."""
        if existing := self.db.first(Application, mode="DEMO"):
            await self.remove(existing.id, user)
        await self.start_sample()
        return self.add_demo(user)


class _Deployed(Message):
    model_config = {"arbitrary_types_allowed": True}
    deployment: TwinDeployment
    url: str


class _Opened(Message):
    model_config = {"arbitrary_types_allowed": True}
    pull: PullRequest
