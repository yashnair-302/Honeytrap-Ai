"""The investigation as Step Functions tasks. One Lambda function runs every stage.

Each stage loads what earlier stages stored, runs the same agent the platform
runs, stores its result and returns only what the state machine needs to choose
the next step.
"""

import asyncio
import json
import logging
import os
import tempfile
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

# The function's own folder is read-only, so every working file goes to /tmp.
WORK = Path(os.environ.get("CLOUD_WORK", tempfile.gettempdir())) / "honeytrap"
os.environ.setdefault("DATA_DIRECTORY", str(WORK / "data"))
os.environ.setdefault("DECOY_DIRECTORY", str(WORK / "twins"))

from agents.auditor import AuditorAgent  # noqa: E402
from agents.base import Services  # noqa: E402
from agents.detective import DetectiveAgent  # noqa: E402
from agents.messages import Hypothesis, Intelligence, PatchResult, Verdict, VerificationResult  # noqa: E402
from agents.models import LanguageModel  # noqa: E402
from agents.remediation import RemediationAgent, attack_behaviour, may_retry, patch_evidence, unpatchable  # noqa: E402
from agents.threat_intelligence import ThreatIntelligenceAgent  # noqa: E402
from agents.toolbox import engine_tools  # noqa: E402
from agents.verification import VerificationAgent  # noqa: E402
from backend.bus import Bus  # noqa: E402
from backend.database import AgentExecution, AgentLog, Database, HoneypotEvent  # noqa: E402
from backend.engine import Engine  # noqa: E402
from backend.knowledge import Knowledge  # noqa: E402
from backend.logs import configure  # noqa: E402
from backend.settings import settings  # noqa: E402
from backend.sources import Source  # noqa: E402

from .archive import unpack  # noqa: E402
from .config import CloudConfig  # noqa: E402
from .knowledge_base import library  # noqa: E402
from .runs import RunStore  # noqa: E402

log = logging.getLogger("honeytrap.stages")
_model: LanguageModel | None = None


async def _ignore(_: str, __: dict[str, Any]) -> None:
    """Stages start no decoys, so the engine has nothing to report."""


class Stage:
    """What one invocation works with."""

    def __init__(self, store: RunStore, run_id: str, attempt: int) -> None:
        global _model
        _model = _model or LanguageModel.from_environment()
        self.store, self.run_id, self.attempt = store, run_id, attempt
        self.request = store.result(run_id, "request")
        self.database = Database("sqlite://")
        self.engine = Engine(settings, _ignore)
        self.services = Services(self.database, Bus(), _model, engine_tools(self.engine), set(self.request.get("rulesOnly", [])))

    def event(self) -> HoneypotEvent:
        return HoneypotEvent(**self.request["event"])

    def history(self) -> list[HoneypotEvent]:
        return [HoneypotEvent(**e) for e in self.request["history"]]

    def source(self) -> Source:
        digest = self.request["source"]
        directory = WORK / "sources" / digest
        if not directory.exists():
            unpack(self.store.download(f"sources/{digest}.zip"), directory)
        return Source(directory, self.request["revision"], self.request["consent"])

    def move(self, state: str, agent: str, message: str, evidence: list[str] | None = None) -> None:
        self.store.move(self.run_id, state, agent, message, evidence)

    def load(self, model: Any, name: str) -> Any:
        return model.model_validate(self.store.result(self.run_id, name))

    def save(self, name: str, value: Any) -> None:
        self.store.put(self.run_id, name, value.model_dump())

    async def finish(self, name: str) -> None:
        """Hands the agents' run records to the platform, whatever happened."""
        await self.engine.stop()
        runs = [e.public() | {"logs": [entry.public("execution_id") for entry in self.database.list(AgentLog, execution_id=e.id, oldest_first=True)]} for e in self.database.list(AgentExecution)]
        if runs:
            self.store.put(self.run_id, f"executions-{name}-{self.attempt}", runs)


async def detect(stage: Stage) -> str:
    event = stage.event()
    agent = DetectiveAgent(stage.services)
    stage.move("SUSPICIOUS_EVENT_RECEIVED", "ORCHESTRATOR", f"{event.method} {event.path} was flagged on the decoy", [f"Rule {i['rule']}" for i in event.indicators])
    stage.move("DETECTIVE_ANALYSIS_STARTED", agent.id, "Comparing the visitor with the owner of the record")
    hypothesis = await agent.investigate(event, stage.history(), stage.run_id, stage.request.get("visitorPoints"))
    stage.save("hypothesis", hypothesis)
    stage.move("HYPOTHESIS_CREATED", agent.id, hypothesis.summary, [e.detail for e in hypothesis.evidence])
    if hypothesis.next_action != "START_AUDIT":
        stage.move("AUDIT_INCONCLUSIVE", "ORCHESTRATOR", "The evidence is too weak to justify an audit. New evidence will start another one.")
        stage.store.update(stage.run_id, status="CLOSED")
        return "TOO_WEAK"
    return "SUSPECTED"


async def research(stage: Stage) -> str:
    knowledge = library(CloudConfig(), Knowledge(stage.database))
    stage.services.tools["knowledge.search"] = knowledge.search
    agent = ThreatIntelligenceAgent(stage.services)
    found = await agent.research(stage.load(Hypothesis, "hypothesis"), stage.run_id)
    stage.save("intelligence", found)
    stage.move("THREAT_INTELLIGENCE_RETRIEVED", agent.id, found.summary, [f"{r.title}: {r.relevance}" for r in found.references[:6]])
    return "RESEARCHED"


async def audit(stage: Stage) -> str:
    agent = AuditorAgent(stage.services)
    stage.move("AUDIT_STARTED", agent.id, "Reading the original source and testing an isolated copy")
    verdict = await agent.audit(stage.load(Hypothesis, "hypothesis"), stage.load(Intelligence, "intelligence"), stage.source(), stage.run_id, decoy=stage.request.get("decoyProof"))
    stage.save("verdict", verdict)
    if verdict.status == "CONFIRMED":
        stage.move("VULNERABILITY_CONFIRMED", agent.id, verdict.summary, verdict.evidence)
    else:
        stage.move("VULNERABILITY_NOT_CONFIRMED" if verdict.status == "NOT_CONFIRMED" else "AUDIT_INCONCLUSIVE", agent.id, verdict.root_cause, verdict.evidence)
        stage.store.update(stage.run_id, status="CLOSED")
    return verdict.status


async def remediate(stage: Stage) -> str:
    agent = RemediationAgent(stage.services)
    feedback = stage.load(VerificationResult, f"verification-{stage.attempt - 1}").feedback if stage.attempt > 1 else None
    stage.move("REMEDIATION_STARTED", agent.id, "Writing a patch in a separate copy" + (f", attempt {stage.attempt}" if stage.attempt > 1 else ""))
    # Each stage runs on its own, so the moves that failed before are read back from the stored patches.
    tried = [m for m in (stage.load(PatchResult, f"patch-{n}").move for n in range(1, stage.attempt)) if m]
    behaviour = attack_behaviour(stage.event(), stage.history())
    if reason := unpatchable(stage.load(Verdict, "verdict")):
        stage.move("HUMAN_INTERVENTION_REQUIRED", "ORCHESTRATOR", reason)
        stage.store.update(stage.run_id, status="NEEDS_HUMAN")
        return "NEEDS_HUMAN"
    patch = await agent.patch(stage.load(Verdict, "verdict"), stage.source(), stage.run_id, stage.attempt, feedback, tried, stage.request.get("repairHistory"), behaviour)
    if not patch.files:
        stage.move("HUMAN_INTERVENTION_REQUIRED", "ORCHESTRATOR", patch.problem or "A person has to take over")
        stage.store.update(stage.run_id, status="NEEDS_HUMAN")
        return "NEEDS_HUMAN"
    stage.save(f"patch-{stage.attempt}", patch)
    stage.move("PATCH_CREATED", agent.id, patch.summary, patch_evidence(patch))
    return "PATCHED"


async def verify(stage: Stage) -> str:
    """Runs in its own invocation, so it shares nothing with the stage that wrote the patch."""
    agent = VerificationAgent(stage.services)
    stage.move("VERIFICATION_STARTED", agent.id, "Testing untouched and patched copies")
    patch = stage.load(PatchResult, f"patch-{stage.attempt}")
    result = await agent.verify(stage.load(Verdict, "verdict"), patch, stage.source(), stage.run_id, stage.attempt)
    stage.save(f"verification-{stage.attempt}", result)
    proof = [f"{'Passed' if c.passed else 'Not passed'}: {c.name}" for c in result.checks]
    if result.status == "PASSED":
        stage.move("VERIFICATION_PASSED", agent.id, result.summary, proof)
        return "PASSED"
    stage.move("VERIFICATION_FAILED", agent.id, f"{result.status.replace('_', ' ').capitalize()}: {result.feedback or result.summary}", proof or result.log)
    if may_retry(stage.attempt, patch):
        return "RETRY"
    stage.move("HUMAN_INTERVENTION_REQUIRED", "ORCHESTRATOR", f"{stage.attempt} patches did not pass, so a person has to take over")
    stage.store.update(stage.run_id, status="NEEDS_HUMAN")
    return "NEEDS_HUMAN"


STAGES: dict[str, Callable[[Stage], Awaitable[str]]] = {"detect": detect, "research": research, "audit": audit, "remediate": remediate, "verify": verify}


def _metric(stage: str, outcome: str, milliseconds: int) -> None:
    """CloudWatch turns this log line into metrics without any API call."""
    directive = {"Namespace": "HoneytrapAI", "Dimensions": [["Stage"]], "Metrics": [{"Name": "Duration", "Unit": "Milliseconds"}, {"Name": "Failed", "Unit": "Count"}]}
    line = {"_aws": {"Timestamp": int(time.time() * 1000), "CloudWatchMetrics": [directive]}, "Stage": stage, "Outcome": outcome, "Duration": milliseconds, "Failed": int(outcome == "ERROR")}
    print(json.dumps(line), flush=True)


async def run_stage(event: dict[str, Any], store: RunStore) -> dict[str, Any]:
    name, run_id, attempt = event["stage"], event["runId"], int(event.get("attempt", 1))
    started = time.perf_counter()
    outcome = "ERROR"
    stage = Stage(store, run_id, attempt)
    try:
        outcome = await STAGES[name](stage)
    finally:
        await stage.finish(name)
        _metric(name, outcome, round((time.perf_counter() - started) * 1000))
    return {"runId": run_id, "attempt": attempt + 1 if outcome == "RETRY" else attempt, "outcome": outcome}


def handler(event: dict[str, Any], _context: Any, store: RunStore | None = None) -> dict[str, Any]:
    configure()
    store = store or RunStore(CloudConfig())
    action = event.get("stage")
    if action == "wait":
        # The execution pauses here, at no cost, until a person decides on the platform.
        store.update(event["runId"], status="AWAITING_APPROVAL", taskToken=event["taskToken"])
        return {}
    if action == "fail":
        error = str((event.get("error") or {}).get("Cause") or (event.get("error") or {}).get("Error") or "Unknown error")
        try:
            error = json.loads(error).get("errorMessage", error)
        except ValueError:
            pass
        store.update(event["runId"], status="FAILED", error=error[:2000])
        return {}
    if action == "begin":
        store.update(event["runId"], execution=event["execution"])
        return {"runId": event["runId"], "attempt": 1, "outcome": "STARTED"}
    return asyncio.run(run_stage(event, store))
