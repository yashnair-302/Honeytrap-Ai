"""The platform's side of an investigation on AWS: start it, follow it, and pass on a person's decision."""

import asyncio
import json
from collections.abc import Awaitable, Callable
from typing import Any

from backend.database import HoneypotEvent
from backend.sources import Source

from .archive import pack
from .config import CloudConfig
from .runs import RunStore

FINISHED = {"AWAITING_APPROVAL", "CLOSED", "NEEDS_HUMAN", "FAILED"}
WAIT = 900


class CloudInvestigations:
    def __init__(self, config: CloudConfig, store: RunStore | None = None, events: Any = None, states: Any = None, pause: float = 1.5) -> None:
        self._config = config
        self.store = store or RunStore(config)
        self._events = events or config.client("events")
        self._states = states or config.client("stepfunctions")
        self._pause = pause

    def _begin(
        self, run_id: str, event: HoneypotEvent, history: list[HoneypotEvent], source: Source, rules_only: list[str], points: dict[str, float] | None, repairs: dict[str, dict[str, int]] | None,
        decoy: dict[str, Any] | None = None,
    ) -> None:
        digest, body = pack(source.directory)
        if not self.store.has(f"sources/{digest}.zip"):
            self.store.upload(f"sources/{digest}.zip", body)
        request = {
            "event": event.public(), "history": [e.public() for e in history], "source": digest, "revision": source.revision, "consent": source.consent, "rulesOnly": rules_only, "visitorPoints": points, "repairHistory": repairs or {},
            # The attack repeated on the live decoy here: the Lambda function cannot reach the decoy itself.
            "decoyProof": decoy,
        }  # fmt: skip
        self.store.put(run_id, "request", request)
        self.store.create(run_id, endpoint=event.endpoint or "")
        entry = {"EventBusName": self._config.bus, "Source": "honeytrap.platform", "DetailType": "InvestigationRequested", "Detail": json.dumps({"runId": run_id})}
        answer = self._events.put_events(Entries=[entry])
        if answer["FailedEntryCount"]:
            raise RuntimeError(f"EventBridge did not accept the request: {answer['Entries'][0].get('ErrorMessage')}")

    async def start(
        self, run_id: str, event: HoneypotEvent, history: list[HoneypotEvent], source: Source, rules_only: list[str], points: dict[str, float] | None = None,
        repairs: dict[str, dict[str, int]] | None = None, decoy: dict[str, Any] | None = None,
    ) -> None:  # fmt: skip
        await asyncio.to_thread(self._begin, run_id, event, history, source, rules_only, points, repairs, decoy)

    async def follow(self, run_id: str, step: Callable[[dict[str, Any]], Awaitable[None]]) -> dict[str, Any]:
        """Passes on each recorded step in order and returns the run once it needs the platform again."""
        seen, waited = 0, 0.0
        while True:
            run = await asyncio.to_thread(self.store.get, run_id)
            for item in await asyncio.to_thread(self.store.steps, run_id, seen):
                seen += 1
                waited = 0.0
                await step(item)
            if run["status"] in FINISHED and seen >= run["steps"]:
                return run
            waited += self._pause
            if waited > WAIT:
                raise TimeoutError("The investigation on AWS stopped reporting progress")
            await asyncio.sleep(self._pause)

    async def result(self, run_id: str, name: str) -> Any:
        return await asyncio.to_thread(self.store.result, run_id, name)

    async def executions(self, run_id: str) -> list[dict[str, Any]]:
        return [row for part in await asyncio.to_thread(self.store.results, run_id, "executions-") for row in part]

    def console(self, execution: str) -> str:
        return self._config.console.format(region=self._config.region, arn=execution)

    async def decide(self, run_id: str, decision: str, user: str) -> None:
        """Lets the paused execution finish with the person's decision."""

        def send() -> None:
            run = self.store.get(run_id)
            if run["status"] != "AWAITING_APPROVAL" or not run.get("taskToken"):
                return
            self._states.send_task_success(taskToken=run["taskToken"], output=json.dumps({"runId": run_id, "decision": decision, "by": user}))
            self.store.update(run_id, status=decision)

        await asyncio.to_thread(send)
