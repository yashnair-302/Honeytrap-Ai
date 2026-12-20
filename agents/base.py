"""What every agent shares: an identity, limited tools and a recorded run."""

import asyncio
import inspect
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, ClassVar, TypeVar

from pydantic import BaseModel

from backend.bus import Bus
from backend.database import AgentExecution, AgentLog, Database, now
from backend.security import redact

from .models import LanguageModel

log = logging.getLogger("honeytrap.agents")
Answer = TypeVar("Answer", bound=BaseModel)
Tool = Callable[..., Any | Awaitable[Any]]


class NotPermitted(Exception):
    """An agent reached for a tool it does not have."""


@dataclass
class Services:
    """Handed to every agent by the orchestrator. `tools` holds all tools; each agent may use only its own."""

    database: Database
    bus: Bus
    model: LanguageModel
    tools: dict[str, Tool] = field(default_factory=dict)
    # Agents an administrator has told to work without the model.
    rules_only: set[str] = field(default_factory=set)


class Run:
    """One recorded execution of one agent."""

    def __init__(self, agent: "Agent", services: Services, row: AgentExecution) -> None:
        self._agent, self._services, self._row = agent, services, row
        self._started = time.perf_counter()
        self.used_model = False

    @property
    def id(self) -> str:
        return self._row.id

    def log(self, message: str, level: str = "INFO") -> None:
        self._services.database.add(AgentLog(execution_id=self._row.id, agent=self._agent.id, level=level, message=redact(message)[:2000]))
        self._services.bus.publish("agents", agent=self._agent.id, message=message[:200])

    async def use(self, tool: str, **arguments: Any) -> Any:
        """Calls a tool this agent is allowed to use, and records the call either way. A model's tool calls come through here too."""
        started, outcome = time.perf_counter(), "ok"
        try:
            if tool not in self._agent.tools:
                raise NotPermitted(f"{self._agent.name} is not allowed to use {tool}")
            result = self._services.tools[tool](**arguments)
            return await result if inspect.isawaitable(result) else result
        except Exception as error:
            outcome = type(error).__name__
            raise
        finally:
            call = {"tool": tool, "outcome": outcome, "milliseconds": round((time.perf_counter() - started) * 1000)}
            self._services.database.update(self._row, tools=[*self._row.tools, call])

    async def ask(self, prompt: str, shape: type[Answer], tools: list[Callable[..., Any]] | None = None) -> Answer | None:
        """Asks the model, if there is one. Callers always have an answer of their own to fall back on."""
        if not self._services.model.available or self._agent.id in self._services.rules_only:
            return None
        answer = await asyncio.to_thread(self._services.model.ask, f"honeytrap-{self._agent.id.lower()}", self._agent.instructions, prompt, shape, tools)
        self.used_model = self.used_model or answer is not None
        self.log("The language model answered" if answer else "The language model gave no usable answer, so built-in rules were used")
        return answer

    def finish(self, status: str, summary: str = "", reference: str | None = None, error: str | None = None) -> None:
        self._services.database.update(
            self._row, status=status, finished_at=now(), duration_ms=round((time.perf_counter() - self._started) * 1000),
            output_summary=redact(summary)[:600], output_reference=reference, error=redact(error)[:2000] if error else None,
            reasoning="language model and rules" if self.used_model else "rules",
        )  # fmt: skip
        self._services.bus.publish("agents", agent=self._agent.id, status=status)
        row = self._row
        fields = {
            "workflowId": row.workflow_id, "agentId": row.agent, "taskId": row.id, "input": row.input_reference, "output": row.output_reference,
            "status": row.status, "durationMs": row.duration_ms, "tools": row.tools, "error": row.error,
        }  # fmt: skip
        log.info("%s: %s", row.task, status, extra={"fields": fields})


class Agent:
    id: ClassVar[str]
    name: ClassVar[str]
    role: ClassVar[str]
    instructions: ClassVar[str]
    tools: ClassVar[frozenset[str]] = frozenset()
    receives: ClassVar[str] = ""
    returns: ClassVar[str] = ""

    def __init__(self, services: Services) -> None:
        self.services = services

    @classmethod
    def describe(cls) -> dict[str, Any]:
        return {
            "id": cls.id, "name": cls.name, "role": cls.role, "instructions": cls.instructions, "tools": sorted(cls.tools),
            "receives": cls.receives, "returns": cls.returns,
        }  # fmt: skip

    async def run(
        self, task: str, work: Callable[[Run], Awaitable[Any]], *, workflow: str | None = None, reference: str | None = None, received: str = ""
    ) -> Any:
        """Runs `work` as this agent. The result's `summary` and `reference` describe it in the history."""
        row = self.services.database.add(
            AgentExecution(workflow_id=workflow, agent=self.id, task=task[:200], input_reference=reference, input_summary=redact(received)[:600], tools=[])
        )
        run = Run(self, self.services, row)
        run.log(task)
        try:
            result = await work(run)
        except asyncio.CancelledError:
            run.finish("CANCELLED", "Stopped by a reset")
            raise
        except Exception as error:
            run.log(str(error) or type(error).__name__, "ERROR")
            run.finish("FAILED", error=str(error) or type(error).__name__)
            raise
        run.finish("DONE", str(getattr(result, "summary", "") or ""), getattr(result, "reference", None))
        return result
