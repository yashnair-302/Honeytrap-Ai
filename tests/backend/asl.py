"""Runs the project's own Step Functions definition, so tests follow exactly the file that would be deployed.

It understands the parts of the language that file uses, and refuses anything else.
"""

import json
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from backend.settings import ROOT

DEFINITION = json.loads((ROOT / "infrastructure/state-machine.asl.json").read_text(encoding="utf-8"))


def _read(path: str, data: dict[str, Any], context: dict[str, Any]) -> Any:
    source, rest = (context, path[3:]) if path.startswith("$$.") else (data, path[2:])
    for part in rest.split("."):
        source = source[part]
    return source


def _fill(template: dict[str, Any], data: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
    made = {}
    for key, value in template.items():
        if key.endswith(".$"):
            made[key[:-2]] = _read(value, data, context)
        else:
            made[key] = _fill(value, data, context) if isinstance(value, dict) else value
    return made


class Machine:
    """`invoke` is the Lambda function. Decisions arrive through `send_task_success`, as with the real service."""

    def __init__(self, invoke: Callable[[dict[str, Any]], Any], definition: dict[str, Any] = DEFINITION) -> None:
        self._invoke, self._definition = invoke, definition
        self._waiting: dict[str, tuple[threading.Event, dict[str, Any]]] = {}
        self.visited: list[str] = []
        self.result: str | None = None
        self.error: Exception | None = None

    def send_task_success(self, taskToken: str, output: str) -> None:  # noqa: N803
        event, box = self._waiting[taskToken]
        box["output"] = json.loads(output)
        event.set()

    def run(self, data: dict[str, Any], execution: str = "arn:aws:states:test:execution:1") -> str:
        name = self._definition["StartAt"]
        while True:
            state = self._definition["States"][name]
            self.visited.append(name)
            if state["Type"] in ("Succeed", "Fail"):
                self.result = f"{state['Type']}:{name}"
                return self.result
            if state["Type"] == "Choice":
                chosen = next((c["Next"] for c in state["Choices"] if _read(c["Variable"], data, {}) == c["StringEquals"]), state["Default"])
                name = chosen
                continue
            assert state["Type"] == "Task", f"{state['Type']} is not used by this definition"
            token = f"token-{name}"
            context = {"Execution": {"Id": execution}, "Task": {"Token": token}}
            payload = _fill(state["Parameters"], data, context)
            try:
                if state["Resource"].endswith(".waitForTaskToken"):
                    event, box = self._waiting[token] = (threading.Event(), {})
                    self._invoke(payload["Payload"])
                    if not event.wait(120):
                        raise TimeoutError
                    data = box["output"]
                else:
                    assert state["Resource"] == "${StageFunction}"
                    data = json.loads(json.dumps(self._invoke(payload)))
                name = state["Next"]
            except Exception as error:
                if "Catch" not in state:
                    self.error = error
                    raise
                reason = {"Error": type(error).__name__, "Cause": json.dumps({"errorMessage": str(error), "errorType": type(error).__name__})}
                data = {**data, "error": reason}
                name = next(c["Next"] for c in state["Catch"] if "States.ALL" in c["ErrorEquals"])
