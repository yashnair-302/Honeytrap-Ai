"""Every tool an agent can be given, in one place. Which agent gets which is decided in the agents."""

from typing import Any

from backend.engine import Engine
from backend.autofix import autofix
from backend.scanners import scan

from .base import Tool

_ENGINE = (
    "twin.generate", "twin.validate", "twin.start", "twin.stop", "twin.health", "twin.remove", "twin.attack", "sample.start", "sample.stop",
    "audit.inspect", "decoy.reproduce", "patch.context", "patch.create", "patch.test", "zap.scan", "workspaces.remove",
)  # fmt: skip


def engine_tools(engine: Engine) -> dict[str, Tool]:
    def operation(name: str) -> Tool:
        return lambda **arguments: engine.call(name, **arguments)

    tools: dict[str, Any] = {name: operation(name) for name in _ENGINE}
    # A scan takes minutes, and the first one also downloads ZAP.
    tools["zap.scan"] = lambda **arguments: engine.call("zap.scan", 2400, **arguments)
    # A live decoy is built from the application's own Dockerfile the first time it starts, which takes minutes.
    tools["twin.start"] = lambda **arguments: engine.call("twin.start", 2400, **arguments)
    # Testing a patch on a live decoy rebuilds the application with the patched files, starts it, and puts the decoy back.
    tools["decoy.testPatch"] = lambda **arguments: engine.call("decoy.testPatch", 3600, **arguments)
    return tools | {"source.analyze": operation("analyze"), "scan.source": scan, "autofix.source": autofix}
