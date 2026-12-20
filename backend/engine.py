"""Client for the Node.js engine: source analysis, twins, patches and isolated tests.

Requests travel as JSON lines over the engine's stdin and stdout, so there is no
port to protect. The engine receives no secrets.
"""

import asyncio
import json
import logging
import os
import shutil
from collections.abc import Awaitable, Callable
from typing import Any

from .settings import ROOT, Settings

log = logging.getLogger("honeytrap.engine")
TIMEOUT = 240
_PASSED_ON = ("PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "TEMP", "TMP", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMFILES", "PROGRAMDATA", "DOCKER_HOST", "DOCKER_CONTEXT", "FRAME_SOURCES", "LIVE_DECOYS", "BIND_HOST")


class EngineError(Exception):
    """The engine refused or failed an operation. The message is safe to show."""


class Engine:
    def __init__(self, settings: Settings, on_event: Callable[[str, dict[str, Any]], Awaitable[None]]) -> None:
        self._settings = settings
        self._on_event = on_event
        self._process: asyncio.subprocess.Process | None = None
        self._waiting: dict[int, asyncio.Future[Any]] = {}
        self._next = 1
        self._tasks: set[asyncio.Task[None]] = set()
        self._starting = asyncio.Lock()

    async def _start(self) -> asyncio.subprocess.Process:
        async with self._starting:
            if self._process and self._process.returncode is None:
                return self._process
            node = shutil.which("node")
            if not node:
                raise EngineError("Node.js 24 or newer is needed")
            environment = {k: v for k, v in os.environ.items() if k.upper() in _PASSED_ON}
            settings = self._settings
            environment |= {
                "DATA_DIRECTORY": str(settings.data),
                "DECOY_DIRECTORY": str(settings.twins),
                "BACKEND_PORT": str(settings.port),
                "HONEYSHOP_PORT": str(settings.sample_port),
                "DECOY_PORT": str(settings.decoy_port),
                "TWIN_RUNTIME": settings.twin_runtime,
            }
            process = await asyncio.create_subprocess_exec(
                node, "--disable-warning=ExperimentalWarning", str(ROOT / "engine/src/worker.js"),
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
                env=environment, cwd=ROOT, limit=64 * 1024 * 1024,
            )  # fmt: skip
            self._process = process
            for work in (self._read(process), self._errors(process)):
                self._keep(asyncio.create_task(work))
            return process

    def _keep(self, task: asyncio.Task[None]) -> None:
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _read(self, process: asyncio.subprocess.Process) -> None:
        assert process.stdout
        while line := await process.stdout.readline():
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue
            if "event" in message:
                self._keep(asyncio.create_task(self._on_event(message["event"], message["data"])))
                continue
            future = self._waiting.pop(message.get("id"), None)
            if not future or future.done():
                continue
            if "error" in message:
                future.set_exception(EngineError(message["error"]))
            else:
                future.set_result(message["result"])
        for future in self._waiting.values():
            if not future.done():
                future.set_exception(EngineError("The engine stopped while it was working"))
        self._waiting.clear()

    async def _errors(self, process: asyncio.subprocess.Process) -> None:
        assert process.stderr
        while line := await process.stderr.readline():
            log.warning("engine: %s", line.decode(errors="replace").strip()[:300])

    async def call(self, op: str, _timeout: float = TIMEOUT, **params: Any) -> Any:
        process = await self._start()
        assert process.stdin
        number, self._next = self._next, self._next + 1
        future: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
        self._waiting[number] = future
        process.stdin.write(json.dumps({"id": number, "op": op, "params": params}).encode() + b"\n")
        await process.stdin.drain()
        try:
            return await asyncio.wait_for(future, _timeout)
        except TimeoutError:
            raise EngineError(f"{op} did not finish within {_timeout:.0f} seconds") from None
        finally:
            self._waiting.pop(number, None)

    async def stop(self) -> None:
        process, self._process = self._process, None
        if not process or process.returncode is not None:
            return
        assert process.stdin
        process.stdin.close()  # The engine stops its decoys and then itself.
        try:
            await asyncio.wait_for(process.wait(), 20)
        except TimeoutError:
            process.kill()
            await process.wait()
