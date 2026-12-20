"""Live decoys on ECS Fargate.

One small container image runs every decoy. A decoy's generated files are sent
as a bundle in S3, which the container fetches once through a link that expires
in minutes. The task has no AWS permissions of its own, and its only output is
its log, from which events reach the platform.
"""

import asyncio
import base64
import gzip
import hashlib
import json
import logging
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import httpx

from .config import CloudConfig
from .runs import RunStore

log = logging.getLogger("honeytrap.decoys")
STARTED_BY = "honeytrap-platform"
PORT = 8080


def bundle(directory: Path) -> tuple[str, bytes]:
    files = {p.relative_to(directory).as_posix(): base64.b64encode(p.read_bytes()).decode() for p in sorted(directory.rglob("*")) if p.is_file()}
    body = gzip.compress(json.dumps(files).encode(), mtime=0)
    return hashlib.sha256(body).hexdigest(), body


class FargateDecoys:
    def __init__(self, config: CloudConfig, twins: Path, store: RunStore | None = None, ecs: Any = None, ec2: Any = None, pause: float = 3.0) -> None:
        self._config, self._twins = config, twins
        self._store = store or RunStore(config)
        self._ecs, self._ec2 = ecs or config.client("ecs"), ec2 or config.client("ec2")
        self._pause = pause
        self._running: dict[str, dict[str, str]] = {}
        self._watching: dict[str, asyncio.Task[None]] = {}

    def _run(self, twin_id: str) -> str:
        digest, body = bundle(self._twins / twin_id)
        key = f"twins/{twin_id}/{digest}.json.gz"
        self._store.upload(key, body)
        environment = [{"name": n, "value": v} for n, v in {"TWIN_ID": twin_id, "BUNDLE_URL": self._store.link(key, 600), "BUNDLE_SHA256": digest, "PORT": str(PORT)}.items()]
        answer = self._ecs.run_task(
            cluster=self._config.cluster, taskDefinition=self._config.task, launchType="FARGATE", count=1, startedBy=STARTED_BY, group=f"decoy:{twin_id}", propagateTags="TASK_DEFINITION",
            networkConfiguration={"awsvpcConfiguration": {"subnets": self._config.subnets, "securityGroups": [self._config.security_group], "assignPublicIp": "ENABLED"}},
            overrides={"containerOverrides": [{"name": "decoy", "environment": environment}]},
        )  # fmt: skip
        if not answer["tasks"]:
            raise RuntimeError(f"Fargate did not start the decoy: {answer['failures'][0].get('reason') if answer.get('failures') else 'no reason given'}")
        return answer["tasks"][0]["taskArn"]

    def _address(self, arn: str) -> str | None:
        task = self._ecs.describe_tasks(cluster=self._config.cluster, tasks=[arn])["tasks"][0]
        if task["lastStatus"] == "STOPPED":
            raise RuntimeError(f"The decoy stopped while starting: {task.get('stoppedReason', 'no reason given')}")
        if task["lastStatus"] != "RUNNING":
            return None
        details = {d["name"]: d["value"] for a in task["attachments"] for d in a["details"]}
        interface = self._ec2.describe_network_interfaces(NetworkInterfaceIds=[details["networkInterfaceId"]])["NetworkInterfaces"][0]
        return interface.get("Association", {}).get("PublicIp")

    async def start(self, twin_id: str, deliver: Callable[[str, dict[str, Any]], Awaitable[Any]]) -> dict[str, Any]:
        await self.stop(twin_id)
        arn = await asyncio.to_thread(self._run, twin_id)
        self._running[twin_id] = {"arn": arn}
        try:
            for _ in range(100):
                if address := await asyncio.to_thread(self._address, arn):
                    break
                await asyncio.sleep(self._pause)
            else:
                raise TimeoutError("Fargate took too long to start the decoy")
            url = f"http://{address}:{PORT}"
            self._running[twin_id]["url"] = url
            for _ in range(40):
                if (await self.health(twin_id))["responding"]:
                    break
                await asyncio.sleep(self._pause)
        except Exception:
            await self.stop(twin_id)
            raise
        self._watching[twin_id] = asyncio.create_task(self._watch(twin_id, deliver))
        return {"port": PORT, "url": url, "runtime": "fargate", "runtimeLabel": "AWS Fargate", "container": arn.rsplit("/", 1)[-1], "image": None, "imageBytes": 0}

    async def _watch(self, twin_id: str, deliver: Callable[[str, dict[str, Any]], Awaitable[Any]]) -> None:
        last = "EVENT#"
        while True:
            try:
                for key, event in await asyncio.to_thread(self._store.events, twin_id, last):
                    last = key
                    await deliver(twin_id, event)
            except Exception:
                log.exception("Events of %s could not be read; trying again", twin_id)
            await asyncio.sleep(self._pause)

    async def stop(self, twin_id: str) -> bool:
        if watching := self._watching.pop(twin_id, None):
            watching.cancel()
        running = self._running.pop(twin_id, None)
        if running:
            await asyncio.to_thread(self._ecs.stop_task, cluster=self._config.cluster, task=running["arn"], reason="Stopped by HONEYTRAP AI")
        return bool(running)

    async def stop_everything(self) -> int:
        """Stops every decoy this platform ever started here, so a crash cannot leave one running and costing money."""

        def find() -> list[str]:
            return self._ecs.list_tasks(cluster=self._config.cluster, startedBy=STARTED_BY)["taskArns"]

        arns = await asyncio.to_thread(find)
        for twin_id in list(self._watching):
            self._watching.pop(twin_id).cancel()
        self._running.clear()
        for arn in arns:
            await asyncio.to_thread(self._ecs.stop_task, cluster=self._config.cluster, task=arn, reason="The platform stopped")
        return len(arns)

    async def health(self, twin_id: str) -> dict[str, Any]:
        url = self._running.get(twin_id, {}).get("url")
        if not url:
            return {"running": False, "responding": False}
        started = asyncio.get_running_loop().time()
        try:
            async with httpx.AsyncClient(timeout=4) as client:
                responding = (await client.get(url)).is_success
        except httpx.HTTPError:
            responding = False
        return {"running": True, "responding": responding, "milliseconds": round((asyncio.get_running_loop().time() - started) * 1000), "log": []}

    def tools(self, local: dict[str, Any], deliver: Callable[[str, dict[str, Any]], Awaitable[Any]]) -> dict[str, Any]:
        """Validation still runs in isolation next to the platform; only decoys for visitors go to Fargate."""

        async def start(id: str, live: bool = False) -> Any:
            return await self.start(id, deliver) if live else await local["twin.start"](id=id)

        async def stop(id: str) -> Any:
            remote = await self.stop(id)
            return {"stopped": (await local["twin.stop"](id=id))["stopped"] or remote}

        async def health(id: str) -> Any:
            return await self.health(id) if id in self._running else await local["twin.health"](id=id)

        async def remove(id: str) -> Any:
            await self.stop(id)
            return await local["twin.remove"](id=id)

        async def attack(id: str, **arguments: Any) -> Any:
            return await local["twin.attack"](id=id, url=self._running.get(id, {}).get("url"), **arguments)

        return {"twin.start": start, "twin.stop": stop, "twin.health": health, "twin.remove": remove, "twin.attack": attack}
