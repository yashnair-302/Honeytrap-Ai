"""Live updates. Every open dashboard gets a message for each real change on the server."""

import asyncio
from typing import Any


class Bus:
    def __init__(self) -> None:
        self._listeners: set[asyncio.Queue[dict[str, Any]]] = set()

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=500)
        self._listeners.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        self._listeners.discard(queue)

    def publish(self, topic: str, **data: Any) -> None:
        for queue in self._listeners:
            if queue.full():
                queue.get_nowait()  # A slow browser loses old messages, never new ones.
            queue.put_nowait({"topic": topic, **data})
