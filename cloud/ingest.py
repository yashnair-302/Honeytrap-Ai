"""Receives decoy events on AWS, from two directions.

- CloudWatch Logs: a decoy on Fargate writes events to its log, and a
  subscription filter passes them here. The decoy itself needs no AWS access.
- API Gateway: a platform on someone's computer sends the events of its own
  decoys, signed with its AWS identity.

Events are checked against the same strict shape as on the platform, stored once
in DynamoDB and announced on EventBridge.
"""

import base64
import gzip
import json
import logging
import re
from typing import Any

from pydantic import ValidationError

from agents.messages import IncomingEvent
from backend.logs import configure

from .config import CloudConfig
from .runs import RunStore

log = logging.getLogger("honeytrap.ingest")
TWIN = re.compile(r"^twin_\w{1,40}$")


def _from_logs(event: dict[str, Any]) -> list[tuple[str, Any]]:
    data = json.loads(gzip.decompress(base64.b64decode(event["awslogs"]["data"])))
    found = []
    for line in data.get("logEvents", []):
        try:
            message = json.loads(line["message"])
        except ValueError:
            continue
        if isinstance(message, dict) and message.get("type") == "event":
            found.append((str(message.get("twinId", "")), message.get("event")))
    return found


def _store(items: list[tuple[str, Any]], config: CloudConfig, store: RunStore, bus: Any) -> tuple[int, int]:
    stored = refused = 0
    entries = []
    for twin_id, raw in items:
        try:
            if not TWIN.match(twin_id):
                raise ValueError("twin")
            event = IncomingEvent.model_validate(raw)
        except (ValidationError, ValueError):
            refused += 1
            continue
        if store.add_event(twin_id, event.model_dump()):
            stored += 1
            detail = {"twinId": twin_id, "eventId": event.event_id, "endpoint": event.endpoint, "suspicious": bool(event.indicators), "rules": [i.rule for i in event.indicators]}
            entries.append({"EventBusName": config.bus, "Source": "honeytrap.decoy", "DetailType": "HoneypotEvent", "Detail": json.dumps(detail)})
    for start in range(0, len(entries), 10):
        bus.put_events(Entries=entries[start : start + 10])
    if refused:
        log.warning("%s events were refused because their shape is not allowed", refused)
    return stored, refused


def handler(event: dict[str, Any], _context: Any, config: CloudConfig | None = None, store: RunStore | None = None, bus: Any = None) -> dict[str, Any]:
    configure()
    config = config or CloudConfig()
    store, bus = store or RunStore(config), bus or config.client("events")
    if "awslogs" in event:
        stored, _ = _store(_from_logs(event), config, store, bus)
        return {"stored": stored}
    try:
        text = event.get("body") or ""
        body = json.loads(base64.b64decode(text) if event.get("isBase64Encoded") else text)
        stored, refused = _store([(str(body["twinId"]), body["event"])], config, store, bus)
    except (ValueError, KeyError, TypeError):
        return {"statusCode": 400, "body": json.dumps({"error": "Send twinId and event"})}
    return {"statusCode": 400 if refused else 202, "headers": {"content-type": "application/json"}, "body": json.dumps({"stored": stored})}
