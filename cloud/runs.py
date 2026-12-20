"""Investigation runs on AWS: state and events in DynamoDB, larger results in S3.

Only the state table's own rules move a run forward, exactly as on the platform.
"""

import json
import time
from decimal import Decimal
from typing import Any

from boto3.dynamodb.conditions import Key

from agents.orchestrator.states import check
from backend.database import now
from backend.security import redact

from .config import CloudConfig

KEEP_SECONDS = 30 * 24 * 3600  # Runs and events delete themselves after a month.


def _plain(value: Any) -> Any:
    if isinstance(value, Decimal):
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, dict):
        return {k: _plain(v) for k, v in value.items()}
    return [_plain(v) for v in value] if isinstance(value, list) else value


def _storable(value: Any) -> Any:
    """DynamoDB takes exact decimals, not binary fractions."""
    return json.loads(json.dumps(value), parse_float=Decimal)


class RunStore:
    def __init__(self, config: CloudConfig, table: Any = None, s3: Any = None) -> None:
        self._table = table or config.table_resource()
        self._s3 = s3 or config.client("s3")
        self._bucket = config.bucket

    # ---- A run and its steps

    def create(self, run_id: str, **values: Any) -> None:
        item = {"pk": f"RUN#{run_id}", "sk": "META", "status": "RUNNING", "steps": 0, "createdAt": now(), "expires": int(time.time()) + KEEP_SECONDS, **values}
        self._table.put_item(Item=_storable(item), ConditionExpression="attribute_not_exists(pk)")

    def get(self, run_id: str) -> dict[str, Any]:
        item = self._table.get_item(Key={"pk": f"RUN#{run_id}", "sk": "META"}, ConsistentRead=True).get("Item")
        if not item:
            raise LookupError(f"There is no run {run_id}")
        return _plain(item)

    def update(self, run_id: str, **values: Any) -> None:
        names = {f"#{k}": k for k in values}
        self._table.update_item(
            Key={"pk": f"RUN#{run_id}", "sk": "META"}, UpdateExpression="SET " + ", ".join(f"#{k} = :{k}" for k in values),
            ExpressionAttributeNames=names, ExpressionAttributeValues=_storable({f":{k}": v for k, v in values.items()}), ConditionExpression="attribute_exists(pk)",
        )  # fmt: skip

    def move(self, run_id: str, state: str, agent: str, message: str, evidence: list[str] | None = None) -> None:
        """Records one step, if the state table allows it."""
        current = self.get(run_id)
        check(current.get("state") or "HONEYPOT_ACTIVE", state)
        number = current["steps"] + 1
        item = {
            "pk": f"RUN#{run_id}", "sk": f"STEP#{number:04}", "state": state, "agent": agent, "message": redact(message)[:2000],
            "evidence": [redact(e)[:400] for e in evidence or []], "at": now(), "expires": int(time.time()) + KEEP_SECONDS,
        }  # fmt: skip
        self._table.put_item(Item=item)
        self.update(run_id, state=state, steps=number)

    def steps(self, run_id: str, after: int = 0) -> list[dict[str, Any]]:
        condition = Key("pk").eq(f"RUN#{run_id}") & Key("sk").between(f"STEP#{after + 1:04}", "STEP#9999")
        return _plain(self._table.query(KeyConditionExpression=condition, ConsistentRead=True)["Items"])

    # ---- Results, which can be larger than a DynamoDB item allows

    def put(self, run_id: str, name: str, value: Any) -> None:
        self._s3.put_object(Bucket=self._bucket, Key=f"runs/{run_id}/{name}.json", Body=json.dumps(value).encode(), ContentType="application/json")

    def result(self, run_id: str, name: str) -> Any:
        return json.loads(self._s3.get_object(Bucket=self._bucket, Key=f"runs/{run_id}/{name}.json")["Body"].read())

    def results(self, run_id: str, prefix: str) -> list[Any]:
        listed = self._s3.list_objects_v2(Bucket=self._bucket, Prefix=f"runs/{run_id}/{prefix}").get("Contents", [])
        return [json.loads(self._s3.get_object(Bucket=self._bucket, Key=o["Key"])["Body"].read()) for o in sorted(listed, key=lambda o: o["Key"])]

    def has(self, key: str) -> bool:
        return self._s3.list_objects_v2(Bucket=self._bucket, Prefix=key, MaxKeys=1).get("KeyCount", 0) > 0

    def upload(self, key: str, body: bytes) -> None:
        self._s3.put_object(Bucket=self._bucket, Key=key, Body=body)

    def download(self, key: str) -> bytes:
        return self._s3.get_object(Bucket=self._bucket, Key=key)["Body"].read()

    def link(self, key: str, seconds: int) -> str:
        return self._s3.generate_presigned_url("get_object", Params={"Bucket": self._bucket, "Key": key}, ExpiresIn=seconds)

    # ---- Events from decoys

    def add_event(self, twin_id: str, event: dict[str, Any]) -> bool:
        """Stores an event once. A repeated delivery changes nothing."""
        item = {"pk": f"TWIN#{twin_id}", "sk": f"EVENT#{event['timestamp']}#{event['event_id']}", "event": event, "expires": int(time.time()) + KEEP_SECONDS}
        try:
            self._table.put_item(Item=_storable(item), ConditionExpression="attribute_not_exists(sk)")
        except self._table.meta.client.exceptions.ConditionalCheckFailedException:
            return False
        return True

    def events(self, twin_id: str, after: str = "EVENT#") -> list[tuple[str, dict[str, Any]]]:
        condition = Key("pk").eq(f"TWIN#{twin_id}") & Key("sk").between(after + "\x00", "EVENT#~")
        return [(i["sk"], _plain(i["event"])) for i in self._table.query(KeyConditionExpression=condition, ConsistentRead=True, Limit=200)["Items"]]
