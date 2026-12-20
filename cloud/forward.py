"""Sends events of local decoys to API Gateway, signed with this computer's AWS identity."""

import json
import logging
import os
from typing import Any

import httpx

from .config import CloudConfig

log = logging.getLogger("honeytrap.forward")


class EventForwarder:
    def __init__(self, url: str, region: str, session: Any = None, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._url, self._region, self._transport = f"{url.rstrip('/')}/events", region, transport
        self._session = session
        self.healthy: bool | None = None

    @classmethod
    def from_environment(cls, config: CloudConfig) -> "EventForwarder | None":
        url = os.environ.get("CLOUD_API_URL", "")
        return cls(url, config.region) if url.startswith("https://") and config.region else None

    def _signed(self, body: str) -> dict[str, str]:
        import boto3
        from botocore.auth import SigV4Auth
        from botocore.awsrequest import AWSRequest

        self._session = self._session or boto3.Session()
        request = AWSRequest("POST", self._url, data=body, headers={"content-type": "application/json"})
        SigV4Auth(self._session.get_credentials().get_frozen_credentials(), "execute-api", self._region).add_auth(request)
        return dict(request.headers)

    async def send(self, twin_id: str, event: dict[str, Any]) -> bool:
        """A failure is noted and never stops the local investigation."""
        body = json.dumps({"twinId": twin_id, "event": event})
        try:
            async with httpx.AsyncClient(timeout=8, transport=self._transport) as client:
                self.healthy = (await client.post(self._url, content=body, headers=self._signed(body))).status_code == 202
        except Exception as error:
            self.healthy = False
            log.warning("An event could not be sent to AWS (%s)", type(error).__name__)
        return bool(self.healthy)
