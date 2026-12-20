"""Optional text embeddings from Amazon Bedrock (Titan Text Embeddings V2).

Billed by AWS, so used only when BEDROCK_EMBEDDING_MODEL_ID is set. If a call
fails, search continues with keyword ranking alone.
"""

import json
import logging
import threading
from typing import Any

from .settings import Settings

log = logging.getLogger("honeytrap.embeddings")
DIMENSIONS = 256  # Enough for a few hundred passages, and a quarter of the storage of the default.


class Embeddings:
    def __init__(self, model: str, region: str, client: Any = None) -> None:
        self.model = model
        self._region = region
        self._client = client
        self._lock = threading.Lock()
        self._known: dict[str, list[float]] = {}
        self.healthy: bool | None = None

    @classmethod
    def from_settings(cls, settings: Settings) -> "Embeddings | None":
        if not settings.bedrock_embedding_model or not settings.bedrock_region:
            return None
        return cls(settings.bedrock_embedding_model, settings.bedrock_region)

    def _bedrock(self) -> Any:
        if self._client is None:
            import boto3
            from botocore.config import Config

            limits = Config(connect_timeout=5, read_timeout=20, retries={"max_attempts": 2})
            self._client = boto3.client("bedrock-runtime", region_name=self._region, config=limits)
        return self._client

    def one(self, text: str) -> list[float] | None:
        text = text[:8000]
        with self._lock:
            if text in self._known:
                return self._known[text]
            if self.healthy is False:
                return None  # One failure is enough; trying every passage would only cost time.
            try:
                body = json.dumps({"inputText": text, "dimensions": DIMENSIONS, "normalize": True})
                answer = self._bedrock().invoke_model(modelId=self.model, body=body)
                vector = [float(v) for v in json.loads(answer["body"].read())["embedding"]]
            except Exception as error:
                self.healthy = False
                log.warning("Embeddings are unavailable, so keyword ranking is used (%s)", type(error).__name__)
                return None
            self.healthy = True
            if len(self._known) < 5000:
                self._known[text] = vector
            return vector

    def many(self, texts: list[str]) -> list[list[float] | None]:
        return [self.one(text) for text in texts]
