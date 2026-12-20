"""Retrieval from an Amazon Bedrock Knowledge Base, with the local library behind it.

Billed by AWS, so it is used only when KNOWLEDGE_BASE_ID is set. A failed
request falls back to the local library, and the method shown says which was used.
"""

import logging
from typing import Any

from backend.knowledge import CATALOGUE, Knowledge

from .config import CloudConfig

log = logging.getLogger("honeytrap.knowledge-base")


class KnowledgeBase:
    def __init__(self, config: CloudConfig, local: Knowledge, client: Any = None) -> None:
        self._id, self._local = config.knowledge_base, local
        self._client = client or config.client("bedrock-agent-runtime")
        self._entries = {e.key: e for e in CATALOGUE}
        self.method = "Amazon Bedrock Knowledge Base"

    def search(self, query: str, cwe: str | None = None, limit: int = 8, per_source: int = 2) -> list[dict[str, Any]]:
        try:
            answer = self._client.retrieve(
                knowledgeBaseId=self._id, retrievalQuery={"text": f"{query} {cwe or ''}".strip()[:900]},
                retrievalConfiguration={"vectorSearchConfiguration": {"numberOfResults": min(25, limit * 3)}},
            )  # fmt: skip
        except Exception as error:
            log.warning("The knowledge base could not be used, so the local library answers (%s)", type(error).__name__)
            self.method = self._local.method
            return self._local.search(query, cwe, limit, per_source)
        found: list[dict[str, Any]] = []
        for item in answer.get("retrievalResults", []):
            entry = self._entries.get(str(item.get("metadata", {}).get("key")))
            if not entry or sum(f["key"] == entry.key for f in found) >= per_source:
                continue
            text = item["content"]["text"]
            found.append(
                {
                    "key": entry.key, "id": entry.key, "score": round(float(item.get("score", 0)), 2), "organization": entry.organization, "title": entry.title,
                    "heading": next((line.strip("# *`") for line in text.splitlines() if line.startswith("#")), "Excerpt")[:300], "text": text, "url": entry.page,
                    "version": entry.version, "license": entry.license, "cwe": list(entry.cwe), "owasp": list(entry.owasp), "category": entry.category, "retrievedAt": None,
                }  # fmt: skip
            )
        return found[:limit]


def library(config: CloudConfig, local: Knowledge) -> Knowledge | KnowledgeBase:
    return KnowledgeBase(config, local) if config.knowledge_base and config.region else local
