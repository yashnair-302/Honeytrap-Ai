"""Updates the security documents on AWS. EventBridge runs this on a schedule.

The result is one snapshot, which running platforms load, and one text file per
document with its tags, which a Bedrock Knowledge Base can index.
"""

import asyncio
import json
import logging
from typing import Any

from backend.knowledge import CATALOGUE, SNAPSHOT, collect, pack_snapshot, unpack_snapshot
from backend.logs import configure

from .config import CloudConfig
from .runs import RunStore

log = logging.getLogger("honeytrap.refresh")
KEY = "knowledge/snapshot.json.gz"


def handler(_event: dict[str, Any], _context: Any, config: CloudConfig | None = None, store: RunStore | None = None, agent: Any = None) -> dict[str, Any]:
    configure()
    config = config or CloudConfig()
    store = store or RunStore(config)
    saved = unpack_snapshot(store.download(KEY) if store.has(KEY) else SNAPSHOT.read_bytes())
    fresh, failed = asyncio.run(collect())
    # A document that could not be fetched keeps its previous text.
    merged = {**saved, **fresh}
    store.upload(KEY, pack_snapshot(merged))
    changed = [key for key, document in fresh.items() if document["text"] != saved.get(key, {}).get("text")]
    for entry in CATALOGUE:
        if entry.key in merged and (entry.key in changed or not store.has(f"knowledge/documents/{entry.key}.md")):
            tags = {"key": entry.key, "organization": entry.organization, "category": entry.category, "cwe": list(entry.cwe) or ["none"], "version": entry.version}
            store.upload(f"knowledge/documents/{entry.key}.md", f"# {entry.title}\n\n{merged[entry.key]['text']}".encode())
            store.upload(f"knowledge/documents/{entry.key}.md.metadata.json", json.dumps({"metadataAttributes": tags}).encode())
    if config.knowledge_base and config.data_source and changed:
        (agent or config.client("bedrock-agent")).start_ingestion_job(knowledgeBaseId=config.knowledge_base, dataSourceId=config.data_source)
    log.info("%s documents fetched, %s changed, %s failed", len(fresh), len(changed), len(failed))
    return {"fetched": len(fresh), "changed": len(changed), "failed": failed}
