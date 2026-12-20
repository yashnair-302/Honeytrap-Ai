"""Builds whichever AWS parts are configured, for the platform."""

from dataclasses import dataclass
from typing import Any

from backend.settings import Settings

from .config import CloudConfig
from .decoys import FargateDecoys
from .forward import EventForwarder
from .investigations import CloudInvestigations


@dataclass
class Cloud:
    config: CloudConfig
    investigations: CloudInvestigations | None = None
    decoys: FargateDecoys | None = None
    forwarder: EventForwarder | None = None

    def status(self) -> list[dict[str, Any]]:
        on, off = "CONNECTED", "NOT_CONFIGURED"
        c = self.config
        return [
            {"name": "AWS Step Functions and Lambda", "status": on if self.investigations else off, "detail": "Investigations run on AWS, requested through EventBridge" if self.investigations else "Investigations run on this computer, through the same stages", "setting": "CLOUD_TABLE, CLOUD_BUCKET, CLOUD_BUS"},
            {"name": "Amazon DynamoDB and S3", "status": on if self.investigations else off, "detail": f"Run state in {c.table}, results in {c.bucket}" if self.investigations else "State and results stay in the local database", "setting": "CLOUD_TABLE, CLOUD_BUCKET"},
            {"name": "AWS Fargate decoys", "status": on if self.decoys else off, "detail": f"Live decoys run in {c.cluster.rsplit('/', 1)[-1]}" if self.decoys else "Decoys run on this computer", "setting": "DECOY_CLUSTER, DECOY_TASK"},
            {"name": "Amazon API Gateway", "status": (off if not self.forwarder else {None: "UNTESTED", True: on, False: "ERROR"}[self.forwarder.healthy]), "detail": "Local decoy events are also sent to AWS, signed" if self.forwarder else "Decoy events stay on this computer", "setting": "CLOUD_API_URL"},
            {"name": "Bedrock Knowledge Base", "status": on if c.knowledge_base else off, "detail": "Used for retrieval, with the local library behind it" if c.knowledge_base else "The local library answers searches", "setting": "KNOWLEDGE_BASE_ID"},
        ]  # fmt: skip


def connect(settings: Settings) -> Cloud:
    config = CloudConfig()
    return Cloud(
        config,
        CloudInvestigations(config) if config.investigations else None,
        FargateDecoys(config, settings.twins) if config.decoys else None,
        EventForwarder.from_environment(config),
    )
