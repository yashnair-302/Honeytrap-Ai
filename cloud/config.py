"""Which AWS resources to use. The CDK stacks print these values; nothing here is secret."""

import os
from dataclasses import dataclass, field
from typing import Any


def _text(name: str) -> str:
    return os.environ.get(name, "")


def _list(name: str) -> list[str]:
    return [v for v in _text(name).split(",") if v]


@dataclass
class CloudConfig:
    region: str = field(default_factory=lambda: _text("CLOUD_REGION") or _text("AWS_REGION"))
    table: str = field(default_factory=lambda: _text("CLOUD_TABLE"))
    bucket: str = field(default_factory=lambda: _text("CLOUD_BUCKET"))
    bus: str = field(default_factory=lambda: _text("CLOUD_BUS"))
    cluster: str = field(default_factory=lambda: _text("DECOY_CLUSTER"))
    task: str = field(default_factory=lambda: _text("DECOY_TASK"))
    subnets: list[str] = field(default_factory=lambda: _list("DECOY_SUBNETS"))
    security_group: str = field(default_factory=lambda: _text("DECOY_SECURITY_GROUP"))
    knowledge_base: str = field(default_factory=lambda: _text("KNOWLEDGE_BASE_ID"))
    data_source: str = field(default_factory=lambda: _text("KNOWLEDGE_DATA_SOURCE_ID"))
    console: str = "https://{region}.console.aws.amazon.com/states/home?region={region}#/v2/executions/details/{arn}"

    @property
    def investigations(self) -> bool:
        return bool(self.region and self.table and self.bucket and self.bus)

    @property
    def decoys(self) -> bool:
        return bool(self.region and self.table and self.bucket and self.cluster and self.task and self.subnets and self.security_group)

    def client(self, service: str) -> Any:
        import boto3
        from botocore.config import Config

        return boto3.client(service, region_name=self.region, config=Config(retries={"max_attempts": 4, "mode": "standard"}, connect_timeout=5, read_timeout=30))

    def table_resource(self) -> Any:
        import boto3

        return boto3.resource("dynamodb", region_name=self.region).Table(self.table)
