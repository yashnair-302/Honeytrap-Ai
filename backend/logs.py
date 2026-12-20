"""Log lines as JSON, one per event, so CloudWatch or any other tool can search them by field."""

import json
import logging
import sys
from datetime import UTC, datetime

from .security import redact


class JsonLines(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        line = {
            "time": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"), "level": record.levelname,
            "source": record.name, "message": redact(record.getMessage())[:4000], **getattr(record, "fields", {}),
        }  # fmt: skip
        if record.exc_info:
            line["error"] = redact(self.formatException(record.exc_info))[-4000:]
        return json.dumps(line, default=str)


def configure() -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonLines())
    logging.basicConfig(level=logging.INFO, handlers=[handler], force=True)
    logging.getLogger("httpx").setLevel(logging.WARNING)
