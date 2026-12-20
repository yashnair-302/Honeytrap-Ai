"""Loads secrets from AWS Secrets Manager into this process before the settings are read.

The secret is one JSON object. Only the names below are taken from it, and a
value that is already set in the environment wins. CDK creates it with a random
MASTER_KEY, from which the passwords and keys nobody has chosen are derived, so
one secret is enough.

`python -m cloud.secrets` prints the values as environment lines for the server.
"""

import base64
import hashlib
import hmac
import json
import os
from typing import Any

NAMES = ("ADMIN_PASSWORD", "ENCRYPTION_KEY", "GITHUB_TOKEN", "DATABASE_URL", "SITE_PASSWORD", "ORIGIN_SECRET")


DERIVED = ("ADMIN_PASSWORD", "ENCRYPTION_KEY", "SITE_PASSWORD", "ORIGIN_SECRET")


def complete(values: dict[str, Any]) -> dict[str, Any]:
    """Adds whatever is missing, always the same for the same master key."""
    master = values.get("MASTER_KEY")
    if not master:
        return values
    made = {n: base64.urlsafe_b64encode(hmac.digest(master.encode(), n.encode(), hashlib.sha256)).decode()[: 18 if n.endswith("PASSWORD") else 43] for n in DERIVED}
    return {**made, **{k: v for k, v in values.items() if v}}


def load(arn: str, client: Any = None) -> list[str]:
    if client is None:
        import boto3

        client = boto3.client("secretsmanager", region_name=arn.split(":")[3] if arn.startswith("arn:") else os.environ.get("CLOUD_REGION"))
    values = complete(json.loads(client.get_secret_value(SecretId=arn)["SecretString"]))
    taken = [name for name in NAMES if values.get(name) and not os.environ.get(name)]
    os.environ.update({name: str(values[name]) for name in taken})
    return taken


if __name__ == "__main__":
    load(os.environ["SECRETS_ARN"])
    for name in ("SITE_PASSWORD", "ORIGIN_SECRET"):
        print(f"{name}={os.environ[name]}")
