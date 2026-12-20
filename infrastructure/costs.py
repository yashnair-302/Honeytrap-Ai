"""Prices this project from AWS's official price list. It only reads prices; it creates nothing.

Run it with:  npm run aws:costs
It uses the AWS CLI and its sign-in. Amounts are before tax and before any free
allowance, so a real bill is usually lower.
"""

import json
import os
import shutil
import subprocess
import sys
from datetime import date
from pathlib import Path

REGION = os.environ.get("CLOUD_REGION", "ap-southeast-2")
# AWS writes the region into most usage names, with its own short code for each one.
SHORT = {"ap-south-1": "APS3", "ap-southeast-2": "APS2", "ap-southeast-1": "APS1", "ap-northeast-1": "APN1", "eu-west-1": "EUW1", "us-east-1": "USE1", "us-west-2": "USW2"}
HERE = SHORT.get(REGION, "")
CLI = shutil.which("aws") or str(Path(os.environ.get("LOCALAPPDATA", "")) / "Programs/Amazon/AWSCLIV2/aws.exe")


def products(service: str, region: str = REGION, **filters: str) -> list[dict]:
    wanted = {"regionCode": region, **filters} if region else filters
    arguments = [f"Type=TERM_MATCH,Field={k},Value={v}" for k, v in wanted.items()]
    command = [CLI, "pricing", "get-products", "--region", "us-east-1", "--service-code", service, "--output", "json", "--filters", *arguments]
    answer = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace", env={**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"})
    if answer.returncode:
        sys.exit(f"The price list could not be read: {answer.stderr.strip()[-300:]}")
    return [json.loads(p) for p in json.loads(answer.stdout)["PriceList"]]


def price(service: str, usage: str, region: str = REGION, unit: str | None = None, **filters: str) -> float:
    """The first paid on-demand tier of the one product whose usage type ends with `usage`."""
    found = set()
    for product in products(service, region, **filters):
        if not product["product"]["attributes"].get("usagetype", "").endswith(usage):
            continue
        for term in product["terms"].get("OnDemand", {}).values():
            tiers = [(float(d.get("beginRange") or 0), float(d["pricePerUnit"].get("USD", 0))) for d in term["priceDimensions"].values() if unit is None or d["unit"] == unit]
            paid = [amount for _, amount in sorted(tiers) if amount > 0]
            if paid:
                found.add(paid[0])
    if not found:
        raise LookupError(f"{service} has no price for {usage}")
    return min(found)


if __name__ == "__main__" and "--list" in sys.argv:
    service = sys.argv[sys.argv.index("--list") + 1]
    seen = set()
    for p in products(service, "" if "--global" in sys.argv else REGION):
        for term in p["terms"].get("OnDemand", {}).values():
            for d in term["priceDimensions"].values():
                seen.add((p["product"]["attributes"].get("usagetype", ""), d["unit"], d["pricePerUnit"].get("USD", ""), d["description"][:90]))
    for row in sorted(seen):
        print(*row, sep=" | ")
    sys.exit()


def estimate() -> tuple[dict[str, float], str]:
    month = 730  # Hours AWS uses for a month.
    p = {
        "kms": price("awskms", "KMS-Keys"), "kms_request": price("awskms", "-KMS-Requests"), "secret": price("AWSSecretsManager", "SecretsManager-Secrets"),
        "ecr": price("AmazonECR", "TimedStorage-ByteHrs"), "lambda": price("AWSLambda", f"{HERE}-Lambda-GB-Second", unit="Lambda-GB-Second"), "step": price("AmazonStates", "StateTransition"),
        "event": price("AWSEvents", "Event-64K-Chunks"), "http": price("AmazonApiGateway", "ApiGatewayHttpRequest"), "write": price("AmazonDynamoDB", f"{HERE}-WriteRequestUnits"),
        "read": price("AmazonDynamoDB", f"{HERE}-ReadRequestUnits"), "put": price("AmazonS3", f"{HERE}-Requests-Tier1"), "s3": price("AmazonS3", f"{HERE}-TimedStorage-ByteHrs"),
        "log": price("AmazonCloudWatch", f"{HERE}-DataProcessing-Bytes"), "metric": price("AmazonCloudWatch", "CW:MetricMonitorUsage"), "alarm": price("AmazonCloudWatch", "CW:AlarmMonitorUsage"),
        "vcpu": price("AmazonECS", "Fargate-vCPU-Hours:perCPU"), "memory": price("AmazonECS", f"{HERE}-Fargate-GB-Hours"), "ip": price("AmazonVPC", "PublicIPv4:InUseAddress"),
        "disk": price("AmazonEC2", "EBS:VolumeUsage.gp3", volumeApiName="gp3"), "build": price("CodeBuild", "Build-Min:Linux:g1.small"),
        "server": price("AmazonEC2", "BoxUsage:t3.small", instanceType="t3.small", operatingSystem="Linux", tenancy="Shared", preInstalledSw="NA", capacitystatus="Used"),
        "tokens_in": price("AmazonBedrock", f"{HERE}-NovaMicro-input-tokens"), "tokens_out": price("AmazonBedrock", f"{HERE}-NovaMicro-output-tokens"), "embed": price("AmazonBedrock", "TitanEmbeddingV2-Text-input-tokens"),
    }  # fmt: skip

    # ---- What each part uses. Sizes and durations were measured on the real image, then rounded up.
    always = {
        "KMS key": p["kms"] / 30, "Secrets Manager, one secret": p["secret"] / 30, "Container images in ECR (0.5 GB)": 0.5 * p["ecr"] / 30,
        "CloudWatch: 10 metrics and 1 alarm": (10 * p["metric"] + p["alarm"]) / 30, "Weekly document update": 600 / 7 * 1.0 * p["lambda"],
    }  # fmt: skip
    run = {
        "Lambda, 60 s at 2 GB including cold starts": 120 * p["lambda"], "Step Functions, 15 steps": 15 * p["step"], "DynamoDB, 80 writes and 400 reads": 80 * 2 * p["write"] + 400 * p["read"],
        "S3, 40 writes": 40 * p["put"], "KMS, 200 requests": 200 * p["kms_request"], "Logs, 2 MB": 0.002 * p["log"], "EventBridge and API Gateway": 10 * p["event"] + 10 * p["http"],
    }  # fmt: skip
    decoy = {"Fargate, 0.25 vCPU and 0.5 GB": 0.25 * p["vcpu"] + 0.5 * p["memory"], "Public address": p["ip"]}
    site = {"EC2 t3.small": 24 * p["server"], "Public address": 24 * p["ip"], "16 GB disk": 16 * p["disk"] * 24 / month}
    model = 8 * p["tokens_in"] + 1.5 * p["tokens_out"]
    total = {"always": sum(always.values()), "run": sum(run.values()), "decoy": sum(decoy.values()), "site": sum(site.values()), "model": model}

    def table(parts: dict[str, float], per: str) -> str:
        rows = "\n".join(f"| {name} | ${amount:.4f} |" for name, amount in parts.items())
        return f"| Part | {per} |\n|---|---|\n{rows}\n| **Total** | **${sum(parts.values()):.4f}** |"

    def plan(days: float, runs: int, decoy_hours: float, hosted: bool) -> float:
        return days * total["always"] + runs * (total["run"] + total["model"]) + decoy_hours * total["decoy"] + (days * total["site"] if hosted else 0)

    smallest, demo, full = plan(4, 30, 0, False), plan(4, 30, 10, False), plan(4, 50, 20, True)
    text = f"""# AWS costs

Prices come from AWS's official price list (the Price List API) for `{REGION}`, read on {date.today():%d %B %Y} by `infrastructure/costs.py`. The amounts are before tax and before AWS's free allowances, so the real use of credits should be lower. Run `npm run aws:costs` to update this page.

**Nothing in this version has been deployed, so it costs nothing today.**

## Three ways to use it, for 4 days

| Plan | What runs on AWS | Estimated total |
|---|---|---|
| **A. Pipeline only** | Step Functions, Lambda, DynamoDB, S3, EventBridge, API Gateway, KMS and CloudWatch, for 30 investigations. Dashboard and decoys stay on your computer | **${smallest:.2f}** |
| **B. Pipeline and live decoys** | The same, and decoys on ECS Fargate for 10 hours | **${demo:.2f}** |
| **C. Everything hosted** | The same, with 50 investigations, 20 hours of decoys, and the dashboard on EC2 with Cognito and Secrets Manager | **${full:.2f}** |

Plans A and B do not need the secret, so they cost slightly less than shown.

## While it exists, per day

{table(always, "Per day")}

## Each investigation

{table(run, "Per run")}

With Amazon Nova Micro, the language model adds about ${total['model']:.4f} a run (8,000 tokens in, 1,500 out).

## A decoy on Fargate

{table(decoy, "Per hour")}

## The hosted dashboard

{table(site, "Per day")}

The server switches itself off at a set time. A stopped server still costs its disk and address, about ${24 * p['ip'] + 16 * p['disk'] * 24 / month:.2f} a day, until the stack is removed.

## Other services

| Service | Cost |
|---|---|
| Cognito (Lite) | $0.0055 for each person who signs in during a month, after AWS's free allowance |
| CodeBuild | ${p['build']:.3f} a minute, only while a build runs |
| Bedrock Knowledge Base with S3 Vectors | Indexing once: less than $0.01 with Titan embeddings. Searches cost fractions of a cent |
| WAF and CloudFront | Optional and off. See the note below |

## What cannot be used on this account yet

- **Amazon Bedrock:** every limit checked was 0, so no model, embedding or Knowledge Base call can succeed until AWS raises one.
- **CodeBuild:** its limit was 0 when last checked.
- **CloudFront:** AWS has to verify the account first.

WAF is priced at $5.00 a month for a web ACL and $1.00 for each rule, charged by the hour. The optional `-c edge=true` uses one web ACL and three rules, about $0.27 a day.
"""
    return total, text


if __name__ == "__main__":
    _, page = estimate()
    target = Path(__file__).resolve().parents[1] / "docs/aws-costs.md"
    target.write_text(page, encoding="utf-8", newline="\n")
    print(page)
