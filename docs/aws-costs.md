# AWS costs

Prices come from AWS's official price list (the Price List API) for `ap-southeast-2`, read on 18 December 2026 by `infrastructure/costs.py`. The amounts are before tax and before AWS's free allowances, so the real use of credits should be lower. Run `npm run aws:costs` to update this page.

**Nothing in this version has been deployed, so it costs nothing today.**

## Three ways to use it, for 4 days

| Plan | What runs on AWS | Estimated total |
|---|---|---|
| **A. Pipeline only** | Step Functions, Lambda, DynamoDB, S3, EventBridge, API Gateway, KMS and CloudWatch, for 30 investigations. Dashboard and decoys stay on your computer | **$0.77** |
| **B. Pipeline and live decoys** | The same, and decoys on ECS Fargate for 10 hours | **$0.97** |
| **C. Everything hosted** | The same, with 50 investigations, 20 hours of decoys, and the dashboard on EC2 with Cognito and Secrets Manager | **$4.24** |

Plans A and B do not need the secret, so they cost slightly less than shown.

## While it exists, per day

| Part | Per day |
|---|---|
| KMS key | $0.0333 |
| Secrets Manager, one secret | $0.0133 |
| Container images in ECR (0.5 GB) | $0.0017 |
| CloudWatch: 10 metrics and 1 alarm | $0.1033 |
| Weekly document update | $0.0014 |
| **Total** | **$0.1531** |

## Each investigation

| Part | Per run |
|---|---|
| Lambda, 60 s at 2 GB including cold starts | $0.0020 |
| Step Functions, 15 steps | $0.0004 |
| DynamoDB, 80 writes and 400 reads | $0.0002 |
| S3, 40 writes | $0.0002 |
| KMS, 200 requests | $0.0006 |
| Logs, 2 MB | $0.0013 |
| EventBridge and API Gateway | $0.0000 |
| **Total** | **$0.0047** |

With Amazon Nova Micro, the language model adds about $0.0005 a run (8,000 tokens in, 1,500 out).

## A decoy on Fargate

| Part | Per hour |
|---|---|
| Fargate, 0.25 vCPU and 0.5 GB | $0.0148 |
| Public address | $0.0050 |
| **Total** | **$0.0198** |

## The hosted dashboard

| Part | Per day |
|---|---|
| EC2 t3a.small | $0.5712 |
| Public address | $0.1200 |
| 16 GB disk | $0.0505 |
| **Total** | **$0.7417** |

The server switches itself off at a set time. A stopped server still costs its disk and address, about $0.17 a day, until the stack is removed.

## Other services

| Service | Cost |
|---|---|
| Cognito (Lite) | $0.0055 for each person who signs in during a month, after AWS's free allowance |
| CodeBuild | $0.005 a minute, only while a build runs |
| Bedrock Knowledge Base with S3 Vectors | Indexing once: less than $0.01 with Titan embeddings. Searches cost fractions of a cent |
| WAF and CloudFront | Optional and off. See the note below |

## What cannot be used on this account yet

- **Amazon Bedrock:** every limit checked was 0, so no model, embedding or Knowledge Base call can succeed until AWS raises one.
- **CodeBuild:** its limit was 0 when last checked.
- **CloudFront:** AWS has to verify the account first.

WAF is priced at $5.00 a month for a web ACL and $1.00 for each rule, charged by the hour. The optional `-c edge=true` uses one web ACL and three rules, about $0.27 a day.
