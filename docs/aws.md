# Running it on AWS

**Status: built and tested on a computer. Nothing has been deployed.** Costs are in [aws-costs.md](aws-costs.md).

```
 Platform (your computer, or EC2) ──InvestigationRequested──► EventBridge ──► Step Functions
      ▲            │                                                            │ one Lambda call per stage
      │ polls      └─ signed decoy events ─► API Gateway ─► Lambda ─┐           ▼
      │                                                             │   Detect ► Research ► Audit ► Patch ► Verify
      └───────────── DynamoDB (state, events) · S3 (results) ◄──────┴───────────┤            ▲_________│ one retry
                                  ▲                                             ▼
 Decoy on Fargate ─► CloudWatch Logs ─► Lambda                    waits, at no cost, for a person's decision
```

## Which service does what

| Service | Use |
|---|---|
| Step Functions | Runs an investigation in order, retries a failed patch once, and pauses for a person |
| Lambda | Runs the same agents as the platform, one call per stage; receives events; updates the documents weekly |
| EventBridge | Starts investigations, records suspicious visits, runs the weekly schedule |
| DynamoDB, S3 | Run state and events; results, source archives, decoy bundles and documents |
| API Gateway | Receives signed events from decoys that run elsewhere |
| ECS Fargate, ECR | Live decoys, all from one image |
| CloudWatch | Logs, stage metrics, an alarm and a dashboard |
| KMS, IAM, Secrets Manager | Encryption, least-privilege roles, one master secret |
| EC2, Cognito | Optional hosted dashboard and its people |
| CodeBuild | Builds and tests in a clean environment, on request |
| Bedrock, Knowledge Bases with S3 Vectors | Optional: the language model and managed retrieval |
| CloudFront, WAF | Optional, once AWS has verified the account |

## How it was tested without deploying

- The real `state-machine.asl.json` drives the real Lambda handlers, with stand-ins for DynamoDB, S3 and EventBridge, through approval, a safe endpoint and a failing stage.
- Every stage also ran in the real container image with Lambda's conditions: read-only disk, unknown user, 2 GB of memory. A complete investigation took about 15 seconds.
- The real Fargate image ran a decoy, was attacked, and reported through its log.
- The templates pass `cfn-lint` and their own tests. Cognito is tested with signed tokens, including wrong ones.

Only a deployment can show that the account's permissions and quotas allow all of it.

## Deploying, after the owner has approved the cost

1. Sign in with `aws login`, and make sure Docker is running.
2. Once per account: `npx --prefix infrastructure cdk bootstrap` creates CDK's own bucket and image repository.
3. Pipeline and decoys, from the `infrastructure` folder. `visitors` is the address range that may reach decoys:

   `npx cdk deploy "**" -c visitors=YOUR.IP.ADDRESS/32`

4. Copy the printed values into `.env` (the description of each output is the setting's name) and restart the platform. **Settings** then shows each service as connected.
5. To host the dashboard as well, add `-c site=true`.

Other options are listed at the top of `infrastructure/bin/app.ts`.

## Removing it

`npx cdk destroy "**"` with the same `-c` options. The KMS key is deleted after a seven-day waiting period that AWS requires.
