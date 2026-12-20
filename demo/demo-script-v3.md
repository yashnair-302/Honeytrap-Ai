# HONEYTRAP AI: demo script, version 3 (under 3 minutes)

The demo runs on OWASP Juice Shop, connected from GitHub, on the live AWS site.
Each scene gives what is on screen, then what is said.

## 1. The problem
**Screen:** title card, then the Overview page.

Most companies learn about a security hole only after an attacker has used it. Scanners give long lists, full of false alarms, and small teams cannot tell which weakness an attacker would really use, or how to fix it safely.

## 2. Who it is for
**Screen:** the Applications page.

HONEYTRAP AI is for small teams and startups with no security staff. You connect a GitHub repository, and eight AI agents do the rest.

## 3. Building the decoy
**Screen:** connect juice-shop/juice-shop, Run the complete demo, the steps lighting up, the application blueprint.

Here we connect OWASP Juice Shop, a real open-source shop. The Digital Twin Generator reads its code, maps its ninety-nine API routes, and starts the real application as a decoy, filled with fake customers and bait accounts.

## 4. A safe trap
**Screen:** the Digital twins page, then the live decoy shop.

The decoy runs in a locked-down container on AWS. Attackers can come in, and every request is watched, but the decoy has no way out: it cannot reach the internet or our own server.

## 5. The attack
**Screen:** Honeypot monitoring, Run on "Inject SQL into the search", the visitor flagged as an attacker.

Now an attacker tries SQL injection on the search box. The Detective judges each visitor by everything they did, not by one request, and flags this one as an attacker. The Orchestrator then starts an investigation on AWS.

## 6. The investigation
**Screen:** the investigation page: the Detective, published guidance, the code at line 23.

Threat Intelligence pulls the matching OWASP and MITRE guidance. The Auditor goes back to the real source code, replays the attack, and confirms the exact line: line 23 of the search route.

## 7. The fix, tested on the decoy
**Screen:** the patch before and after, then Verification, 7 of 7.

The Remediation agent asks Google Gemini for a fix, so search text reaches the database only as data. Verification then rebuilds the decoy with the fix and attacks it again. The attack fails, normal searches still work: seven of seven checks. Then the original decoy is put back.

## 8. A person decides
**Screen:** Remediation: Approve, Patch file, Report; then Settings: Sign in to GitHub.

Nothing changes on its own. A person approves the fix and downloads the patch and report, or signs in with their own GitHub to send it as a pull request.

## 9. Learning
**Screen:** Vulnerabilities, Code audit, Evolution.

Every finding is kept under Vulnerabilities and Code audit, and the Evolution agent studies how attackers used the decoy and suggests how to make it more convincing.

## 10. Tech stack, architecture and AWS
**Screen:** the tech stack card (demo/recorder/stack.html), then the AWS card.

Under the hood, the dashboard is React and Next.js. The eight agents run in Python, with FastAPI and Strands Agents, and use Google Gemini only to explain and propose. A Node.js engine reads the code, builds the decoys and tests every patch, and each decoy runs in its own Docker container. On AWS, everything is built with the CDK. EC2 hosts the dashboard and the decoys. EventBridge, Step Functions and Lambda run each investigation, serverless, so it costs nothing until an attack. DynamoDB and S3 keep the evidence, encrypted with KMS, and Systems Manager guards the AI key. HONEYTRAP AI: let attackers show you the weak spot, then fix it before it matters.
