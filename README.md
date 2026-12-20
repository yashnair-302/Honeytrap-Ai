# HONEYTRAP AI

**Let attackers reveal the weakness. Let AI fix it.**

HONEYTRAP AI builds a **decoy copy** of your web application, lets attackers attack the decoy instead of the real thing, and uses **eight AI agents** to find out whether the real application has the same weakness. When it does, the agents write a fix, test it on the decoy, and ask a person to approve it.

Built for **Winter Hacks 2026** by **Yash Nair** ([yashnair-302](https://github.com/yashnair-302)) and **Prachi** ([prachi-2005](https://github.com/prachi-2005)).

| | |
|---|---|
| **Live website** (open demo, no password) | https://dashboard.3-24-2-120.nip.io |
| **Public decoy** that attackers can reach | https://www.3-24-2-120.nip.io |
| **Demo video** (2 min 36 s) | [demo/honeytrap-ai.mp4](demo/honeytrap-ai.mp4) |

---

## Contents

1. [The problem](#1-the-problem)
2. [Who it is for](#2-who-it-is-for)
3. [The idea in one picture](#3-the-idea-in-one-picture)
4. [How to use the website](#4-how-to-use-the-website)
5. [The eight agents](#5-the-eight-agents)
6. [Architecture](#6-architecture)
7. [One investigation, step by step](#7-one-investigation-step-by-step)
8. [Every page of the dashboard](#8-every-page-of-the-dashboard)
9. [Safety and privacy](#9-safety-and-privacy)
10. [Run it on your own computer](#10-run-it-on-your-own-computer)
11. [Deploy it to AWS](#11-deploy-it-to-aws)
12. [Project layout](#12-project-layout)
13. [Tests](#13-tests)
14. [Honest limits](#14-honest-limits)
15. [Authors](#15-authors)

---

## 1. The problem

- Most companies find out about a security hole **after** an attacker has used it.
- Security scanners produce long lists full of **false alarms**. A small team cannot tell which ones are real or which one to fix first.
- Even when a real attack is seen, someone still has to find the broken line of code, write a fix, and prove the fix doesn't break anything. That takes days.

## 2. Who it is for

**Small teams and startups that have a web application but no security staff.**

They connect their GitHub repository, and HONEYTRAP AI does the rest:

- builds a decoy of their app,
- watches who attacks it,
- proves which weaknesses are real in their actual code,
- writes and tests the fix,
- and leaves the final yes or no to a person on the team.

## 3. The idea in one picture

```mermaid
flowchart LR
    A[Your GitHub repository] -->|1. read the code| B[Decoy copy<br/>fake data, locked down]
    X[Attacker] -->|2. attacks| B
    B -->|3. every request is watched| C[8 AI agents]
    C -->|4. is the real code<br/>also weak?| A
    C -->|5. write fix +<br/>test it on the decoy| D[Tested patch]
    D -->|6. a person approves| E[Pull request<br/>or patch file]
```

**Figure 1.** The attacker never touches the real application. The decoy has fake data and no way out to the internet. What the attacker tries on the decoy tells the agents exactly where to look in the real code.

## 4. How to use the website

The live website is an **open demo**: you don't need an account or a password. Each visitor automatically gets their own private guest session.

1. Open **https://dashboard.3-24-2-120.nip.io**.
2. On **Overview**, choose one of:
   - **Launch Demo Sample Website**: HoneyShop, a small shop we built with five deliberate security mistakes.
   - **Connect GitHub Repository**: any **public** repository, for example `juice-shop/juice-shop` (OWASP Juice Shop).
3. On the application's page, press **Run the agents**. You see eight steps light up: Read, Build decoy, Go live, Detect, Audit, Patch, Verify, Propose.
4. Go to **Honeypot monitoring** and use the **Visitor simulator** to attack the decoy yourself (SQL injection, opening another account's order, and more). You can also visit the public decoy directly in your browser.
5. Watch the **Investigation** start. The agents explain who the visitor is, which line of code is weak, and what the guidance from OWASP and MITRE says.
6. Open **Remediation** to see the fix as a before/after diff, and **Verification** to see the test results on the rebuilt decoy.
7. **Approve** or **Dismiss**. If you signed in with GitHub in **Settings**, approving can open a pull request in **your own** public repository.

![Overview page](docs/images/overview.jpg)

**Figure 2.** The Overview page. The eight numbered steps are the stages every application goes through.

## 5. The eight agents

Each agent has one job, a fixed list of tools it may use, and fixed message types. Agents never call each other directly: the Orchestrator passes messages between them and refuses any step its state table doesn't allow.

| # | Agent | What it does, in simple words |
|---|---|---|
| 1 | **Digital Twin Generator** | Reads the source code (routes, pages, data models, sign-in and ownership rules) and builds a blueprint. Then it builds a decoy from that blueprint, filled with fake records. |
| 2 | **Orchestrator** | The manager. Starts the decoy in a locked-down container, passes work between agents, and is the only one allowed to do risky things (start containers, open pull requests). |
| 3 | **Detective** | Watches every visitor and judges them by everything they did, not one request: customer, attacker, or not clear yet. It names the kind of attack (for example SQL injection) as a hypothesis, never as proof. |
| 4 | **Threat Intelligence** | Looks up official guidance for that kind of attack in a library of 51 documents from OWASP, MITRE ATT&CK, NIST and NVD, and quotes the relevant parts. |
| 5 | **Auditor** | Checks whether the **real** code has the weakness. It reads the code and also repeats the attack on an isolated copy. Finding someone else's data is proof. Then it looks for the same mistake in every other endpoint. |
| 6 | **Remediation** | Writes the smallest fix. It works out which rule the attack broke, weighs every possible repair, picks the best one, and explains why. It can use Google Gemini to write the code, but the engine checks every line. |
| 7 | **Verification** | Rebuilds the decoy with the fix, runs the same attack again, checks that ordinary visitors still get the same answers, then puts the original decoy back. Only these tests decide if a fix passes. |
| 8 | **Evolution** | Learns from attacker behaviour over time (leaving real customers out) and recommends better bait for the decoy. A person approves every change. |

**Important:** the AI model can explain and propose. It can **never** confirm a weakness or approve a fix. Those come only from the tests.

## 6. Architecture

### 6.1 Software parts

```mermaid
flowchart TB
    subgraph Browser
        UI[React dashboard<br/>Next.js, plain JavaScript]
    end

    subgraph Platform["Python platform (FastAPI)"]
        API[REST API + WebSocket<br/>live updates]
        ORC[Orchestrator<br/>state table]
        AG[7 specialist agents]
        KB[Knowledge library<br/>51 official documents]
        DB[(SQLite or PostgreSQL)]
        GH[GitHub source<br/>per-person sign-in]
    end

    subgraph Engine["Node.js engine (worker process)"]
        AN[Code reader<br/>Babel syntax trees]
        TW[Decoy generator<br/>+ validation]
        RP[Repair planner<br/>+ patching]
        SB[Sandbox / Docker runtime<br/>before-and-after tests]
    end

    subgraph Decoys["Decoys (no internet access)"]
        GATE[Gate container<br/>the only way in]
        DEC[Decoy container<br/>fake data]
    end

    LLM[(Google Gemini<br/>Flash-Lite)]

    UI <-->|HTTPS + WebSocket| API
    API --> ORC --> AG
    AG --> KB
    AG -.->|explains, proposes| LLM
    ORC --> DB
    ORC --> GH
    ORC <-->|JSON lines over stdin/stdout| AN
    AN --> TW --> SB
    RP --> SB
    SB --> GATE --> DEC
    ATT[Attacker] --> GATE
```

**Figure 3.** The software parts.

- **Python platform:** makes every decision (agents, orchestrator, sign-in, storage).
- **Node.js engine:** does the work that needs a JavaScript parser (reading code, building decoys, testing patches). The platform talks to it over standard input and output, so the engine has no network port and never receives a secret.
- **Decoys:** each runs in its own container on a private network. A separate gate container is the only way in.

### 6.2 How it runs on AWS

Everything runs in **one AWS region, Sydney (ap-southeast-2)**. It is written as code with the **AWS CDK** (`infrastructure/`), so the whole setup is created with one command and removed with one command.

![AWS architecture](docs/images/aws-architecture.jpg)

**Figure 4.** The card from the demo video: visitors on the left, the EC2 server, the serverless investigation pipeline, and storage and secrets on the right.

#### The big picture

```mermaid
flowchart LR
    ATT[Attackers] -->|HTTPS 443| EIP
    TEAM[Your team / judges] -->|HTTPS 443| EIP

    subgraph SITE["Site stack"]
        EIP[Elastic IP<br/>fixed address] --> EC2
        subgraph EC2["Amazon EC2 t3.small, Amazon Linux 2023"]
            CADDY[HTTPS container<br/>Caddy, free certificates]
            GW[Gateway container<br/>routes each name,<br/>open demo or password]
            PLAT[Platform container<br/>dashboard + 8 agents]
            DOCK[Decoy containers<br/>private network, no way out]
            CADDY --> GW --> PLAT
            GW --> DOCK
            PLAT -->|starts / stops| DOCK
        end
    end

    subgraph PIPE["Pipeline stack (serverless)"]
        EB[Amazon EventBridge<br/>event bus]
        SF[AWS Step Functions<br/>investigation workflow]
        LS[AWS Lambda: Stages<br/>detect, research, audit,<br/>patch, verify]
        LI[AWS Lambda: Ingest<br/>decoy events]
        LR[AWS Lambda: Refresh<br/>security documents, weekly]
        DDB[(Amazon DynamoDB<br/>run state)]
        S3[(Amazon S3<br/>evidence, patches,<br/>sources, certificates)]
        KMS[AWS KMS<br/>one encryption key]
    end

    SSM[AWS Systems Manager<br/>Parameter Store:<br/>Gemini key, encrypted]
    SM[AWS Secrets Manager<br/>master key]
    ECR[Amazon ECR<br/>container image]
    CW[Amazon CloudWatch<br/>logs, alarm, dashboard]
    GEM[(Google Gemini<br/>Flash-Lite)]

    PLAT -->|1. InvestigationRequested| EB
    EB -->|2. starts| SF
    SF -->|3. one call per stage| LS
    LS --> DDB
    LS --> S3
    PLAT --> DDB
    PLAT --> S3
    LS -.->|explanations| GEM
    PLAT -.->|explanations| GEM
    LS --> SSM
    PLAT --> SSM
    PLAT --> SM
    EC2 -->|pulls image| ECR
    PLAT --> CW
    DDB -.-> KMS
    S3 -.-> KMS
```

**Figure 5.** All the AWS parts and how they talk to each other.

#### The AWS services and what each one does

| AWS service | What it does in HONEYTRAP AI, in simple words |
|---|---|
| **Amazon EC2** (t3.small) | The one server. It runs the dashboard, the 8 agents and the decoys as Docker containers. It is replaced on every deployment and set never to bill for extra CPU. |
| **Elastic IP** | A fixed public address (3.24.2.120), so the website names never change. |
| **nip.io** (free name service, not AWS) | Turns the address into names such as `dashboard.3-24-2-120.nip.io`, so we didn't have to buy a domain. |
| **Amazon VPC + security group** | The server's private network. Only ports 443 (HTTPS) and 80 (needed for certificates) are open. There is no NAT gateway to pay for. |
| **Amazon ECR** | Stores the container image of the platform. The server downloads it when it starts. |
| **Amazon EventBridge** | The doorbell. When the Detective finds a suspicious visitor, the platform sends an `InvestigationRequested` event, and a rule starts the workflow. A second rule keeps a log of suspicious visits, and a weekly schedule refreshes the security documents. |
| **AWS Step Functions** | The manager of each investigation. It runs the stages in a fixed order and stops anything from skipping ahead (Figure 7). |
| **AWS Lambda** | Three functions in one container image: **Stages** (does the work of each stage), **Ingest** (receives events from decoys) and **Refresh** (downloads the OWASP, MITRE, NIST and NVD documents again every week). |
| **Amazon DynamoDB** | Remembers where each investigation is and what each agent said. Pay per use; old records expire on their own. |
| **Amazon S3** | Keeps the evidence, source copies, patches and reports, and the HTTPS certificates. Fully private; files are deleted after 7 to 30 days. |
| **AWS KMS** | One customer-managed encryption key, rotated automatically. It encrypts DynamoDB, S3, the logs and the secrets. |
| **AWS Systems Manager Parameter Store** | Holds the **Gemini API key** as an encrypted SecureString. Only the server and the Stages function may read that one parameter. |
| **AWS Secrets Manager** | Holds a random master key, from which the server derives its other keys (for example the key that encrypts stored GitHub tokens). |
| **Amazon CloudWatch** | Logs from the server and every function, an alarm when an investigation fails, and a dashboard with time per stage. |
| **Amazon API Gateway** | A signed-only door (`POST /events`) for a copy of the platform running elsewhere, such as on a laptop, to send its events to AWS. |
| **AWS Budgets** | Emails a warning at 50% and 90% of a $10 monthly budget. |
| **IAM roles** | Each part gets only the permissions it needs. For example, Ingest can only write, and Stages can read source copies but not certificates. |

#### What happens inside the server

The server runs **three containers** plus the decoys:

1. **HTTPS (Caddy):** gets free HTTPS certificates automatically for every name and passes requests on.
2. **Gateway** (`infrastructure/gateway.js`): decides which site each name goes to: `dashboard.`, `shop.` or `www.` (the public decoy). In the open demo it lets everyone in. It adds a secret header so the inner sites only accept requests that came through it.
3. **Platform:** the dashboard, the API, the 8 agents and the engine. It also starts and stops decoys through Docker.
4. **Decoys:** each in its own Docker container on a private network with **no way out to the internet**.

All containers drop every Linux privilege they don't need (`--cap-drop ALL`, `no-new-privileges`).

#### One attack, through AWS

```mermaid
sequenceDiagram
    autonumber
    actor A as Attacker
    participant D as Decoy (EC2, Docker)
    participant P as Platform (EC2)
    participant EB as EventBridge
    participant SF as Step Functions
    participant L as Lambda (Stages)
    participant DB as DynamoDB + S3
    actor H as Person

    A->>D: SQL injection on the public decoy
    D->>P: request recorded
    P->>P: Detective: "attacker, SQL injection"
    P->>DB: save evidence and source copy
    P->>EB: InvestigationRequested
    EB->>SF: start the workflow
    SF->>L: Detect
    SF->>L: Research threats
    SF->>L: Audit source
    SF->>L: Write patch
    SF->>L: Verify patch
    L->>DB: each stage saves its result
    SF->>P: wait for a person (task token)
    P->>H: shown in Remediation and Verification
    H->>P: Approve
    P->>SF: decision sent back
    SF-->>DB: investigation closed: Approved
```

**Figure 6.** The path of one attack through AWS.

- The platform on EC2 catches the attack and starts the investigation through EventBridge.
- Step Functions calls the Lambda function once per stage.
- Each stage reads and writes DynamoDB and S3.
- At the end, Step Functions **waits for a person** (for up to 14 days) using a task token. The platform sends back the decision when someone presses Approve or Dismiss.

#### The investigation workflow in Step Functions

```mermaid
flowchart TD
    B[Begin] --> D[Detect]
    D --> W{Worth an audit?}
    W -->|no| N[No change needed]
    W -->|yes| R[Research threats]
    R --> AU[Audit source]
    AU --> C{Weakness confirmed?}
    C -->|no| N
    C -->|yes| WP[Write patch]
    WP --> P{Is there a patch?}
    P -->|no| PN[Person needed]
    P -->|yes| V[Verify patch]
    V --> OK{Did it pass?}
    OK -->|failed, try next repair| WP
    OK -->|no repair left| PN
    OK -->|passed| WA[Wait for a person<br/>up to 14 days]
    WA --> Q{Decision}
    Q --> AP[Approved]
    Q --> RJ[Rejected]
```

**Figure 7.** The real state machine (`infrastructure/state-machine.asl.json`).

- Every box is a separate Lambda call with its own time limit (2 to 5 minutes).
- Nothing goes forward without a confirmed weakness, passing tests and a person's decision.
- Any error goes to a "record failure" step, and a CloudWatch alarm fires.

#### Why this design

- **Cheap when idle:** the pipeline is serverless. EventBridge, Step Functions, Lambda and DynamoDB cost nothing until an attack starts an investigation. Only the one small server runs all the time.
- **Safe:** decoys have no way out, the data is encrypted with our own KMS key, S3 is private, and every role has the smallest permissions.
- **Simple to tear down:** every resource is set to be deleted with its stack, so `cdk destroy` leaves nothing behind.

#### The three stacks

| Stack | What it creates |
|---|---|
| **Site** | VPC, security group, Elastic IP, the EC2 server, its IAM role, Secrets Manager master key, the server's log group, and the container image in ECR |
| **Pipeline** | KMS key, DynamoDB table, S3 bucket, EventBridge bus and rules, Step Functions workflow, three Lambda functions, API Gateway, CloudWatch alarm and dashboard, budget, and a CodeBuild project for tests |
| **Decoys** | A separate network and an ECS Fargate cluster for decoys, with a task that has **no AWS permissions at all**. Optional, off in the live demo: the decoys run on the EC2 server instead. |

Two optional stacks exist in the code but are **not deployed**: an Amazon Bedrock Knowledge Base, and CloudFront with AWS WAF.

### 6.3 Two kinds of decoy

```mermaid
flowchart TD
    R[Repository] --> Q{Can the code reader<br/>understand it?}
    Q -->|Express + React| W[Written decoy<br/>new code generated from the blueprint,<br/>fake pages, APIs and records,<br/>no original code inside]
    Q -->|Any other stack| L[Live decoy<br/>the app itself, built from its own Dockerfile,<br/>no real data or keys copied,<br/>learns the app from its traffic]
    W --> M[Monitored behind the gate]
    L --> M
```

**Figure 8.** Any stack can be protected.

- **Written decoy:** for apps the code reader understands (Express + React). New code is generated from the blueprint.
- **Live decoy:** for any other stack. The app itself runs in isolation, and the decoy learns from its traffic which request signs in and which records belong to whom.

OWASP Juice Shop (Angular + Sequelize) runs as a live decoy on the AWS server.

## 7. One investigation, step by step

```mermaid
sequenceDiagram
    autonumber
    actor Attacker
    participant Decoy
    participant Detective
    participant Orchestrator
    participant ThreatIntel as Threat Intelligence
    participant Auditor
    participant Remediation
    participant Verification
    actor Person

    Attacker->>Decoy: GET /rest/products/search?q=')) OR 1=1--
    Decoy->>Detective: every request is recorded
    Detective->>Orchestrator: "Attacker, SQL injection (hypothesis)"
    Orchestrator->>ThreatIntel: what does the guidance say?
    ThreatIntel-->>Orchestrator: OWASP A05:2025, CWE-89, MITRE T1190
    Orchestrator->>Auditor: is the real code weak?
    Auditor-->>Orchestrator: Confirmed: routes/search.ts line 23<br/>(attack repeated on an isolated copy)
    Orchestrator->>Remediation: write the smallest fix
    Remediation-->>Orchestrator: parameterised query + reasons
    Orchestrator->>Verification: test it
    Verification->>Decoy: rebuild with the fix, attack again,<br/>replay ordinary visitors, restore
    Verification-->>Orchestrator: 7 of 7 checks passed
    Orchestrator->>Person: approve or dismiss?
    Person-->>Orchestrator: Approve
    Orchestrator-->>Person: patch + report, or a GitHub pull request
```

**Figure 9.** A real run on the live site with OWASP Juice Shop. The SQL injection was traced to `routes/search.ts` line 23. The fix passed 7 of 7 checks on the rebuilt decoy and waited for a person's approval.

Each investigation moves through a fixed set of states. The Orchestrator refuses any move that isn't in its table:

```mermaid
stateDiagram-v2
    [*] --> Detected
    Detected --> Researched
    Researched --> Audited
    Audited --> NeedsHuman: not provable automatically
    Audited --> Patched: weakness confirmed
    Audited --> Closed: not weak
    Patched --> Verified: all tests pass
    Patched --> NeedsHuman: no safe fix
    Verified --> AwaitingApproval
    AwaitingApproval --> Approved
    AwaitingApproval --> Dismissed
    Approved --> [*]
    Dismissed --> [*]
    NeedsHuman --> [*]
    Closed --> [*]
```

**Figure 10.** Investigation states (simplified).

## 8. Every page of the dashboard

| Page | What you can do there |
|---|---|
| **Overview** | Counters for everything (decoys, attacks, investigations, patches), charts of requests and attack types, and the two buttons to start. |
| **Applications** | Connect a GitHub repository or launch the sample shop. Each application has **Run the agents**, its blueprint and its run history. |
| **Digital twins** | Every decoy: whether it is live, its address, its validation checks, and stop/start. |
| **Honeypot monitoring** | Live requests to the decoys, each visitor's verdict and the reason, plus the **Visitor simulator** with ready-made attacks. |
| **AI agents** | Each agent's job, its tools and its latest runs, with what it was given and what it answered. |
| **Threat intelligence** | The guidance found for each attack (OWASP, MITRE ATT&CK, NIST, NVD). |
| **Vulnerabilities** | Every weakness confirmed in the real code, with severity and confidence. |
| **Code audit** | The exact file and line, the code behind it, and the result of the attack on an isolated copy. |
| **Remediation** | The fix as a before/after diff, every repair that was considered and why one was chosen. **Approve**, **Dismiss**, download the patch and report, or open a pull request. |
| **Verification** | Every check run before and after the fix, and the execution log. |
| **Evolution** | How attackers behaved, detection precision, false positives, and bait recommendations to approve or dismiss. |
| **Settings** | **Sign in to GitHub** (your own account, only you can see or use it) and the **Administrator sign-in** link. |

<table>
<tr>
<td><img src="docs/images/application.jpg" alt="Application page"><br><b>Figure 11.</b> Run the agents on Juice Shop.</td>
<td><img src="docs/images/decoy.jpg" alt="Juice Shop decoy"><br><b>Figure 12.</b> The live Juice Shop decoy.</td>
</tr>
<tr>
<td><img src="docs/images/monitoring.jpg" alt="Honeypot monitoring"><br><b>Figure 13.</b> Visitor simulator and verdicts.</td>
<td><img src="docs/images/investigation.jpg" alt="Investigation"><br><b>Figure 14.</b> The investigation and its evidence.</td>
</tr>
<tr>
<td><img src="docs/images/remediation.jpg" alt="Remediation"><br><b>Figure 15.</b> How the repair was chosen.</td>
<td><img src="docs/images/verification.jpg" alt="Verification"><br><b>Figure 16.</b> 7 of 7 checks passed.</td>
</tr>
</table>

### Guest and administrator

| | Guest (anyone with the link) | Administrator |
|---|---|---|
| Connect public repositories, run agents, attack decoys, approve fixes | Yes | Yes |
| Sign in with **their own** GitHub account | Yes, private to them | Yes |
| See integrations (AI model, AWS services), manage users and agent settings | No | Yes |
| Private repositories | No (open demo) | Yes |

Every guest gets a separate session. One person's GitHub sign-in is stored under their own name and is never visible to or usable by anyone else.

## 9. Safety and privacy

- **The decoy holds no real data.** Databases, environment files and keys are never copied. A key the app needs to start is replaced with a newly made one.
- **Decoys cannot reach the internet.** Attackers can get in through the gate, but the decoy can't reach out.
- **A person approves every fix.** Nothing is merged automatically.
- **No secrets in the code.** The Gemini key is in AWS Systems Manager (encrypted). GitHub tokens are encrypted in the database. GitHub sign-in uses the device flow, which needs no client secret.
- **Secrets are blanked out** of logs and of anything sent to the AI model.
- **Rate limits** on guest creation and sign-in.
- Only analyse applications **you own or are allowed to test**.

More in [docs/security.md](docs/security.md).

## 10. Run it on your own computer

You need **Node.js 24** and **Python 3.12+**. Docker Desktop is optional: without it, decoys run as restricted Node.js processes.

```powershell
npm run setup
```

```powershell
npm start
```

Open http://localhost:5000, choose **Continue on this computer**, then **Launch Demo Sample Website** and **Run the complete demo**.

| Address | What it is |
|---|---|
| http://localhost:5000 | The dashboard |
| http://localhost:5100 | HoneyShop, the sample application |
| http://localhost:5200 | The decoy, once it is live |

- Every setting is optional. Copy `.env.example` to `.env` to change them; **never commit `.env`**.
- With no settings, everything runs locally at no cost, and the agents use built-in rules instead of an AI model.
- `npm run demo` runs the whole pipeline in the terminal only.

More in [docs/setup.md](docs/setup.md).

## 11. Deploy it to AWS

The infrastructure is AWS CDK (TypeScript) in `infrastructure/`. You need an AWS account, the AWS CLI signed in, and Docker running.

1. Store your own Gemini API key in AWS Systems Manager Parameter Store as a **SecureString** (the parameter name is in `infrastructure/lib/pipeline-stack.ts`).
2. Deploy the stacks:

```powershell
cd infrastructure; npx cdk deploy --all -c site=true -c openSite=true -c liveDecoys=true -c geminiModelId=gemini-flash-lite-latest
```

Full options and costs are in [docs/aws.md](docs/aws.md) and [docs/aws-costs.md](docs/aws-costs.md).

## 12. Project layout

| Folder | Contents |
|---|---|
| `backend/` | FastAPI application, database models, sign-in, GitHub source, knowledge library, scanners, rule-based auto-fixes |
| `agents/` | The eight agents, one folder each, plus shared message types and the AI model connection |
| `engine/` | Node.js: code reader, decoy generator, repair planner, sandbox and Docker runtime, before/after tests |
| `cloud/` | The AWS side: Step Functions stages, event collection, decoys, archive |
| `infrastructure/` | CDK stacks, the state machine, the HTTPS gateway, the cost calculator |
| `frontend/` | The dashboard (Next.js, React, Tailwind, Recharts, React Flow, Monaco) in plain JavaScript |
| `honeyshop/` | The sample shop with five deliberate mistakes |
| `knowledge-base/` | Weakness patterns and the snapshot of 51 official security documents |
| `tests/` | Engine tests (Node) and platform tests (pytest) |
| `demo/` | The demo video, its script, and the scripts that recorded and assembled it |
| `docs/` | Setup, architecture, security, AWS and cost documents, and the README images |

## 13. Tests

```powershell
npm test
```

There are more than 350 tests in five groups:

- the sample shop,
- the engine (76),
- the Python platform (262),
- the dashboard (driven like a person against the real backend),
- the AWS templates and gateway.

GitHub Actions runs them on every push (no AWS access).

## 14. Honest limits

- **Fixes:** four kinds of weakness are followed all the way from the attack to a tested fix: SQL injection, access to another account's records (IDOR), missing administrator checks, and path traversal. Other attacks (XSS, command injection, password guessing and more) are detected and explained, with guidance, but not automatically fixed. Some of them can be blocked by the decoy's **shield** rules.
- **Code reading:** the code reader understands JavaScript and TypeScript best. For other languages (Python, Java, Go, PHP, Ruby, C# and more) it finds the endpoint by its route, says where to look, and never declares the code safe.
- **Telling customers from attackers is an estimate.** A customer who often opens a relative's orders can look like an attacker until a person says otherwise.
- **Open demo:** only public repositories, and pull requests go only to the signed-in person's own public repositories.
- **Server data:** each new deployment replaces the server, so stored runs start again.

## 15. Authors

- **Yash Nair** ([@yashnair-302](https://github.com/yashnair-302))
- **Prachi** ([@prachi-2005](https://github.com/prachi-2005))

Made for Winter Hacks 2026.
