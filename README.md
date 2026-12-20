# HONEYTRAP AI

**Let attackers reveal the weakness. Let AI fix it.**

HONEYTRAP AI builds a **decoy copy** of your web application, lets attackers attack the decoy instead of the real thing, and uses **eight AI agents** to find out whether the real application has the same weakness. When it does, the agents write a fix, test it on the decoy, and ask a person to approve it.

Built for **Winter Hacks 2026** by **Yash Nair** ([yashnair-302](https://github.com/yashnair-302)) and **Prachi** ([prachi-2005](https://github.com/prachi-2005)).

| | |
|---|---|
| **Live website** (open demo, no password) | https://dashboard.3-24-2-120.nip.io |
| **Public decoy** that attackers can reach | https://www.3-24-2-120.nip.io |
| **Demo video** (2 min 36 s) | [demo/honeytrap-ai-demo-v3.mp4](demo/honeytrap-ai-demo-v3.mp4) |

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

![AWS architecture](docs/images/aws-architecture.jpg)

**Figure 4.** The live deployment in the Sydney region (ap-southeast-2).

```mermaid
flowchart LR
    V[Attackers] -->|HTTPS| EC2
    T[Your team] -->|HTTPS| EC2

    subgraph EC2["Amazon EC2 (t3.small)"]
        GW[Gateway<br/>HTTPS + routing]
        DASH[Dashboard + 8 agents]
        DOCK[Decoys in Docker<br/>private network, no way out]
        GW --> DASH
        GW --> DOCK
    end

    DASH -->|1. new investigation| EB[Amazon EventBridge]
    EB -->|2. starts| SF[AWS Step Functions]
    SF -->|3. each stage| L[AWS Lambda<br/>detect, research, audit,<br/>fix, verify]
    L --> DDB[(Amazon DynamoDB<br/>run state)]
    L --> S3[(Amazon S3<br/>evidence + patches)]
    DASH --> SSM[AWS Systems Manager<br/>Gemini key, encrypted]
    DASH --> CW[Amazon CloudWatch<br/>logs]
```

**Figure 5.** The same deployment as a diagram. It is three CDK stacks:

| Stack | What it creates |
|---|---|
| **Site** | One EC2 server with an Elastic IP. It runs the gateway (HTTPS certificates), the dashboard, the agents and the decoys in Docker. |
| **Pipeline** | The serverless investigation: EventBridge receives an event for each investigation, Step Functions runs the stages in order, and each stage is a Lambda function. DynamoDB keeps the state; S3 keeps the evidence and patches. |
| **Decoys** | The image and settings for decoys (Fargate decoys are an option that is off by default). |

The Gemini API key is stored as an **encrypted SecureString in AWS Systems Manager**. It is never in the code, the repository or the server's environment file.

### 6.3 Two kinds of decoy

```mermaid
flowchart TD
    R[Repository] --> Q{Can the code reader<br/>understand it?}
    Q -->|Express + React| W[Written decoy<br/>new code generated from the blueprint,<br/>fake pages, APIs and records,<br/>no original code inside]
    Q -->|Any other stack| L[Live decoy<br/>the app itself, built from its own Dockerfile,<br/>no real data or keys copied,<br/>learns the app from its traffic]
    W --> M[Monitored behind the gate]
    L --> M
```

**Figure 6.** Any stack can be protected.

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

**Figure 7.** A real run on the live site with OWASP Juice Shop. The SQL injection was traced to `routes/search.ts` line 23. The fix passed 7 of 7 checks on the rebuilt decoy and waited for a person's approval.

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

**Figure 8.** Investigation states (simplified).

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
<td><img src="docs/images/application.jpg" alt="Application page"><br><b>Figure 9.</b> Run the agents on Juice Shop.</td>
<td><img src="docs/images/decoy.jpg" alt="Juice Shop decoy"><br><b>Figure 10.</b> The live Juice Shop decoy.</td>
</tr>
<tr>
<td><img src="docs/images/monitoring.jpg" alt="Honeypot monitoring"><br><b>Figure 11.</b> Visitor simulator and verdicts.</td>
<td><img src="docs/images/investigation.jpg" alt="Investigation"><br><b>Figure 12.</b> The investigation and its evidence.</td>
</tr>
<tr>
<td><img src="docs/images/remediation.jpg" alt="Remediation"><br><b>Figure 13.</b> How the repair was chosen.</td>
<td><img src="docs/images/verification.jpg" alt="Verification"><br><b>Figure 14.</b> 7 of 7 checks passed.</td>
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
