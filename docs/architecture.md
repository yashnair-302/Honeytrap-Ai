# Architecture

```
  Browser ── HTTPS/WebSocket ──► Python platform (FastAPI)            Node.js engine (worker process)
  React dashboard                  ├─ Orchestrator + 7 agents ── JSON lines ──► source analysis (Babel AST)
                                   ├─ Sources: sample │ GitHub              ├─ twin generator + validation
                                   ├─ Knowledge library (BM25)              ├─ sandbox / Docker runtime
                                   ├─ Scanners: Semgrep, ESLint, Bandit…   ├─ audit facts, patching
                                   └─ SQLAlchemy: SQLite or PostgreSQL      └─ isolated before/after tests
                                                                                  │
                     visitor ──► decoy container (own internal network) ◄── gate container (only way in)
```

## Folders

| Folder | Contents |
|---|---|
| `backend/` | FastAPI application, database models, sign-in, sources (sample and GitHub), knowledge library, scanners |
| `agents/` | The eight agents, one folder each, sharing `base.py` (recorded runs, tool limits) and `messages.py` (every structured message) |
| `engine/` | JavaScript and TypeScript analysis, twin generation, the sandbox, audit facts, patching and isolated tests, reached only through `worker.js` |
| `honeyshop/` | The sample website. It is never modified |
| `frontend/` | The dashboard: Next.js, React, Tailwind, Recharts, React Flow, Monaco and Motion, in plain `.js` |
| `knowledge-base/` | Weakness patterns and the snapshot of 51 official documents |
| `cloud/` | The AWS side: Step Functions stages, event collection, Fargate decoys, Knowledge Base, secrets |
| `infrastructure/` | CDK stacks in TypeScript, the state machine, the decoy image, the password gateway and the cost calculator (nothing deployed) |
| `tests/` | Engine tests (Node) and platform tests (pytest); dashboard tests live in `frontend/tests` |

## Why it is split this way

Analysing JavaScript applications needs a JavaScript parser, and running their copies needs Node's permission model, so that work stays in Node. Everything that decides (the agents, the orchestrator, sign-in, storage) is Python. The two talk over the engine's standard input and output: there is no port to protect, and the engine receives no secrets.

## Agents and messages

Each agent is a class with its instructions, the names of the tools it may use, and the message types it receives and returns. `Run.use()` refuses any other tool and records every call, its outcome and its duration. Agents never call each other: the orchestrator passes messages, and `states.py` decides which workflow step may follow which.

| Agent | Tools |
|---|---|
| Digital Twin Generator | source.analyze, twin.generate, twin.validate |
| Detective | none |
| Threat Intelligence | knowledge.search, knowledge.refresh |
| Auditor | audit.inspect, scan.source |
| Remediation | patch.context, patch.create |
| Verification | patch.test, scan.source |
| Evolution | none |
| Orchestrator | twin.start/stop/health/remove/attack, sample.start/stop, github.open_pull_request, zap.scan, workspaces.remove |

Privileged actions (starting containers, writing to GitHub) belong to the orchestrator alone.

## Language model

With `AI_PROVIDER=bedrock`, every agent may ask a Bedrock model through Strands Agents. Each question has a fixed answer shape, at most three turns, and a total cap. Threat Intelligence also offers the model one tool, a search of the security library, which goes through the same permission check and record as the agent's own calls. An administrator can set any agent to built-in rules in Settings.

Every outcome still comes from rules and tests. The audit verdict, the verification status and the workflow's moves are fixed before a model is asked to put them into words, and the engine rejects any proposed function that reaches beyond its own body or uses imports, processes, the network or the file system.

## How the Auditor decides

Each weakness is one module in `engine/src/weaknesses/` with the same parts: read the code, attack an isolated copy, write the smallest change, and leave a regression test.

| Weakness | Reading asks | The attack proves it when |
|---|---|---|
| IDOR, reading | Can someone who is not the owner reach the place where the record is returned? (`source-analyzer/ownership.js` follows every branch) | the answer contains data only the owner receives |
| IDOR, changing | The same, at the place where the record is changed | the owner sees something else afterwards, whatever the status said |
| SQL injection | Is something from the visitor part of the statement's text? (`dynamic-sql.js`) | a condition that is always true and one that never is give different answers |
| Missing role | Can an account without the role reach a successful answer? | a customer receives what an administrator receives |
| Path traversal | Does a name from the visitor decide the folder? (`files.js`) | the text of a harmless file outside the folder comes back |

Neither a status nor a repeated identifier counts as proof.

| The attack | The code | Verdict |
|---|---|---|
| returns the owner's data | anything | Confirmed |
| is refused | shows the rule that refuses it | Not confirmed |
| is refused | shows no such rule, or could not be followed | Inconclusive: a person looks |
| could not run, or the route could not be read | anything | Inconclusive |

After a confirmed finding, every other endpoint that serves or changes a personal record is checked for the same mistake. Reading is also tried on the isolated copy; changing records is reported from the code alone.

## Choosing a repair

There is no fixed patch per kind of weakness. `engine/src/repair/index.js` plans each repair:

1. **What the attack showed.** What the visitor's input reached (a record, an SQL statement, a file, an administrative function) gives the rule that was missing. The decoy adds what the attacker did: signed in or not, how many strangers' records they walked through, which spellings they tried.
2. **Every repair that could restore that rule** writes its change: reusing a check that similar routes already have (found by comparing routes), a guard in the handler at different places, passing values separately, an allowed list of names, keeping only the file name, or refusing paths that resolve outside the folder.
3. **Ranking**, with the reasons shown on the Remediation page and in the pull request: +2 for following the project's own habit, +1 if ordinary visitors get the same answers, -0.05 per changed line, the attack's own fit (for example, a check after the lookup is ruled out when the attack changed data), and what passed before: 5 × (passed + 1) / (tried + 2) − 2.5 from every earlier verification.
4. Each option is written into its own copy and read again until one removes the weakness without touching any other endpoint. That one goes to the Verification agent. If it fails, the next option goes in, up to four attempts.

A language model, when there is one, gets the same rule and options and may write its own replacement, which is tested like the others. When no repair is safe, a person gets the finding with every option and why it could not be used.

`tests/backend/difficult.py` holds 95 versions of the shop, written in different styles, each with its right answer.

## Decoys for applications the code reader cannot copy

A written decoy needs a blueprint: routes, pages, models, a sign-in. Most real applications do not give one up, so there is a second kind.

`source-analyzer/stack.js` works out what a project is built with and how to start it, from files every project has: package manifests, a Dockerfile, start scripts. If the application can be started, `twin-generator/live.js` makes a **live decoy**: a copy of the source with its dependencies, databases, environment files and keys left out, built from its own Dockerfile (or one written for it) and run on a private Docker network with no route to the internet or to this computer. A key the project needs in order to start is replaced by a newly generated one, never the real file, which is never downloaded.

In front of it sits `twin-generator/templates/monitor.js`, which carries every request through and reports what it sees. What it decides lives apart, in `templates/brain.js`, so it can be tested without a container: `tests/engine/decoy-brain.test.js` feeds it the shapes real applications answer with.

The monitor is told nothing about the technology. It learns:

| What | How |
|---|---|
| The addresses | The home page, the scripts it loads, and any OpenAPI or Swagger file. Addresses built in pieces, as `${host}/rest/basket/` + id, are found as well |
| Which part is an identifier | A segment that looks like one, or a known address template |
| Who a visitor is | The request that answers with a token, and the token itself when it carries the account |
| Which record belongs to whom | Two bait accounts made through the application's own registration, what their own answers contain, and any answer that names an owner such as `UserId` |

### What the application did, not what the attack looked like

Matching the shape of a payload only finds attacks somebody has already thought of. An attacker writes the same attack a different way and the pattern misses it. So the decoy also watches what the application *did* with what it was sent, which no amount of creativity gets around:

| Sign | What it means |
|---|---|
| Markup a visitor sent came back in a page verbatim | The application did not escape it. Any way of writing the attack has to pass through this |
| A database or interpreter answered in its own words | The visitor's text reached it, however it was spelled |
| The answer is far wider than this address usually gives | The value widened the query behind it |
| The visitor was sent on to a host the visitor chose | The application trusted an address from outside |
| The application failed on something the visitor sent | The input reached somewhere it was not handled |
| A record of another account was changed, and it worked | Nothing checked who owns it |

The shape of a known attack is still one sign, but only one. A sign here is about an outcome, so a weakness nobody has a name for is reported in the same way as a known one, described by what happened rather than by a label. `tests/engine/decoy-brain.test.js` checks each of these with attacks written in ways this project has no pattern for.

A decoy that learned nothing would be worse than none at all, because a customer would trust it. So each rule reports whether it can fire and why not, validation shows that, and an identifier that is not the visitor's own at an address known to carry accounts' records is reported even when the owner is unknown. Silence is never the answer.

## Customers and attackers

`agents/detective/visitors.py` looks at everything one visitor did and adds up 20 signs, such as attack input, several records of other people, or ordinary use at a human pace. The total gives a probability and one of three answers: customer, attacker, or not clear yet. After a deliberate act, good behaviour no longer counts in a visitor's favour.

When an administrator says who a visitor really was, the points of the signs are worked out again from all such answers (logistic regression with the starting points as its prior). Every point has fixed limits, so wrong answers cannot teach the agents that an attack is harmless. Taking an answer back undoes what was learned from it.

| Agent | What it does with the judgement |
|---|---|
| Detective | Adds it to the hypothesis. A customer's wrong turn gets low severity, a planned attack high |
| Orchestrator | Keeps it for every visitor, learns from answers, and sends the points along to AWS |
| Evolution | Leaves customers out when it measures which bait works |
| Auditor, Remediation, Verification | Nothing, on purpose: a weakness is as real when a customer stumbles over it |

## Knowledge retrieval

`backend/knowledge.py` follows source discovery, fetch, extract, clean, chunk, metadata, storage and retrieval. Only catalogue addresses on six official hosts are fetched. Passages carry their organisation, title, version, publication date where the publisher gives one, licence, CWE and OWASP tags, retrieval date and content hash. Search is BM25 with a CWE boost. With `BEDROCK_EMBEDDING_MODEL_ID`, Titan embeddings join the ranking; with `KNOWLEDGE_BASE_ID`, a Bedrock Knowledge Base answers instead and the local library stands behind it. A snapshot ships with the project, so the library works offline. Documents older than `KNOWLEDGE_REFRESH_DAYS` are fetched again automatically; on AWS, an EventBridge schedule does this.

## Recovery

Work that a restart cut short is marked *interrupted* and can be resumed. A build continues from its last finished stage. An investigation is repeated from the original event in a new workflow, because its evidence has to come from one uninterrupted run.

## Live updates

Every change publishes a message on an in-process bus. The dashboard keeps one WebSocket open and reloads only the sections on screen, one request at a time per section.

## On AWS

`cloud/` lets the same agents run in Step Functions and Lambda, and decoys on Fargate. See [aws.md](aws.md).

## What differs from the original specification, and why

| Specification | This version | Reason |
|---|---|---|
| TypeScript for the frontend | Next.js in plain `.js` files; TypeScript only for the AWS setup code | Plain JavaScript was asked for |
| Next.js pages | One statically exported page with client-side routes, served by the Python platform | Its records exist only at run time, and a second server would add cost |
| PostgreSQL | Supported and tested with Docker Compose; SQLite is the default | No database to install, and no RDS cost |
| TypeScript Compiler API, Tree-sitter | Babel's parser for JavaScript and TypeScript, Python's `ast` for Python | One parser covers both JavaScript languages |
| Fargate with no outgoing network | HTTPS is open to the task, and closed to the decoy process inside it | Fargate needs it to fetch the image and write logs; private endpoints would cost more than everything else |
