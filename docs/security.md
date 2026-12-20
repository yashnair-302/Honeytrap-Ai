# Security

## What is analysed

- Source is analysed only with consent: a `honeytrap.json` with `ownerConsent: true`, or a person ticking "I own this repository or have permission to analyse it". The choice is written to the audit log.
- Downloaded repositories leave out dependencies, builds, links, `.env` files, keys and databases. Paths that would leave the folder are refused, and size and file counts are capped.
- The original source is never written to. Every patch is made and tested in a separate copy.

## Decoys

- Decoys are generated from the blueprint. Their records are synthetic, and validation searches every generated file for the original's people, addresses and credentials, and for common key formats.
- **In Docker**, each decoy runs as a non-root user with a read-only file system, no Linux capabilities, `no-new-privileges`, 160 MB of memory, half a CPU and 64 processes. It sits alone on an internal network with no route out; a gate container that only passes bytes is its single way in, and only from this computer. Validation proves it: a probe inside the container cannot reach the internet or the dashboard, even with the in-process guard switched off.
- **Without Docker**, decoys run under Node's permission model: they can read only their own folder; cannot write, start programs, load add-ons or connect out; use only in-memory databases; and receive none of the parent's environment.
- Events from decoys pass a strict schema. A field the schema does not know rejects the whole event. Paths and client names are redacted, and bodies, cookies and query strings are never reported.

## Tests and copies

Isolated copies and every test suite, including test files that come from a repository, run under the same sandbox. A suite may reach only the one copy it tests. A test checks this with a hostile test file that tries to write a file and reach the internet.

## People and sessions

- The person at the computer may sign in without a password. This never applies to other addresses or to proxied requests.
- Passwords are hashed with scrypt. Sessions are random tokens stored only as hashes, in HttpOnly, SameSite=Strict cookies.
- Requests that change something must come from the same site and from an administrator, and are rate-limited. Unknown host names are refused, against DNS rebinding. Sign-in is limited to 10 attempts in five minutes.
- The dashboard sends a strict Content Security Policy and forbids framing.

## Secrets

- The GitHub token is encrypted at rest (Fernet) and never sent to the browser, written to logs or passed to the engine, the agents or the scanners. A test checks every API answer for it.
- AWS credentials come only from the standard credential chain.
- Logs and stored text pass through a redactor for tokens, keys, private keys and e-mail addresses.

## Agents

- Each agent may use only its listed tools. A refused call fails the run and is recorded.
- Text from source code, web pages and visitors reaches a model only inside `<untrusted>` markers, with instructions to treat it as data. The only tool a model can get is a search of the security library, and its answers are validated against a fixed shape.
- A model cannot change an outcome: the audit verdict follows fixed rules, verification follows test results, and a proposed patch is rejected if it reaches beyond its one function.
- Commands are fixed lists of arguments. Nothing from a model or a repository becomes a shell command.

## Changes leave only with a person

- Pull requests go to a new branch, and only after the patch has passed its tests. The file on GitHub must still match the audited text, or nothing is written.
- Nothing is merged or deployed. Approval in the dashboard records a decision; merging stays with a person.
- Evolution recommendations change only synthetic data and alert thresholds of the next decoy, and only after approval. They cannot add routes, open ports or run code.

## Attack input

The decoy reports only the *kind* of attack input (for example SQL injection or path traversal), never the text. Encoding is undone first, also when it is doubled or partly broken. Password fields are never inspected.

## OWASP ZAP

ZAP runs on request and only against a copy made for that scan: its own container, a network with no way out, a read-only disk and an in-memory database of synthetic records. It never learns the address of a real application.

## On AWS

- Every request to the API must be signed by the account. Storage is private and encrypted with a customer-managed KMS key, and records delete themselves after 30 days.
- Each Lambda function may use only its own parts of the storage. Without a model, no role has any Bedrock permission. No role may do everything, and a decoy's role is explicitly denied everything.
- A decoy receives its files through a link that expires in minutes and a checksum. Its process never sees the link, and its guard refuses every outgoing connection.
- Nobody can reach a decoy until an address range is chosen.
- Secrets live in Secrets Manager, never in a template. Cognito sign-in uses PKCE, a nonce and a state tied to the browser.

## Dependencies

The dashboard's code viewer ships an outdated copy of DOMPurify. The build replaces it with the current package, and `npm audit` reports no known vulnerabilities.
