# Demo guide (about 3 minutes)

Before you start: run `npm start`, open http://localhost:5000 and choose **Continue on this computer**. If an earlier run is still on screen, open the HoneyShop application and press **Reset demo**.

## 1. The application (20 seconds)

On the overview, press **Launch Demo Sample Website**. Point out the two synthetic accounts. Press **Open HoneyShop**, sign in as `alice@honeyshop.demo` with `Demo123!`, then change the address to `/orders/order_202`. Alice can see Bob's order. This is the flaw, and it is in the real source, `honeyshop/routes/orders.js`.

## 2. Understand and build (40 seconds)

Back in HONEYTRAP AI, press **Analyse source**. Open the blueprint's **API** tab: every endpoint, its handler and file, and the rule it should follow ("Only the account in orders.user_id may access the Order").

Press **Generate twin**, **Validate** and **Deploy**. Open **Digital twins**: the original and the decoy side by side, the eight validation checks, and the isolation probe ("Reaching the internet, even without the in-process guard: blocked").

## 3. The attack (20 seconds)

Press **Attack the decoy** (or **Honeypot monitoring, Open another account's order**). In **Honeypot monitoring** the request appears at once, flagged as suspicious resource access.

## 4. The investigation (60 seconds)

Open the investigation from the overview or from **Vulnerabilities**. Walk down the page:

- **What the Detective saw:** a hypothesis with 90% confidence, explicitly not proof.
- **What published guidance says:** the OWASP IDOR cheat sheet, CWE-639 and real CVEs, quoted from the local library.
- **What the Auditor found:** the handler, the missing ownership check, and the attack repeated on an isolated copy of the *original* code.

## 5. The fix and its proof (40 seconds)

Open **Remediation**: the side-by-side diff (three added lines), **How the repair was chosen** (the rule the attack broke, every repair the agent weighed and why it picked this one), and the new regression test. Open **Verification**: the attack works before the patch and fails after it, legitimate access still works, and 21 of 21 tests pass. Return to **Remediation** and press **Approve patch**. Nothing is merged or deployed automatically.

## Four more weaknesses (40 seconds)

In **Honeypot monitoring**, press **Change another account's order**, **Inject SQL into the search**, **Open the customer report** and **Read a file outside its folder**. Each one ends in its own confirmed finding and tested patch under **Remediation**, a few seconds later. Point out that the repairs differ: the order change gets a check before anything is written, the report reuses the project's own `requireRole('admin')`, the file read keeps only the file name. Nobody wrote these per attack; the agent chose them from what each attack did.

## Customer or attacker (20 seconds)

Press **Shop like a customer** first. The **Visitors** panel shows one visitor judged a customer and one judged an attacker, with the reasons. Press **Customer** or **Attacker** to correct a judgement; the panel says what the agents learned from it.

## Extras, if there is time

- **Honeypot monitoring, Open another account's profile:** the decoy allows it, but the audit finds that the original already blocks it, and the outcome is **Not confirmed**. The system tells a signal from a vulnerability.
- **AI agents:** the map of the eight agents, each one's run history, and its allowed tools.
- **OWASP ZAP**, on the application's page: an active scan of an isolated copy, about half a minute once ZAP is downloaded.
- **Evolution:** measured precision and false positives, and a proposed change of bait for the next decoy.
- **Settings:** every integration labelled with what it really does.

**For the video:** say clearly that the agents ran with built-in rules if Bedrock is not switched on. The dashboard labels this on every agent run.
