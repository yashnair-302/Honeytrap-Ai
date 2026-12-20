# Setup

## On your computer

1. Install Node.js 24 and Python 3.12 or newer. Docker Desktop is optional.
2. In the project folder, run `npm run setup`. It installs the JavaScript packages, creates `.venv` with the Python packages and scanners, and builds both websites.
3. Run `npm start` and open http://localhost:5000.

The person at the computer can sign in without a password. That shortcut never works from another computer or through a proxy. Add accounts for other people in **Settings**; "View only" accounts can look but not act.

## Settings

Copy `.env.example` to `.env`. Every value is optional, and with none set nothing leaves the computer and nothing costs money. The most useful ones:

| Setting | Effect |
|---|---|
| `TWIN_RUNTIME` | `auto` uses Docker when it runs, `process` always uses restricted Node.js processes |
| `DATABASE_URL` | Empty for SQLite in `.honeytrap`, or a PostgreSQL address |
| `AI_PROVIDER`, `BEDROCK_MODEL_ID`, `BEDROCK_REGION` | Switch on Amazon Bedrock. **Billed by AWS.** `BEDROCK_MAX_QUESTIONS` caps the number of questions |
| `GITHUB_APP_CLIENT_ID` | Enables **Sign in to GitHub** |
| `DEMO_STAGE_DELAY_MS` | Pause between steps, so a live demo is easy to follow |

AWS credentials are never read from `.env`. They come from `aws login`, SSO or a server role.

## GitHub

Public repositories can be analysed without signing in. For private repositories and pull requests:

1. On GitHub, open **Settings**, then **Developer settings**, then **GitHub Apps**, then **New GitHub App**.
2. Give it a name and any homepage address. Under **Identifying and authorizing users**, tick **Enable Device Flow**. Untick **Webhook: Active**.
3. Under **Repository permissions**, set **Contents** to *Read and write* and **Pull requests** to *Read and write*. Leave everything else at *No access*.
4. Create it, then install it on only the repositories you want analysed.
5. Copy the app's **Client ID** into `GITHUB_APP_CLIENT_ID` in `.env` and restart. No client secret is needed.

Then use **Settings, Sign in to GitHub**. You approve the sign-in on github.com; the token is encrypted on the server and never sent to the browser.

When you connect a repository, you confirm that you may analyse it. If the application is in a subfolder, enter that folder. To let the Auditor reproduce a weakness in an isolated copy, add a `honeytrap.json` like the one in `honeyshop/`: the entry file, the test file, the sign-in endpoint and two **test** accounts.

## Commands

| Command | What it does |
|---|---|
| `npm start` | Starts the platform |
| `npm run demo` | Runs the complete demo in the terminal |
| `npm test` | Runs all 303 tests |
| `npm run aws:costs` | Prices the AWS setup from the official price list |
| `npm run aws:templates` | Generates the CloudFormation templates without deploying |
| `npm run knowledge` | Downloads the official documents again and rebuilds the library snapshot |
| `npm run setup:tools` | Installs or repairs Semgrep, Bandit and pip-audit |
| `docker compose up --build` | Runs the platform with PostgreSQL in containers |

## When something is wrong

| What you see | What to do |
|---|---|
| "The sample website's pages have not been built" | Run `npm run build` |
| "Port … is already in use" | Close the program using it, or change the ports in `.env` |
| Settings shows **Container runtime: Partly available** | Docker Desktop is not running. Decoys still work, as restricted processes |
| A run shows **Interrupted** | Press **Resume** on the application's page |
| A scanner shows **Not installed** | Run `npm run setup:tools` |
