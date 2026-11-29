# Sealer

**The autonomous Application Security Engineer for small B2B SaaS teams.**

Sealer is an open-source, autonomous AppSec agent designed to eliminate dependency alert fatigue. It continuously scans your JavaScript/npm codebase for security advisories, investigates whether each advisory is actually reachable in your application code, prioritizes confirmed threats using a deterministic rubric, opens surgical fix pull requests, verifies GitHub Actions CI, and delivers alerts via Discord and email digests.

**Core Invariant:** Sealer **never merges code**. It acts as your junior security engineer: identifying real vulnerabilities, writing fixes, and presenting verifiable evidence for human review.

---

## Table of Contents
- [The Security Funnel](#the-security-funnel)
- [System Architecture](#system-architecture)
- [Getting Started](#getting-started)
  - [Prerequisites](#prerequisites)
  - [Installation & Running](#installation--running)
- [Running the Test Suites](#running-the-test-suites)
- [Evaluator's Guide — How to Verify Everything](#evaluators-guide--how-to-verify-everything)
- [Environment Variables](#environment-variables)
- [Safeguards & Invariants](#safeguards--invariants)
- [Honest Limitations](#honest-limitations)
- [Demo Walkthrough](#demo-walkthrough)

---

## The Security Funnel

Traditional scanners flood developers with hundreds of alerts for installed packages that are never imported or invoked. Sealer solves this with a multi-stage funnel:

```
  Advisories Detected  ──→  Actually Reachable  ──→  PRs Opened  ──→  CI Passing
        (12)                      (2)                    (1)             (1)
```

In our live evaluation environments:
- **Target Repository**: [`Rebira678/Smart-Learning-Habit-Coach`](https://github.com/Rebira678/Smart-Learning-Habit-Coach) (and reference benchmark [`Rebira678/sealer-demo-repo`](https://github.com/Rebira678/sealer-demo-repo)).
- **Real-World Reachability Triage**:
  1. `lodash` (CVE-2021-23337 / GHSA-35jh-r3h4-6jhm) — Priority **P0** (HIGH severity, reachable with high confidence). Command injection via `_.template` options.variable at `server/index.js:18`.
  2. `json5` (CVE-2022-46175 / GHSA-9c47-m6qq-7p4h) — Priority **P0** (HIGH severity, reachable with high confidence). Prototype pollution via `JSON5.parse` at `server/index.js:23`.
- **Unreachable noise eliminated**: Packages and methods that are never called (e.g. `mongoose` internal prototype pollution methods not exposed in user routes) are classified as **Not reachable (P3)**, eliminating alert fatigue.
- **1 automatic patch PR opened & verified** under `auto-act` autonomy mode (`lodash` patch bump 4.17.19 → 4.17.21).
- **1 high-risk major upgrade held** for human approval (`json5` upgrading 1.0.1 → 2.2.2 across a major SemVer boundary).

---

## System Architecture

```mermaid
flowchart TD
    subgraph UI["Web Client (React 18 + Vite + Tailwind)"]
        direction LR
        CC["Command Center"]
        FQ["Findings Queue"]
        FD["Finding Detail"]
        AS["Autonomy Settings"]
        AL["Audit Log"]
    end

    subgraph Daemon["Go Daemon (cmd/sealer)"]
        API["REST API Router (/api/*)"]
        ORCH["Orchestrator Engine"]
        SCAN["Scanner (npm audit + OSV.dev)"]
        PRE["Deterministic Pre-check"]
        AGENT["Gemini Reachability Agent"]
        POLICY["Policy Engine"]
        FSM["Finding State Machine"]
        DB[("SQLite Database")]
        AUDIT["Append-Only Audit Ledger"]
    end

    subgraph External["External Integrations"]
        direction LR
        GH["GitHub API (PRs & CI)"]
        DISC["Discord Webhooks"]
        EMAIL["Resend Email (Weekly Digest)"]
    end

    UI -->|Bearer Token Auth| API
    API --> ORCH
    ORCH --> SCAN
    SCAN --> PRE
    PRE -->|Imported| AGENT
    PRE -->|Unimported| FSM
    AGENT -->|Verdicts| FSM
    FSM --> DB
    FSM --> AUDIT
    ORCH --> POLICY
    POLICY -->|Auto-Act / Approved| GH
    GH -->|Workflow Run Status| ORCH
    ORCH --> DISC
    ORCH --> EMAIL
```

---

## Getting Started

### Prerequisites
- **Go 1.22+**
- **Node.js 18+** and npm
- **SQLite3**
- **GitHub Personal Access Token** with permissions:
  - Repository: `Contents` (Read and write), `Pull requests` (Read and write), `Actions` (Read-only)
- **Google Gemini API Key** (Gemini 2.5/3.5 Flash or Flash-Lite from [Google AI Studio](https://aistudio.google.com))
- *(Optional)* **Discord Webhook URL** for real-time alerts
- *(Optional)* **Resend API Key** for weekly HTML security digests

### Installation & Running (From Zip or Git Clone)

#### 1. Extract Archive (if using Zip)
```bash
unzip sealer.zip -d sealer
cd sealer
```

#### 2. Configure Environment Variables (`.env`)
Sealer reads configuration from a root `.env` file on startup. A template `.env.example` is provided:
```bash
cp .env.example .env
```
Open `.env` in your text editor and fill in the required variables:
- `API_TOKEN`: A secret hex token used to authenticate into the Web UI (generate one quickly with `openssl rand -hex 16` or choose any secure string).
- `GITHUB_TOKEN`: GitHub Personal Access Token (classic or fine-grained) with `Contents: Read and write`, `Pull requests: Read and write`, and `Actions: Read-only`.
- `GITHUB_OWNER`: GitHub username or organization (e.g. `Rebira678`).
- `GITHUB_REPO`: Target repository name (e.g. `Smart-Learning-Habit-Coach`).
- `GEMINI_API_KEY`: API key from [Google AI Studio](https://aistudio.google.com) (supports both `AQ.*` and `AIza*` formats).
- *(Optional)* `DISCORD_WEBHOOK_URL`: Discord channel webhook for instant SecOps alerts.
- *(Optional)* `RESEND_API_KEY`: Resend API key for HTML weekly digests.

> [!NOTE]
> **Automatic Database Provisioning:** You do **not** need to supply or import a `.db` file. Sealer automatically provisions SQLite at `./sealer.db` and runs all schema migrations (tables for scans, findings, repositories, audit events, and LLM calls) on first boot.

#### 3. Install Frontend Dependencies & Build UI
```bash
cd web
npm install
npm run build
cd ..
```
*(This bundles the React + Vite single-page application into `web/dist`, which the Go binary serves directly).*

#### 4. Build and Run the Sealer Daemon
```bash
go build -o sealer ./cmd/sealer
./sealer
```
On boot, Sealer prints:
```text
Sealer starting...
Applying migration 1: initial_schema
Migration 1 applied successfully
...
Database initialized at ./sealer.db
Tracking repository: Rebira678/Smart-Learning-Habit-Coach (id=1, autonomy=observe)
Serving frontend from web/dist
Sealer listening on http://127.0.0.1:8080
```

#### 5. Open Dashboard & Authenticate
Open **`http://localhost:8080`** in your browser. When prompted by the modal, enter your configured `API_TOKEN` to access the Command Center.

*(Development alternative: If modifying frontend code, run `./sealer` in one terminal and `cd web && npm run dev` in another).*

---

## Running the Test Suites

To verify all system components before running live:

```bash
# 1. Run backend tests (DB queries, state machine, Gemini batching, policies, audit logger)
go test -v ./...

# 2. Run frontend tests (Vitest + React Testing Library)
cd web && npm test && cd ..
```

Both test suites run completely offline and verify:
- Deterministic priority assignment (`P0` through `P3`)
- SemVer boundary checks (holding major upgrades)
- Finding state transitions and audit logging
- Dynamic investigation UI states (showing `Investigating N of M...` while scanning, and showing reduction claim only when pending = 0)

---

## Evaluator's Guide — How to Verify Everything

Follow this checklist to evaluate Sealer's end-to-end capabilities:

### Step 1: Open Dashboard & Authenticate
1. Open `http://localhost:8080` in your browser.
2. In the **API Authentication Required** modal, enter the `API_TOKEN` configured in your `.env` file (or click "Continue as Guest" for read-only access).
3. The dashboard loads the **Command Center** showing the target repository, current autonomy level (`Observe`), and the Security Funnel.

### Step 2: Trigger Scan & Verify Live Investigation Status
1. On the **Command Center**, click the **Scan Now** button.
2. While the scan runs:
   - Notice the status callout displays: `Investigating N of M advisories...` with an active spinner.
   - Note that Sealer **does not** claim findings are unreachable until the agent has completed AST investigation.
3. Once the scan completes:
   - The Security Funnel updates: e.g. 12 detected advisories filtered down to 2 reachable.
   - The reduction banner confirms: `10 of 12 advisories are unreachable in your code — Sealer filtered the noise. 2 need attention.`

### Step 3: Inspect Reachability Evidence & Reasoning
1. Click on **Findings** in the sidebar.
2. Notice the filter tabs (`All`, `Needs Approval`, `Reachable`, `PRs Opened`).
3. Notice that packages without reachable call sites (e.g. `mongoose`) are marked `Not reachable`.
4. Click into a reachable finding (e.g. **`lodash`**):
   - **Code Evidence**: Displays the exact file and line (`server/index.js:18`) with the vulnerable call site.
   - **Agent Reasoning**: Explains how untrusted user input reaches the vulnerable method (`_.template`).
   - **Proposed Fix**: Displays the recommended patch version (`4.17.19` → `4.17.21`, patch, low breaking risk).

### Step 4: Verify Autonomy & Autonomous Remediation
1. Click **Autonomy Settings** in the sidebar.
2. Review the 3 tiers:
   - **Observe**: Completely read-only (triage without code changes).
   - **Propose**: Human-in-the-loop (creates proposals, waits for approval before opening PRs).
   - **Auto-act**: Autonomous PRs for verified safe patch-level fixes.
3. Select **Auto-act** and click **Save Changes**.
4. Return to **Command Center** and click **Scan Now**.
5. Switch to GitHub (`https://github.com/Rebira678/Smart-Learning-Habit-Coach/pulls`):
   - Sealer has created a dedicated branch (`sealer/fix-lodash-4.17.21`) and opened a clean Pull Request.
   - The PR description contains full technical context, risk analysis, and call-site exposure.
   - GitHub Actions CI runs automatically and passes green (`All checks have passed`).
6. Return to Sealer:
   - The finding state transitions to **VERIFIED** and the Security Funnel displays **CI Passing: 1**.

### Step 5: Verify Major-Version Protection Safeguard
- Review the `json5` finding in Findings Queue:
  - Upgrading `json5` from `1.0.1` to `2.2.2` crosses a SemVer major boundary.
  - Even in `Auto-act` mode, Sealer refuses to open a PR automatically, placing it in **`PROPOSED`** status so humans retain full control over breaking changes.

### Step 6: Verify Real-Time Alerts & Audit Ledger
- **Discord Alerts**: Check your Discord channel to see structured embeds sent in real-time by `sealer bot` for reachable findings, opened PRs, and passing CI runs.
- **Audit Log**: Click **Audit Log** in the sidebar to review the append-only ledger tracking every scan, AST triage verdict, and policy decision with raw JSON payloads.

---

## Environment Variables

| Variable | Required | Description | Example / Default |
| :--- | :--- | :--- | :--- |
| `API_TOKEN` | Yes | 32-byte hex bearer token for API and UI authentication | `84bf1de264480...` |
| `GITHUB_TOKEN` | Yes | GitHub PAT with repo Contents, Pull Requests, and Actions permissions | `github_pat_...` |
| `GITHUB_OWNER` | Yes | GitHub username or organization | `Rebira678` |
| `GITHUB_REPO` | Yes | Target repository name | `Smart-Learning-Habit-Coach` |
| `GEMINI_API_KEY` | Yes | Google AI Studio key (`AQ.*` or `AIza*`) | `AQ.Ab8RN...` |
| `GEMINI_MODEL` | No | Gemini model identifier | `gemini-3.5-flash-lite` |
| `PORT` | No | HTTP server listen port | `8080` |
| `DATABASE_PATH` | No | SQLite database file location | `./sealer.db` |
| `AGENT_STEP_LIMIT` | No | Maximum tool execution steps per finding investigation | `8` |
| `AGENT_TIMEOUT_SECONDS` | No | Per-call timeout for LLM reachability queries | `120` |
| `SCAN_TIMEOUT_MINUTES` | No | Hard safety timeout for full scans | `15` |
| `SCAN_INTERVAL_HOURS` | No | Periodic rescan cadence (0 = manual only) | `24` |
| `DISCORD_WEBHOOK_URL` | No | Discord webhook URL for real-time SecOps alerts | `https://discord.com/api/webhooks/...` |
| `RESEND_API_KEY` | No | Resend API key for weekly digest emails | `re_...` |
| `RESEND_FROM_EMAIL` | No | Sender email address for digests | `onboarding@resend.dev` |
| `RESEND_TO_EMAIL` | No | Recipient email address for weekly digests | `team@example.com` |

---

## Safeguards & Invariants

Sealer is engineered with defense-in-depth safety guarantees:

1. **Never Merges Code**: Sealer opens branches and creates Pull Requests. It has zero capability or permissions to merge PRs into protected branches.
2. **Major Upgrades Require Approval**: Even in `auto-act` mode, any package update crossing a SemVer major boundary (e.g. `json5` 1.x → 2.x) transitions to `PROPOSED` and requires explicit human approval via the dashboard.
3. **Deterministic Pre-Check**: Before issuing any LLM calls, Sealer performs text/regex-based import and usage analysis. Any installed package not imported in application source is marked `UNREACHABLE (P3)` deterministically.
4. **Advisory Batch Chunking**: Advisories are evaluated in bounded chunks of 6 with 8,192 maximum output tokens, preventing JSON truncation and eliminating unparsed findings.
5. **Strict Grounding & Evidence Validation**: LLM reachability claims require concrete `file`, `line`, and `snippet` evidence. The engine validates each evidence reference against actual repository files before accepting a `REACHABLE` verdict; unverifiable claims automatically transition to `NEEDS_REVIEW`.
6. **Deterministic Priority Rubric**: Priorities are calculated deterministically (`P0` for Critical or High reachable with high confidence; `P3` for unreachable). The model cannot arbitrarily demote severe findings.
7. **Append-Only Audit Logging**: Every scan start, verdict, policy evaluation, PR opening, CI check, and manual approval is persisted in an immutable `audit_events` ledger.
8. **One-Click Revert**: Any opened PR can be closed and its remote branch deleted immediately from the UI or API via `POST /api/findings/:id/revert`.

---

## Honest Limitations

- **Text/Regex-Based Usage Analysis, Not Full Compiler AST**: Sealer performs fast, deterministic text and regular-expression based scanning to verify package imports and inspect function call sites. It does not construct full compiler Abstract Syntax Trees (AST) or perform dynamic taint tracking / runtime execution tracing. Highly dynamic JS patterns (e.g. `eval(userString)` or dynamically computed `require(variable)`) require human verification.
- **Language Scope**: Currently optimized for JavaScript / TypeScript npm ecosystems (`package.json`, `package-lock.json`).
- **Context Window Limits**: Giant monolithic files (>5,000 lines) are truncated to usage summaries and relevant import call sites during LLM reachability investigation.
- **CI Dependency**: PR verification relies on an existing GitHub Actions workflow (e.g., `.github/workflows/ci.yml`).

---

## Demo Walkthrough

To execute an automated command-line rehearsal and benchmark:

```bash
python3 run_demo_rehearsal.py
```

### Steps Demonstrated:
1. **Reset**: Closes orphan PRs, deletes stale `sealer/` branches, and cleans local SQLite database.
2. **Launch**: Starts Sealer daemon in default `observe` mode.
3. **Audit**: Runs noisy `npm audit` showing uncurated advisories.
4. **Scan**: Triggers initial scan; funnel filters advisories down to verified reachable, 0 PRs opened.
5. **Inspect**: Inspects `lodash` finding detail showing exact source evidence and P0 priority.
6. **Auto-Act**: Switches autonomy to `auto-act`; Sealer opens PR for `lodash`, CI passes on GitHub Actions, finding transitions to `VERIFIED`.
7. **Manual Approval**: Inspects `json5` held in `PROPOSED` (major upgrade rule); approves finding; Sealer opens PR.
8. **Revert**: Reverts PR via API; PR is closed on GitHub, remote branch deleted, finding transitions to `REVERTED`.
9. **Idempotency**: Runs consecutive rescans; confirms finding count remains stable with zero duplicate records.
10. **Weekly Digest**: Dispatches HTML security digest email showing funnel cards, complete reachable findings table with status badges.
