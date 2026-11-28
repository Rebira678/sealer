# 🔒 Sealer

**The autonomous Application Security Engineer for small B2B SaaS teams.**

Sealer is an open-source, autonomous AppSec agent designed to eliminate dependency alert fatigue. It continuously scans your JavaScript/npm codebase for security advisories, investigates whether each advisory is actually reachable in your application code, prioritizes confirmed threats using a deterministic rubric, opens surgical fix pull requests, verifies GitHub Actions CI, and delivers alerts via Discord and email digests.

**Core Invariant:** Sealer **never merges code**. It acts as your junior security engineer: identifying real vulnerabilities, writing fixes, and presenting verifiable evidence for human review.

---

## Table of Contents
- [The Security Funnel](#the-security-funnel)
- [System Architecture](#system-architecture)
- [Getting Started](#getting-started)
  - [Prerequisites](#prerequisites)
  - [Installation](#installation)
- [Environment Variables](#environment-variables)
- [Safeguards & Invariants](#safeguards--invariants)
- [Honest Limitations](#honest-limitations)
- [Demo Walkthrough](#demo-walkthrough)

---

## The Security Funnel

Traditional scanners flood developers with hundreds of alerts for installed packages that are never imported or invoked. Sealer solves this with a multi-stage funnel:

```
  Advisories Detected  ──→  Actually Reachable  ──→  PRs Opened  ──→  CI Passing
        (34)                      (2)                    (1)             (1)
```

In our reference benchmark (`sealer-demo-repo`):
- **Live Demo Repository**: The live monitored repository is [`Rebira678/sealer-demo-repo`](https://github.com/Rebira678/sealer-demo-repo). The directory `demo-repo/` inside this repository is a local tracking copy.
- **Intentionally Vulnerable Demo Data**: The demo repository contains intentionally vulnerable dependencies to demonstrate real-world triage and remediation. Across 34 detected advisory paths across 7 vulnerable packages (`axios`: 23, `json5`: 1, `lodash`: 4, `minimist`: 1, `qs`: 3, `semver`: 1, `yaml`: 1; with `express` unflagged), its **two actually reachable findings** are both assigned deterministic **P0** priority:
  1. `lodash` (CVE-2021-23337 / GHSA-35jh-r3h4-6jhm) — Priority **P0** (HIGH severity, reachable with high confidence). Command injection via `_.template` options.variable in `src/index.js:16`.
  2. `json5` (CVE-2022-46175 / GHSA-9c47-m6qq-7p4h) — Priority **P0** (HIGH severity, reachable with high confidence). Prototype pollution via `JSON5.parse` in `src/index.js:37`.
- **32 unreachable advisories eliminated** (0 pending; unimported packages `minimist`, `qs`, `semver`, `yaml`, and safe/unconfigured function paths in `axios` and `lodash`).
- **1 automatic patch PR opened & verified** under `auto-act` autonomy mode (`lodash`).
- **1 high-risk major upgrade held** for manual approval (`json5` upgrading 1.0.1 -> 2.2.2).

---

## System Architecture

```mermaid
flowchart TD
    subgraph Frontend["Web UI (React 18 + Vite + Tailwind)"]
        CC["Command Center (Funnel Metrics)"]
        FQ["Findings Queue"]
        FD["Finding Detail (Evidence Viewer)"]
        AS["Autonomy Settings"]
        AL["Audit Log"]
    end

    subgraph Backend["Go Backend Daemon (:8081)"]
        API["REST API Router (/api/*)"]
        ORCH["Orchestrator"]
        
        subgraph Pipeline["Security Analysis Pipeline"]
            SCAN["Scanner (npm audit + OSV.dev)"]
            PRE["Deterministic Pre-check (Import Analyzer)"]
            AGENT["Gemini Agent (Batch Reachability & Usage Analysis)"]
            POLICY["Policy Engine (Observe / Propose / Auto-Act)"]
        end
        
        subgraph Storage["Persistence & Integrity"]
            DB[(SQLite Database)]
            FSM["Finding State Machine"]
            AUDIT["Append-Only Audit Logger"]
        end
        
        subgraph Integrations["External Dispatchers"]
            GH["GitHub Client (PRs, Branches, CI Poll)"]
            DISC["Discord Notifier (Webhook Alerts)"]
            EMAIL["Resend Email (Weekly HTML Digest)"]
        end
    end

    CC & FQ & FD & AS & AL <-->|Bearer Token Auth| API
    API --> ORCH
    ORCH --> SCAN
    SCAN --> PRE
    PRE -->|Imported Packages| AGENT
    PRE -->|Unimported Packages| FSM
    AGENT -->|Structured Verdicts| FSM
    FSM --> DB
    FSM --> AUDIT
    ORCH --> POLICY
    POLICY -->|Auto-act / Approved| GH
    GH -->|Workflow Status| ORCH
    ORCH --> DISC
    ORCH --> EMAIL
```

---

## Getting Started

### Prerequisites
- Go 1.22 or higher
- Node.js 18+ and npm
- SQLite3
- GitHub Personal Access Token (Permissions: `repo` / Actions: Read, Contents: RW, Pull requests: RW)
- Google Gemini API Key (Gemini 2.5/3.5 Flash or Flash-Lite)
- *(Optional)* Discord Webhook URL for real-time alerts
- *(Optional)* Resend API Key for weekly HTML security digests

### Installation

1. **Clone the repository:**
   ```bash
   git clone https://github.com/rebira/sealer.git
   cd sealer
   ```

2. **Build the frontend:**
   ```bash
   cd web
   npm install
   npm run build
   cd ..
   ```

3. **Configure environment variables:**
   ```bash
   cp .env.example .env
   # Edit .env with your credentials
   ```

4. **Build and run the Sealer daemon:**
   ```bash
   go build -o sealer ./cmd/sealer
   ./sealer
   ```
   Sealer will initialize SQLite migrations, start the background scheduler, and serve the Command Center UI at `http://127.0.0.1:8081`.

---

## Environment Variables

| Variable | Required | Description | Default |
| :--- | :--- | :--- | :--- |
| `API_TOKEN` | Yes | 64-hex bearer token for securing API endpoints and UI | — |
| `GITHUB_TOKEN` | Yes | GitHub PAT for repo access, branches, and PRs | — |
| `GITHUB_REPO` | Yes | Target repository in `owner/repo` format | — |
| `GEMINI_API_KEY` | Yes | Google AI Studio key (`AQ.*` or `AIza*`) | — |
| `GEMINI_MODEL` | No | Gemini model identifier | `gemini-3.5-flash-lite` |
| `DATABASE_PATH` | No | SQLite database file location | `./sealer.db` |
| `PORT` | No | HTTP server listen port | `8080` (or `8081`) |
| `SCAN_INTERVAL_SECONDS` | No | Periodic scan cadence in seconds (0 = disabled) | `3600` |
| `SCAN_TIMEOUT_MINUTES` | No | Hard safety timeout for full scans | `15` |
| `AGENT_TIMEOUT_SECONDS` | No | Per-call timeout for LLM reachability queries | `30` |
| `DISCORD_WEBHOOK_URL` | No | Discord webhook URL for notifications | — |
| `RESEND_API_KEY` | No | Resend API key for digest emails | — |
| `RESEND_FROM_EMAIL` | No | Sender address for digests | `onboarding@resend.dev` |
| `RESEND_TO_EMAIL` | No | Recipient address for weekly digests | — |

> [!NOTE]
> **Gemini Key Format**: Sealer supports both legacy `AIza*` keys and new Google AI Studio `AQ.*` authentication keys. Keys are dispatched via the standard `x-goog-api-key` header with no prefix restrictions.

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

- **Text/Regex-Based Usage Analysis, Not AST**: Sealer performs fast, deterministic text and regular-expression based scanning to verify package imports and inspect function call sites. It does not construct full compiler Abstract Syntax Trees (AST) or perform dynamic taint tracking / runtime execution tracing. Highly dynamic JS patterns (e.g. `eval(userString)` or dynamically computed `require(variable)`) require human verification.
- **Language Scope**: Currently optimized for JavaScript / TypeScript npm ecosystems (`package.json`, `package-lock.json`).
- **Context Window Limits**: Giant monolithic files (>5,000 lines) are truncated to usage summaries and relevant import call sites during LLM reachability investigation.
- **CI Dependency**: PR verification relies on an existing GitHub Actions workflow (e.g., `.github/workflows/ci.yml`).

---

## Demo Walkthrough

To execute a complete end-to-end automated demonstration of Sealer:

```bash
# Run the end-to-end test runner
python3 run_demo_rehearsal.py
```

### Steps Demonstrated:
1. **Reset**: Closes orphan PRs, deletes stale `sealer/` branches, and cleans local SQLite database.
2. **Launch**: Starts Sealer daemon in default `observe` mode.
3. **Audit**: Runs noisy `npm audit` showing 10 vulnerabilities (34 total advisory paths).
4. **Scan**: Triggers initial scan; funnel filters 34 advisories down to 2 reachable, 0 PRs opened.
5. **Inspect**: Inspects `lodash` finding detail showing exact source evidence (`src/index.js:16`) and P0 priority.
6. **Auto-Act**: Switches autonomy to `auto-act`; Sealer opens PR for `lodash`, CI passes on GitHub Actions, finding transitions to `VERIFIED`.
7. **Manual Approval**: Inspects `json5` held in `PROPOSED` (major upgrade rule); approves finding; Sealer opens PR #14.
8. **Revert**: Reverts `json5` PR via API; PR is closed on GitHub, remote branch deleted, finding transitions to `REVERTED`.
9. **Idempotency**: Runs 2 consecutive rescans; confirms finding count remains exactly 34 with zero duplicate records.
10. **Weekly Digest**: Dispatches HTML security digest email showing funnel cards, complete reachable findings table with status badges, and zero backticks.
