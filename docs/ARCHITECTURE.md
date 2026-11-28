# 🏛️ Sealer Technical Architecture

This document provides a comprehensive technical reference for the Sealer architecture, state machine, policy engine, data models, and security threat model.

---

## 1. System Overview

Sealer is organized as a single-process Go daemon (`cmd/sealer`) coupled with an embedded or independently served React SPA (`web/`). It manages end-to-end vulnerability lifecycle operations against monitored GitHub repositories.

```
┌────────────────────────────────────────────────────────────────────────┐
│                              Web Client                                │
│          React 18 + TypeScript + Vite + TailwindCSS + Radix UI         │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │ HTTP / JSON API (Bearer Token)
┌───────────────────────────────────▼────────────────────────────────────┐
│                             Go Daemon                                  │
│  ┌─────────────────────────┐           ┌────────────────────────────┐  │
│  │   REST API Handlers     │           │       Orchestrator         │  │
│  │   (/api/*)              │◄─────────►│  (Scan Loop & Workflow)   │  │
│  └───────────┬─────────────┘           └─────────────┬──────────────┘  │
│              │                                       │                 │
│              ▼                                       ▼                 │
│  ┌─────────────────────────┐           ┌────────────────────────────┐  │
│  │   SQLite Storage        │           │   Analysis Subsystems      │  │
│  │   - Schema Migrations   │           │   - Scanner (OSV.dev)      │  │
│  │   - State Machine       │           │   - Import Pre-check       │  │
│  │   - Append-Only Audit   │           │   - Gemini Reachability    │  │
│  │   - In-Memory Cache     │           │   - Policy Engine          │  │
│  └─────────────────────────┘           └─────────────┬──────────────┘  │
│                                                      │                 │
│                                                      ▼                 │
│                                        ┌────────────────────────────┐  │
│                                        │   External Dispatchers     │  │
│                                        │   - GitHub Client (REST)   │  │
│                                        │   - Discord (Webhooks)     │  │
│                                        │   - Resend (Email Digest)  │  │
│                                        │   - Google Gemini API      │  │
│                                        └────────────────────────────┘  │
└────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Core Subsystems

### 2.1 Scanner (`internal/scanner`)
- **Package Manifest Parsing**: Scans `package.json` and `package-lock.json` in the target repository to construct a comprehensive map of direct and transitive dependencies.
- **OSV.dev Client**: Queries the Google OSV API (`https://api.osv.dev/v1/query`) for each package and version tuple.
- **Deduplication**: Discovered advisories are normalized into unique `(repo_id, advisory_id, package, current_version)` records.

### 2.2 Deterministic Pre-Check Engine (`internal/agent`)
- Before invoking external LLM APIs, Sealer performs text/regex-based import and usage analysis across all repository source code files (`*.js`, `*.ts`, `*.jsx`, `*.tsx`).
- Searches for `require('<pkg>')`, `require('<pkg>/...')`, `import ... from '<pkg>'`, and dynamic imports.
- **Fast Path**: If a package is installed in `package.json` but has zero import sites across the codebase (e.g. `minimist`, `qs`, `semver`, `yaml`), it is immediately and deterministically assigned:
  - `reachable = false`
  - `priority = P3`
  - `confidence = high`
  - Zero LLM tokens consumed.

### 2.3 Gemini Reachability Agent (`internal/agent`)
For packages confirmed to be imported, Sealer executes an LLM-assisted reachability investigation:
- **Chunked Batching**: Advisories are grouped by package and processed in bounded chunks of **6 advisories** per LLM call. This guarantees output token stability and avoids the 4,096-token JSON truncation threshold.
- **Structured JSON Schema**: Prompts enforce a strict JSON output schema mapping each advisory ID to its verdict object.
- **Evidence Verification**: For every `reachable = true` claim, the model must return `file`, `line`, and `snippet`. The agent reads the local source file and verifies that the snippet matches the specified line. If validation fails, the finding transitions to `NEEDS_REVIEW` instead of defaulting to reachable or unreachable.
- **Retry Mechanism**: Invalid JSON responses trigger a single retry prompting specifically for raw JSON. Persistent parse errors transition to `NEEDS_REVIEW`.
- **Deterministic Priority Override**: The LLM's suggested priority is overridden by the deterministic rubric:
  - `Critical` or `High` (with High/Medium confidence) → **P0**
  - `High` (with Low confidence) → **P1**
  - `Medium` / `Moderate` → **P1** / **P2**
  - `Low` → **P2** / **P3**
  - `Unreachable` → **P3**

### 2.4 Policy Engine (`internal/policy`)
The policy engine evaluates whether an investigated finding may be acted upon based on the repository's configured autonomy level:

| Policy Mode | Reachable Finding Action | Unreachable Finding Action |
| :--- | :--- | :--- |
| **Observe** | `report` (Remains in `PROPOSED` / Read-only) | `report` |
| **Propose** | `ask` (Transitions to `PROPOSED`, requires approval) | `report` |
| **Auto-Act** | `create_pr` (if Patch upgrade & Low breaking risk) | `report` |

**Hard Invariant — Major Version Rule**:
Any package upgrade crossing a SemVer major boundary (e.g. `1.0.1` → `2.2.2`) **always returns `ask`**, forcing manual approval regardless of autonomy level.

### 2.5 GitHub Client (`internal/github`)
- Communicates with GitHub REST API via a fine-grained Personal Access Token.
- **Branch Management**: Creates branches matching `sealer/fix-<package>-<version>`.
- **Package Manifest Updates**: Modifies `package.json` and updates `package-lock.json` cleanly via direct Git tree commits.
- **PR Management**: Creates descriptive PR bodies with CVE summaries, reachability analysis, and evidence.
- **CI Status Polling**: Queries GitHub Actions API (`GET /repos/{owner}/{repo}/actions/workflows/ci.yml/runs?head_sha={sha}&event=pull_request`) to track automated testing without webhooks.
- **Instant Revert**: Closes PRs via `PATCH /repos/{owner}/{repo}/pulls/{number}` (`state: closed`) and deletes refs via `DELETE /repos/{owner}/{repo}/git/refs/heads/{branch}`.

### 2.6 Notification Engine (`internal/notify`)
- **Discord Webhook**: Sends real-time embed cards for newly discovered P0/P1 reachable vulnerabilities, PR creations, and CI status transitions.
- **Resend Email Digest**: Builds a structured HTML email with 4-card funnel statistics, full reachable findings table with status tags, syntax-highlighted `<code>` snippets, and noise reduction metrics.

---

## 3. Finding State Machine

```mermaid
stateDiagram-v2
    [*] --> DETECTED: Scan Discovered Advisory
    
    DETECTED --> INVESTIGATED: Verdict Reached (Reachable / Unreachable)
    DETECTED --> NEEDS_REVIEW: Evidence Validation Failed / Parse Retry Failed
    
    NEEDS_REVIEW --> INVESTIGATED: Manual Override / Rescan
    
    INVESTIGATED --> PROPOSED: Policy Evaluate (Observe / Propose / Major Upgrade)
    INVESTIGATED --> APPROVED: Policy Evaluate (Auto-Act Patch Upgrade)
    
    PROPOSED --> APPROVED: User Approves in UI/API
    PROPOSED --> DISMISSED: User Dismisses
    
    APPROVED --> PR_OPENED: Branch Created & PR Opened on GitHub
    
    PR_OPENED --> VERIFIED: GitHub Actions CI Passes
    PR_OPENED --> REVERTED: User Clicks Revert (PR Closed & Branch Deleted)
    
    VERIFIED --> REVERTED: User Clicks Revert (PR Closed & Branch Deleted)
    
    REVERTED --> [*]
    DISMISSED --> [*]
```

---

## 4. Database Schema & Persistence

Sealer utilizes SQLite with WAL (Write-Ahead Logging) enabled.

### Primary Entities:
- **`repositories`**: Monitored repository configuration and autonomy level (`observe`, `propose`, `auto-act`).
- **`scans`**: Historical record of scan executions with start/finish timestamps and exit statuses.
- **`findings`**: Core vulnerability entity tracking package, advisory, versions, priority, reachability, state machine state, PR links, and CI status.
- **`llm_calls`**: Audit trace of every Gemini API invocation, recorded with step index, model identifier, status, and duration.
- **`audit_events`**: Immutable append-only log of every state transition, policy decision, PR action, and user action.
- **`notifications`**: History of outbound Discord alerts and email digests.

---

## 5. Security & Threat Model

### 5.1 Authentication & Authorization
- **API Guard**: Every non-static HTTP route requires a 64-hex bearer token (`API_TOKEN`) passed via `Authorization: Bearer <token>`.
- **Timing Attack Mitigation**: API token comparison is constant-time.

### 5.2 Token Scoping & Principle of Least Privilege
- GitHub PAT requires only targeted permissions:
  - `repo` scope for private repositories, or `Contents: RW` and `Pull Requests: RW` for fine-grained tokens.
  - Actions: `Read` (to monitor CI runs).
  - No organization administration, billing, or security settings permissions.

### 5.3 Injection Protections
- **SQL Injection**: 100% parameterized queries via `database/sql`. Zero string concatenation in SQL queries.
- **Shell Injection**: Sealer executes Git operations via the official GitHub REST API, not local shell execution (`os/exec`).
- **Prompt Injection Defense**: Code snippets and advisory descriptions provided to the LLM are encapsulated within delimited Markdown sections and evaluated strictly against an expected JSON schema.
- **HTML Injection / XSS**: Email digest rendering escapes user inputs; code snippets are safely wrapped in standard `<code>` blocks without raw unescaped HTML interpolation.
