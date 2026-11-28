# Sealer Docs and Roadmap

*Product documentation and delivery roadmap, v1*

Prepared for: Kidus (Level 1 Solution Design, approved) Owner: Rebira Adugna Status: Approved, ready to build

## 1. Executive Summary

Sealer is an AI Application Security Engineer for small B2B SaaS teams. It does the whole job a paid security engineer does with dependency vulnerabilities: it finds them, investigates whether the vulnerable code is really used, ranks what matters, opens a safe fix as a pull request, and checks that CI passes. It never merges code. Every step is logged with evidence and can be reversed.

**One-line pitch:** the security engineer a two-person startup cannot afford.

**The value in one picture:** a funnel on the dashboard that goes from *advisories detected* to *actually reachable* to *fixes opened* to *CI passing*.

## 2. Problem

Every codebase pulls in hundreds of open-source packages. Tools like Dependabot and npm audit produce floods of alerts, and most are noise. A human still has to decide:

- Is the vulnerable code path actually used?
- How urgent is it?
- Will the upgrade break anything?
- How do I explain the fix to the team?

Small teams either ignore the alerts or lose hours every week. Sealer replaces that manual triage with an agent that shows its proof.

## 3. Target User

- **Primary:** founders and engineers at 2 to 20 person B2B SaaS teams with no dedicated security hire.
- **Secondary:** engineering leads who want a weekly security status without chasing it.

## 4. v1 Scope

**In scope**

- JavaScript/npm repositories only
- One tracked repository
- Scan, investigate, prioritize, propose, open PR, verify CI, notify, audit
- Three autonomy levels: Observe, Propose, Auto-act (low-risk only)

**Out of scope for v1**

- Other ecosystems (pip, Maven, Go modules)
- Merging code (never, by design)
- Multi-repository and multi-tenant accounts
- Source-code vulnerability scanning (SAST)

## 5. The Seven Workflows

1. **Scan and Ingest.** Read the dependency manifest and lockfile through the GitHub API, query OSV.dev for every package, and store each advisory as a tracked finding.
2. **Reachability Investigation (agentic core).** A bounded Gemini tool-calling loop searches the repo, reads files, and looks up advisory details. It decides whether the vulnerable path is used and returns structured output: reachable or not, evidence (file and line), priority P0 to P3, fix version, and breaking-change risk.
3. **Policy-Based Action.** The policy engine compares each finding with the repository's autonomy level and decides: act, ask, or report only.
4. **Fix and Pull Request.** Create a branch, bump the version, and open a PR that explains the vulnerability, where the code is exposed, why this version was chosen, and what could break.
5. **Verification.** Track the CI result on the PR and report pass or fail to the dashboard and Discord.
6. **Proactive Watchdog.** A scheduled rescan alerts only on new findings. Idempotent state prevents duplicate PRs and alerts.
7. **Audit and Reversibility.** Every decision, tool call, and external action is logged with evidence. Any PR the agent opened can be closed and reverted from the UI.

## 6. Architecture

### 6.1 System overview

- **Frontend:** React, TypeScript, Tailwind CSS, shadcn/ui
- **Backend:** Go with SQLite
- **AI:** Gemini 2.5 Flash (Google AI Studio free tier) with strict JSON-schema output
- **External:** OSV.dev, GitHub REST API, Discord webhook, Resend

### 6.2 Backend components

| Component | Responsibility |
| --- | --- |
| Agent Runtime | Bounded tool-calling loop, step limit, schema validation, retry with backoff |
| Repository Tools | Download repo tarball once, then search and read files locally |
| Policy Engine | Decide act, ask, or report from autonomy level and risk rules |
| State Machine | Enforce legal transitions and idempotency |
| Scheduler | Periodic rescan plus on-demand trigger endpoint |
| Dispatcher | Send to GitHub, Discord, Resend and record delivery status |
| Audit Logger | Append-only log of every step with evidence |

### 6.3 Why a local tarball

GitHub code search is rate limited. Downloading the repo once and searching locally makes the agent faster, cheaper, and independent of those limits.

### 6.4 Agent tools

| Tool | Purpose |
| --- | --- |
| search\_repo(pattern) | Find import or require usage of the vulnerable package |
| read\_file(path, range) | Inspect the code around a match |
| get\_advisory(id) | Read affected functions, ranges, and fixed versions |
| list\_dependents(pkg) | Check whether the package is direct or transitive |

The loop stops at a fixed step limit (suggested: 8) and must end with a schema-valid verdict.

### 6.5 Verdict schema

```json
{
  "reachable": true,
  "confidence": "high | medium | low",
  "evidence": [{ "file": "src/api/upload.js", "line": 42, "snippet": "..." }],
  "priority": "P0 | P1 | P2 | P3",
  "fix_version": "4.17.21",
  "upgrade_type": "patch | minor | major",
  "breaking_risk": "low | medium | high",
  "reasoning": "short explanation"
}
```

If the verdict fails schema validation, retry once, then mark the finding as *needs human review*. Never guess.

### 6.6 State machine

`DETECTED` then `INVESTIGATED` then `PROPOSED` then `APPROVED` then `PR_OPENED` then `VERIFIED`

Side states: `DISMISSED`, `REVERTED`, `NEEDS_REVIEW`, `FAILED`. Every transition checks idempotency so a rescan can never create a second PR for the same finding.

### 6.7 Policy rules

| Autonomy | Behavior |
| --- | --- |
| Observe | Investigate and report only |
| Propose | Investigate, then wait for human approval before opening a PR |
| Auto-act | Open a PR automatically only if: reachable, priority P0 or P1, upgrade is patch-level, breaking risk is low |

Major-version upgrades always require a human, in every mode. The agent never merges.

## 7. Data Model (SQLite)

- **repositories:** id, owner, name, autonomy\_level, last\_scan\_at
- **scans:** id, repo\_id, started\_at, finished\_at, advisories\_found
- **findings:** id, repo\_id, advisory\_id, package, current\_version, fix\_version, state, priority, reachable, confidence, verdict\_json, pr\_url, ci\_status, created\_at, updated\_at
- **audit\_events:** id, finding\_id, type, payload\_json, created\_at
- **notifications:** id, channel, target, status, sent\_at

Use a unique key on (repo\_id, advisory\_id, package, current\_version) for idempotency.

## 8. API Surface

| Endpoint | Purpose |
| --- | --- |
| POST /api/scan | Trigger a scan now |
| GET /api/overview | Funnel numbers and repo health |
| GET /api/findings | Prioritized queue with filters |
| GET /api/findings/:id | Evidence and agent reasoning |
| POST /api/findings/:id/approve | Approve and open PR |
| POST /api/findings/:id/dismiss | Dismiss with reason |
| POST /api/findings/:id/revert | Close PR and revert |
| GET/PUT /api/settings | Autonomy level and notification config |
| GET /api/audit | Live audit feed |

## 9. Frontend Screens

1. **Command Center.** Funnel (advisories, reachable, PRs opened, CI passing), repo health, manual scan button.
2. **Findings Queue.** Prioritized list with verdict, one-click approve or dismiss.
3. **Finding Detail.** Advisory, exposed file and line, agent reasoning, proposed fix, PR link.
4. **Autonomy Settings.** Three clear modes with a plain-language description of each.
5. **Audit Log.** Live feed of scans, agent steps, PRs, CI results, and notification receipts.

**Design direction:** calm, trustworthy, security-grade. Dark-friendly, strong priority color system (P0 red to P3 grey), generous spacing, evidence shown as code snippets. The funnel is the hero element.

## 10. Safeguards and Trust

- Never merges; only opens PRs
- Major upgrades always need a human
- Strict schema validation on every model output
- Step limits and timeouts on the agent loop
- Evidence required for any "reachable" verdict
- Idempotent state, no duplicate PRs or alerts
- Full audit trail and one-click revert
- Secrets only in environment variables, never logged
- Least-privilege GitHub token (contents and pull requests on one repo)

## 11. Success Metrics

| Metric | Target for demo repo |
| --- | --- |
| Alert reduction | From dozens detected to a few reachable |
| Evidence coverage | 100% of reachable verdicts cite file and line |
| Fix PRs opened | At least 1 real PR with a clear description |
| CI verification | Result shown on dashboard and in Discord |
| Duplicate actions on rescan | 0 |

## 12. One-Day Delivery Roadmap

Assumes roughly 12 focused hours. Protect the demo path above everything else.

| Block | Hours | Deliverable |
| --- | --- | --- |
| 0. Setup | 0.5 | Repos, API keys, demo repo with known vulnerable packages, env config |
| 1. Backend foundation | 1.5 | Go project, SQLite schema, state machine, audit logger |
| 2. Scan and ingest | 1.5 | GitHub manifest read, OSV.dev query, findings stored |
| 3. Agent core | 2.5 | Tarball tools, Gemini loop, schema validation, verdicts stored |
| 4. Policy and PR | 1.5 | Policy engine, branch, version bump, PR creation, CI tracking |
| 5. Notifications and scheduler | 1 | Discord alerts, Resend digest, rescan job, idempotency test |
| 6. Frontend | 2.5 | Five screens wired to the API |
| 7. Polish and docs | 0.5 | README, architecture diagram, seed data |
| 8. Demo video | 0.5 | Recorded and edited walkthrough |

**Cut order if time runs short:** Resend digest, then revert button polish, then autonomy settings UI (keep the backend), then audit log filters. Never cut: reachability evidence, PR creation, funnel dashboard.

## 13. Post-v1 Roadmap

- **Phase 2 (weeks 1 to 4):** more ecosystems (pip, Go), multi-repo support, GitHub App install flow, Slack alerts
- **Phase 3 (months 2 to 3):** transitive dependency fix strategies, grouped PRs, test-aware verification, team roles
- **Phase 4 (months 4 to 6):** SAST findings, SBOM and compliance reports (SOC 2 evidence), SaaS multi-tenancy and billing

## 14. Risks and Mitigations

| Risk | Mitigation |
| --- | --- |
| Gemini free-tier rate limits | Backoff, caching verdicts per advisory and version, small step limit |
| Model hallucinates reachability | Require file and line evidence, validate that the file exists and the line matches |
| Version bump breaks the build | CI verification, never merge, show breaking risk in PR |
| Transitive dependencies are hard to fix | v1 flags them for human review instead of acting |
| Duplicate PRs on rescan | Unique key and state check before every action |
| One-day deadline | Fixed cut order and a protected demo path |

## 15. Demo Video Script (4 to 5 minutes)

1. **Problem (30s):** show a noisy npm audit output.
2. **Design thinking (45s):** role, funnel, safeguards.
3. **Live run (2m):** trigger scan, watch the audit feed, open a finding, show evidence, approve, show the PR and CI result, show the Discord alert.
4. **Trust (45s):** autonomy modes, revert, no merging.
5. **Code walkthrough (1m):** agent loop, policy engine, state machine.

## 16. Definition of Done

- [ ] End-to-end run on the demo repo works live
- [ ] At least one real PR opened with a clear explanation
- [ ] Funnel shows real numbers
- [ ] Rescan creates zero duplicates
- [ ] Revert works from the UI
- [ ] README, architecture diagram, and source code delivered
- [ ] Demo video recorded

## 17. Detailed Build Checklist

Tick each item only when you have verified it works, not when the code is written.

### Phase 0: Setup (0.5h)

- [ ] GitHub repo created for Sealer with a clear folder structure (backend, frontend, docs)
- [ ] Demo repo created with an old Express app and 5 to 10 known-vulnerable npm packages
- [ ] At least 2 vulnerable packages are truly used in code, and at least 2 are installed but never imported
- [ ] GitHub fine-grained token created (contents and pull requests on the demo repo only)
- [ ] Gemini API key from Google AI Studio tested with one call
- [ ] Discord webhook created and tested with one message
- [ ] Resend API key created and sender verified
- [ ] .env.example written, real .env in .gitignore
- [ ] README skeleton committed

### Phase 1: Backend foundation (1.5h)

- [ ] Go module initialized, project layout set (cmd, internal/agent, policy, state, github, osv, notify, store, api)
- [ ] SQLite schema and migrations for repositories, scans, findings, audit\_events, notifications
- [ ] Unique key on (repo\_id, advisory\_id, package, current\_version)
- [ ] State machine implemented with legal-transition checks
- [ ] Side states added: DISMISSED, REVERTED, NEEDS\_REVIEW, FAILED
- [ ] Illegal transition returns a clear error (unit tested)
- [ ] Audit logger writes append-only events with payload
- [ ] Config loader reads environment variables and fails fast if one is missing
- [ ] Health endpoint responds

### Phase 2: Scan and ingest (1.5h)

- [ ] Read package.json and package-lock.json through the GitHub API
- [ ] Parse direct and transitive dependencies with exact versions
- [ ] Batch query OSV.dev for all packages
- [ ] Map each advisory to a finding with severity, affected range, and fixed version
- [ ] Findings stored in DETECTED state
- [ ] Re-running the scan creates no duplicates (tested)
- [ ] Scan record stores start, finish, and advisory count
- [ ] POST /api/scan works and is logged in the audit log
- [ ] Errors from OSV or GitHub are handled with retry and clear messages

### Phase 3: Agent core (2.5h)

- [ ] Repo tarball downloaded once per scan and extracted to a temp folder
- [ ] Tool search\_repo works with a safe pattern and a result cap
- [ ] Tool read\_file works with path sandboxing (no path traversal) and a line range
- [ ] Tool get\_advisory returns affected functions and fixed versions
- [ ] Tool list\_dependents distinguishes direct from transitive
- [ ] Gemini tool-calling loop implemented with a hard limit of 8 steps and a timeout
- [ ] Verdict JSON schema defined and enforced
- [ ] On invalid output: retry once, then mark NEEDS\_REVIEW
- [ ] Evidence validator confirms the file exists and the line matches the snippet
- [ ] Priority rubric (P0 to P3) applied consistently
- [ ] Verdicts cached per advisory and package version
- [ ] Exponential backoff for Gemini rate limits
- [ ] Every agent step and tool call written to the audit log
- [ ] On the demo repo: used packages come back reachable with evidence, unused ones come back not reachable
- [ ] Finding moves DETECTED to INVESTIGATED

### Phase 4: Policy and PR flow (1.5h)

- [ ] Policy engine implements Observe, Propose, and Auto-act
- [ ] Auto-act only fires when: reachable, P0 or P1, patch-level, low breaking risk
- [ ] Major upgrades always route to a human (tested)
- [ ] Branch created from the default branch with a clear name
- [ ] package.json (and lockfile handling) updated to the fix version
- [ ] PR opened with the full description template
- [ ] PR description includes vulnerability, advisory, file and line, reason for version, what could break
- [ ] PR URL stored on the finding
- [ ] CI status polled and stored (pending, passed, failed)
- [ ] Finding moves PROPOSED, APPROVED, PR\_OPENED, VERIFIED correctly
- [ ] Approve and dismiss endpoints work
- [ ] Revert closes the PR, deletes the branch, and sets REVERTED
- [ ] The agent has no code path that merges a PR (verified by code search)

### Phase 5: Notifications and scheduler (1h)

- [ ] Discord alert for new reachable findings
- [ ] Discord outcome report for PR opened and CI result
- [ ] Resend weekly digest renders correctly
- [ ] Delivery status and timestamps stored in notifications
- [ ] Scheduler rescans on a set interval
- [ ] Rescan alerts only on new findings
- [ ] Idempotency test: two rescans in a row produce zero duplicate PRs or alerts
- [ ] Manual trigger endpoint still works alongside the scheduler

### Phase 6: Frontend (2.5h)

- [ ] Vite, React, TypeScript, Tailwind, and shadcn/ui set up
- [ ] Typed API client for every endpoint
- [ ] Command Center: funnel (advisories, reachable, PRs opened, CI passing), repo health, scan button
- [ ] Findings Queue: sorted by priority, filters, approve and dismiss buttons
- [ ] Finding Detail: advisory, code snippet with file and line, reasoning, proposed fix, PR link
- [ ] Autonomy Settings: three modes with plain-language descriptions
- [ ] Audit Log: live feed with auto-refresh
- [ ] Priority color system applied (P0 red, P1 orange, P2 amber, P3 grey)
- [ ] Loading, empty, and error states on every screen
- [ ] Responsive on laptop and tablet widths
- [ ] Contrast, focus states, and keyboard navigation checked
- [ ] No hardcoded fake numbers

### Phase 7: Polish and docs (0.5h)

- [ ] README with setup, environment variables, one-command start, and demo guide
- [ ] Architecture diagram added
- [ ] Seed or reset script for a clean demo
- [ ] Unit tests pass: state machine, policy engine, idempotency, schema and evidence validation
- [ ] Full end-to-end run completed twice from a clean database
- [ ] Secrets scan: no keys in git history or logs

### Phase 8: Demo video (0.5h)

- [ ] Clean database and demo repo reset before recording
- [ ] Problem shown with noisy npm audit output (30s)
- [ ] Design thinking explained: role, funnel, safeguards (45s)
- [ ] Live run: scan, audit feed, evidence, approve, PR, CI result, Discord alert (2m)
- [ ] Trust features shown: autonomy modes, revert, no merging (45s)
- [ ] Code walkthrough: agent loop, policy engine, state machine (1m)
- [ ] Audio is clear and the video is under 5 minutes

### Final submission

- [ ] Working app link or run instructions
- [ ] Source code repo shared with Kidus
- [ ] Documentation attached
- [ ] Demo video link added
- [ ] Short summary email sent with the funnel result from the demo repo
