# 🎬 Sealer 5-Minute Product Demo Script

**Target Video Duration:** 4:30 – 5:00 minutes  
**Presenter:** Security Engineer / Founder  
**Target Audience:** Engineering Leads, DevSecOps Engineers, SaaS CTOs  
**Demo Repository:** `Rebira678/sealer-demo-repo`

---

## Script Overview & Click Flow

| Time | Phase | On-Screen Action | Key Talking Point |
| :--- | :--- | :--- | :--- |
| **0:00 – 0:45** | **The Problem** | Terminal: `npm audit` in demo repo | Alert fatigue: 34 noisy alerts across 7 packages |
| **0:45 – 1:30** | **The Solution** | Browser: Command Center (`http://localhost:8081`) | The Sealer Funnel: 34 detected → 2 reachable (32 unreachable, 0 pending) |
| **1:30 – 2:30** | **The Proof** | Browser: Lodash Finding Detail | Verifiable code grounding: `src/index.js:16` and deterministic P0 |
| **2:30 – 3:30** | **Autonomous Fix**| Settings: Switch to `auto-act` → Lodash PR | Automatic PR, zero manual code touching, CI verification |
| **3:30 – 4:15** | **Human Guardrails** | Findings: Json5 `PROPOSED` → Approve → Revert | Major upgrades (1.0.1 -> 2.2.2) require approval; 1-click instant rollback |
| **4:15 – 5:00** | **Outcomes & Alerts**| Discord channel `#general` + Gmail Digest | Real-time notifications and leadership HTML digest |

---

## Timed Rehearsal Execution Order

This sequence mirrors the exact timed rehearsal (`run_demo_rehearsal.py`):

1. **Step a — Reset Demo Repo & Local DB**: Close open PRs, delete remote `sealer/` branches, clear database, and verify `demo-repo/package.json` contains vulnerable baselines (`lodash@4.17.19`, `json5@1.0.1`).
2. **Step b — Launch Daemon in Observe Mode**: Start Sealer with `autonomy=observe`, verify `/api/health` returns `200 OK`.
3. **Step c — Noisy npm audit Demonstration**: Run `npm audit` in terminal showing 34 advisory paths across 7 vulnerable packages (`axios`: 23, `json5`: 1, `lodash`: 4, `minimist`: 1, `qs`: 3, `semver`: 1, `yaml`: 1).
4. **Step d — Initial Scan in Observe**: Trigger initial scan. The funnel processes all 34 advisories, classifying **2 Reachable (both P0)**, **32 Unreachable**, **0 Pending**, and **0 PRs Opened**.
5. **Step e — Inspect Lodash Grounded Evidence**: Navigate to `lodash` finding (`GHSA-35jh-r3h4-6jhm`); inspect the deterministic **P0** badge and verified code snippet at `src/index.js:16`.
6. **Step f — Switch Autonomy to Auto-Act**: Update settings to `auto-act`. Sealer autonomously creates branch `sealer/fix-lodash-4.17.21`, opens PR #13 on GitHub, polls GitHub Actions CI until passing, and marks finding as `VERIFIED`.
7. **Step g — Json5 Major Upgrade Safety Gate**: Inspect `json5` held in `PROPOSED` because upgrading `1.0.1 -> 2.2.2` crosses a SemVer MAJOR boundary. Click **Approve** to open PR #14.
8. **Step h — 1-Click Instant Revert**: Click **Revert** on `json5`. Sealer closes PR #14 on GitHub, deletes the remote branch, and transitions the finding to `REVERTED`.
9. **Step i — Rescan Idempotency (2x)**: Trigger two consecutive rescans to demonstrate that findings stay exactly at 34 with zero duplicates or state clobbering.
10. **Step j — Alerts & Leadership Weekly Digest**: Showcase real-time Discord webhook alerts with clean backticks and the Resend weekly HTML security digest email.

---

## Detailed Step-by-Step Script

### Phase 1: The Problem (0:00 – 0:45)
**Visual:** Split screen or full terminal showing the `sealer-demo-repo` folder.  
**Action:** Run command:
```bash
cd demo-repo && npm audit
```
**Output:** "found 10 vulnerabilities (1 moderate, 8 high, 1 critical)" across 34 advisory paths in 7 packages (`axios`, `json5`, `lodash`, `minimist`, `qs`, `semver`, `yaml`).

**Presenter Audio:**
> "If you maintain a modern JavaScript service, you see this every week: `npm audit` screams that your repository has 10 vulnerabilities across 34 dependency paths. 
> 
> But here's the reality: packages like `minimist`, `qs`, `semver`, and `yaml` are in your lockfile, but never imported in your application code. Other packages like `axios` have advisories for unused features. Developers end up with alert fatigue, ignore security alerts, and real zero-days slip into production.
> 
> Meet **Sealer** — the autonomous Application Security Engineer designed for small B2B SaaS teams. Sealer filters the noise and fixes what actually matters."

---

### Phase 2: The Command Center Funnel (0:45 – 1:30)
**Visual:** Browser opens to `http://localhost:8081` (Command Center).  
**Action:** Click **"Scan Now"** button. The spinner runs, and the funnel updates live.  
**Output:** Funnel displays:
- **34 Advisories Detected**
- **2 Actually Reachable** (`lodash` P0, `json5` P0)
- **32 Unreachable (0 Pending)**
- **0 PRs Opened**
- **0 CI Passing**
- Banner: *"32 of 34 advisories are unreachable in your code (0 pending) — Sealer filtered the noise. 2 need attention."*

**Presenter Audio:**
> "This is Sealer's Command Center. We start in **Observe mode** — Sealer's read-only setting.
> 
> Notice the Security Funnel: Sealer analyzed all 34 advisories reported by OSV.dev and npm across our 7 dependencies.
> First, using fast deterministic text and regex import pre-checks, it instantly identified that 4 packages are never imported anywhere in `src/`.
> Next, for imported packages, Sealer's Gemini analysis engine inspected call sites against each advisory's CVE trigger conditions.
> 
> The result? 32 false positives eliminated and 0 pending. Only 2 vulnerabilities are actually reachable: `lodash` and `json5`."

---

### Phase 3: Verifiable Evidence Grounding (1:30 – 2:30)
**Visual:** Click on **"Findings"** in the navigation header, then click the **lodash** row (`GHSA-35jh-r3h4-6jhm`).  
**Action:** Point mouse to the **Code Evidence** card and the **Deterministic Priority (P0)** badge.  
**Output:** 
- Priority: `P0` (HIGH severity, reachable with high confidence)
- File & Line: `src/index.js:16`
- Code Snippet:
  ```javascript
  const template = _.template(req.body.template, { variable: req.query.v });
  ```
- Reasoning: Explains that `req.query.v` is passed directly to `options.variable`, triggering CVE-2021-23337 command injection.

**Presenter Audio:**
> "Let's click into the `lodash` finding. Sealer doesn't give you hand-wavy AI hallucinations. It presents strict, grounded proof.
> 
> Right here on line 16 of `src/index.js`, our application passes user input from query parameter `v` into the `variable` option of `_.template`. That is the exact condition required to trigger prototype pollution and arbitrary command injection under CVE-2021-23337.
> 
> Furthermore, Sealer assigns a deterministic priority. Because this is a High severity flaw with proven reachability, our rubric classifies it as a **P0**."

---

### Phase 4: Autonomous Remediation in Auto-Act (2:30 – 3:30)
**Visual:** Navigate to **"Autonomy Settings"**, switch mode from **Observe** to **Auto-act**, click **Save**.  
**Action:** Switch back to Command Center. Sealer evaluates policy and processes the queue.  
**Output:** 
- PR opened automatically for `lodash`: `sealer/fix-lodash-4.17.21` (Pull Request #13)
- Funnel updates: **1 PR Opened**, **1 CI Passing**
- State transitions to **VERIFIED**

**Presenter Audio:**
> "Now let's see Sealer take action. We go to Autonomy Settings and switch from Observe to **Auto-act**. 
> 
> Under Auto-act, Sealer is authorized to open pull requests for patch-level fixes that carry low breaking risk. 
> 
> Sealer immediately branches off `main`, bumps `lodash` from `4.17.19` to safe version `4.17.21`, regenerates `package-lock.json`, and opens Pull Request #13 on GitHub.
> 
> But Sealer doesn't stop at opening a PR. It monitors GitHub Actions CI. Once the automated test suite passes, Sealer marks the finding as **VERIFIED**. 
> 
> And remember our golden rule: **Sealer never merges code**. The PR is ready for human review and 1-click merge."

---

### Phase 5: Guardrails — Major Upgrades & Instant Revert (3:30 – 4:15)
**Visual:** Click into Findings queue; show `json5` finding in **PROPOSED** state.  
**Action 1:** Click **"Approve"** on `json5`. Show PR #14 opened on GitHub.  
**Action 2:** Click **"Revert"** button on the `json5` finding.  
**Output:** Finding transitions to `REVERTED`. PR #14 on GitHub is immediately closed, and the remote branch `sealer/fix-json5-2.2.2` is deleted.

**Presenter Audio:**
> "What about our second vulnerability, `json5`? Even in full Auto-act mode, Sealer did *not* open a PR automatically. Why?
> 
> Because fixing this vulnerability requires upgrading `json5` from `1.0.1` to `2.2.2` — a **MAJOR** version bump that might introduce breaking changes. Sealer enforces a hard safety rule: **Major version upgrades always require explicit human approval**.
> 
> When I click 'Approve', Sealer opens PR #14. 
> 
> And if your team decides against this change? You have a 1-click **Revert** button. Clicking Revert instantly closes the GitHub PR, deletes the remote branch, and records the rollback in the audit log."

---

### Phase 6: Leadership Reporting & Conclusion (4:15 – 5:00)
**Visual:** 
1. Switch to Discord window showing `#general` notifications.
2. Switch to email client showing the **Sealer Security Digest**.  
**Output:** 
- Discord alerts showing P0 vulnerability alerts, PR created alerts, CI passed checkmarks, and PR reverted alerts with formatted code spans without unintended italics.
- HTML Email showing the 4-card funnel header, the complete reachable findings table with status tags (`CI passed ✅`, `PR reverted ↩️`), and clean `<code>` snippets.

**Presenter Audio:**
> "Finally, Sealer keeps your entire engineering team in sync without dashboard fatigue. 
> 
> Critical findings and CI milestones post directly to your team's Discord channel. 
> And every Monday morning, engineering leadership receives an executive HTML digest with complete funnel metrics and full status tracking.
> 
> Sealer transforms dependency management from noisy, ignored alerts into an autonomous, verified security workflow. 
> 
> Check out the repository on GitHub, run it against your demo repo, and let Sealer protect your codebase today."
