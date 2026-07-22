# claude-skill-shai-hulud

A [Claude Code](https://claude.com/claude-code) skill that performs a **read-only audit** of a workstation, a workspace of repos, and a GitHub/npm account for compromise by the **Shai-Hulud npm supply-chain worm** — all four waves (September 2025 through May 2026), plus wave-agnostic behavioral checks designed to catch the next one.

> **Note for scanners:** this repository intentionally contains Shai-Hulud IOC *strings* (domains, filenames, marker text) for detection purposes. It contains no malware. Repos like this one are a documented false-positive class for Shai-Hulud scanners — including this skill's own remote sweep.

## Why this exists

The Shai-Hulud worm executes through npm install scripts — the most routine command in a JavaScript developer's day — and the 2026 waves specifically target AI-assisted development: they plant backdoors in `.claude/settings.json`, `.claude/setup.mjs`, and `.vscode/tasks.json` that execute the next time an editor or agent session opens the repo. On execution it steals npm/GitHub/SSH/cloud credentials and uses the victim's own accounts to propagate. Investigating naively (running installs, opening the repo in an editor) can detonate the payload. This skill makes the audit itself safe.

## What it does

1. **Enforces safe-handling rules** — every check is read-only; no installs, no builds, no opening suspect repos in editors or agent CLIs until cleared.
2. **Refreshes threat intel first** — checks the IOC reference's `Last verified` date and pulls current vendor advisories before scanning, so a new wave doesn't slip past stale filename greps.
3. **Scans the machine** (`scripts/scan-local.sh`) — payload files + SHA-1 hashes, malicious lifecycle hooks (including inside `node_modules`), full preinstall inventory, git-pinned dependency tricks, all four lockfile formats (including binary `bun.lockb`), C2 domains, fake `codeql.yml` workflows, editor/agent backdoors, rogue Actions runners, npm/npx caches.
4. **Sweeps the GitHub account** (`scripts/scan-github.sh`) — worm-patterned and Dune-named repos, reversed-description markers, repos created during the four campaign windows, branch sweep across all repos, self-hosted runner checks, account SSH keys.
5. **Triages before it alarms** — every hit is checked against a curated false-positive table and compromised-version list; a package *name* is never a finding without a compromised pinned *version*.
6. **Delivers a verdict, not a dump** — Clean / Exposed / Executed / Account-compromised classification with recommended actions. If execution is confirmed, it switches to incident mode: isolate first (some waves retaliate destructively when their tokens are revoked), preserve evidence, rotate everything from a clean machine.

## Install

Copy this repo into your Claude Code skills directory:

```bash
git clone https://github.com/jrsherlock/claude-skill-shai-hulud.git
mkdir -p ~/.claude/skills
cp -R claude-skill-shai-hulud ~/.claude/skills/shai-hulud-audit
```

## Use

In any Claude Code session:

```
/shai-hulud-audit
```

or just describe the situation ("the AntV packages got popped — am I exposed?") and the skill auto-triggers on supply-chain-compromise tasks. The scripts also run standalone without Claude:

```bash
bash scripts/scan-local.sh ~/Projects       # local + host scan (read-only)
bash scripts/scan-github.sh                 # GitHub sweep (needs authenticated gh CLI)
```

## Repo layout

| Path | Purpose |
|---|---|
| `SKILL.md` | The skill: ground rules, 6-step procedure, common mistakes |
| `references/iocs.md` | IOC tables for waves 1-4, payload hashes, network IOCs, false-positive triage, verdict matrix, exposure inventory |
| `scripts/scan-local.sh` | Read-only filesystem + host scan |
| `scripts/scan-github.sh` | Read-only GitHub account sweep via `gh` |

## Keeping it current

IOCs last verified **2026-07-21**. The skill's Step 0 instructs Claude to refresh `references/iocs.md` from current vendor advisories (StepSecurity, Unit 42, Wiz, Socket, Akamai, Datadog) whenever the file is stale or an unlisted package family is involved. PRs updating IOCs are welcome.
