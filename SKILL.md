---
name: shai-hulud-audit
description: Use when checking a workstation, workspace of repos, or GitHub/npm account for Shai-Hulud npm supply-chain worm compromise (any wave, 2025-2026) — after npm supply-chain attack news, when a dependency family is reported compromised (posthog, @asyncapi, zapier, @ensdomains, @ctrl/, @crowdstrike/, @antv/, TanStack, echarts-for-react, opensearch), or when suspicious preinstall/postinstall hooks, setup_bun.js, bun_environment.js, oversized bundle.js, .claude/ or .vscode/ setup.mjs backdoors, discussion.yaml or fake codeql.yml workflows, shai-hulud branches, Dune-named repos (atreides/fedaykin/ghola + digits), or unexpected -migration repos/branches appear.
---

# Shai-Hulud Worm Audit

## Overview

Read-only audit for all known Shai-Hulud campaigns:

| Wave | Window | Signature |
|---|---|---|
| 1 "Shai-Hulud" | Sept 2025 | `postinstall: node bundle.js` (~3.6 MB) |
| 2 "The Second Coming" | Nov 2025 | `preinstall: node setup_bun.js` → `bun_environment.js` |
| 3 "Mini Shai-Hulud" | May 2026 | CI-cache/OIDC entry; `.claude/` + `.vscode/` `setup.mjs` backdoors; C2 `git-tanstack.com` |
| 4 "Here We Go Again" (AntV) | May 2026 | preinstall spawns `bun`; git-pinned `optionalDependencies`; fake `codeql.yml`; C2 `t.m-kosche.com` |

Covers local filesystem, dependency graphs, host persistence, and the GitHub account side. The campaign is ongoing — assume waves newer than this file exist (Step 0).

Ground rules:

* Never run `npm/yarn/pnpm/bun install`, builds, or `npx` inside audited projects — install scripts are the execution vector. Every check is read-only.
* Never open an audited repo in VS Code or launch an agent CLI inside it before it's cleared: waves 3/4 plant `.vscode/tasks.json` (auto-runs on folder open) and `.claude/settings.json` hooks. Inspect from a plain terminal only.

## Procedure

0. Refresh intel: check the `Last verified` date at the top of `references/iocs.md`. If it's more than ~30 days old, or the reported package family isn't in its tables, web-search current advisories (StepSecurity, Unit 42, Wiz, Socket, Akamai, Datadog + "Shai-Hulud") and update `iocs.md` BEFORE scanning. A new wave with new filenames and domains has shipped roughly every quarter; the filename/domain greps only catch what's in the IOC list — the behavioral checks (preinstall inventory, git-pinned deps, editor backdoors) are the wave-agnostic safety net.
1. Local scan: `bash scripts/scan-local.sh [workspace_dir]` — payload filenames + SHA-1 hashes, malicious lifecycle hooks (including inside `node_modules`), bun-spawning preinstalls, git-pinned dependencies, oversized `bundle.js`, lockfile package names (including `bun.lockb` via `strings`), C2 domains, workflow files (including fake `codeql.yml`), editor/agent backdoors (`.vscode/tasks.json`, `.claude/settings.json`, `setup.mjs`), `-migration`/`shai-hulud` names, git branches, exfil staging files, plus host checks (`~/.bun` age, rogue Actions runner, npm/npx caches, `~/.claude/settings.json` hooks).
2. Remote sweep: `bash scripts/scan-github.sh [owner ...]` — worm-pattern and Dune-pattern repo names, reversed-description marker, campaign-window repo creations (all four windows), branch sweep, workflow/backdoor code search, registered runners, account SSH keys. Defaults to the authenticated `gh` user plus their orgs.
3. Triage every hit against `references/iocs.md` — IOC tables, compromised-version list, hash list, and the false-positive table. Package names in lockfiles are only findings if the pinned version matches a compromised release. A pinned version that now 404s on the registry is itself a signal (npm removed compromised releases) — check caches and `_logs` for whether it ever actually installed. `-migration` and Dune-word names are only findings if not explainable as human work (check tip-commit author/date or repo creation context).
4. Verdict + report. Use the verdict matrix in `references/iocs.md`. Report as a table — `| Location | Status (Clean/Infected/Warning) | Trigger/File Found | Recommended Action |` — "Location" because findings include host paths and GitHub-account artifacts, not just repos. List investigated-and-cleared matches with their benign explanation, then summary counts (total scanned / clean / flagged).
5. If execution is confirmed: stop and treat as incident. ISOLATE FIRST — image/quarantine the host before revoking anything: wave 2's dead-man switch wipes writable `$HOME` when it can't auth to GitHub AND npm, and wave 3 retaliates when its tokens are revoked. Rotate credentials from a clean machine, never the infected one. Full credential inventory in `references/iocs.md` § Exposure is presumed stolen; preserve exfil repos for forensics before deleting; check the victim's own npm packages for worm-published versions (`npm view <pkg> time --json`).

## Common Mistakes

* zsh word-splitting: `for r in $repos` silently iterates ONCE under zsh. The scripts use `while read` loops; keep that if you modify them.
* Flagging names, not versions: `posthog-js` in a lockfile is not a finding; `posthog-js@1.297.3` is. Always resolve the pinned version. This matters double for the wave-4 families (`@antv/*`, `@tanstack/*`, `echarts-for-react`) — they're extremely common legitimate deps.
* Hook-only tunnel vision: wave 4 also shipped via `optionalDependencies` pinned to a git commit (`github:antvis/G2#<sha>` masquerading as `@antv/setup`) — a package with no lifecycle hook at all can still be the vector. Check git-URL deps.
* Filename-only matching: payloads get renamed between waves. Hash candidates (scan-local.sh prints SHA-1) against `iocs.md`, and lean on the behavioral checks: any preinstall executing shipped JS or spawning `bun`.
* Trusting legit-looking workflow names: wave 4's malicious workflow is `codeql.yml`. Judge workflows by content — a real one calls `github/codeql-action/*`; the fake runs encoded shell.
* Skipping `node_modules`: infected packages live there; the trojanized hook is in the installed package's own `package.json`. Scan it.
* Trusting `gh search code`: code search doesn't reliably index all private repos — the branch sweep and repo listing are the authoritative remote checks.
* Deleting evidence: exfil repos enumerate exactly what leaked (double-base64). Copy before removing.
* Auto-executing configs while auditing: opening the repo in VS Code or launching Claude Code inside it can fire the planted backdoor. Terminal-only until cleared.
* Pentester workstations: trufflehog binaries, Shai-Hulud writeups, and canary repos are often legitimate tooling — triage by path, date, and remote before flagging.
