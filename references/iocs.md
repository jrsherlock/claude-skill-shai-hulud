# Shai-Hulud IOC Reference

> **Last verified: 2026-07-21.** If this date is more than ~30 days old, or the campaign
> you're auditing involves a package family not listed here, refresh from current vendor
> advisories BEFORE trusting these tables (SKILL.md Step 0). Waves have shipped roughly
> quarterly with new filenames, domains, and repo-naming schemes.

## Campaign summary — 2025 waves

| | Wave 1 "Shai-Hulud" | Wave 2 "Sha1-Hulud: The Second Coming" |
|---|---|---|
| Live window | 2025-09-14 → ~09-23 (bulk 09-15/16) | 2025-11-21 ~03:16 UTC → 11-24 (cleanup → 11-26) |
| Hook | `"postinstall": "node bundle.js"` | `"preinstall": "node setup_bun.js"` |
| Payload | `bundle.js` ~3.6 MB webpack bundle | `setup_bun.js` installs Bun → runs `bun_environment.js` (~10 MB, obfuscated) |
| Secrets sweep | TruffleHog (downloaded at runtime) | TruffleHog + cloud metadata (IMDS 169.254.169.254) |
| Exfil | Public repo named `Shai-Hulud` with double-base64 `data.json`; workflow POST to `webhook.site/bb8ca5f6-4175-45d2-b042-fc9ebb8170b7` | Public repos with RANDOM names, description `Sha1-Hulud: The Second Coming`, containing `cloud.json`, `contents.json`, `environment.json`, `truffleSecrets.json`, `actionsSecrets.json` (double-base64) |
| Repo abuse | Private repos flipped public as `<name>-migration`, description `Shai-Hulud Migration`; branch `shai-hulud`; workflow `.github/workflows/shai-hulud-workflow.yml` | Registers workstation as self-hosted Actions runner named `SHA1HULUD`; drops `.github/workflows/discussion.yaml` (triggers on discussion events, runs encoded payloads) |
| Propagation | Republishes up to ~20 of victim's npm packages, patch-bumped | Up to ~100 of victim's packages |
| Destructive | — | Dead-man's switch: wipes writable `$HOME` files if it can't auth to GitHub AND npm |

## Campaign summary — 2026 waves

| | Wave 3 "Mini Shai-Hulud" | Wave 4 "Shai-Hulud: Here We Go Again" (AntV) |
|---|---|---|
| Live window | 2026-05-11 → 05-12 (exfil repos appeared 05-12, taken down same day) | 2026-05-19 UTC, two bursts: 01:56 and 02:06 |
| Initial access | CI cache poisoning + GitHub Actions OIDC abuse; token scraping from runner memory (no stolen npm token needed) | Stolen publish tokens (classic) |
| Hook / vector | Injected loader `packages/opensearch_init.js`; backdoors `.claude/setup.mjs`, `.vscode/setup.mjs`, `.vscode/tasks.json` (auto-run on folder open), `.claude/settings.json` hooks | `"preinstall": "node -e \"require('child_process').spawnSync('bun',['run','index.js'],{stdio:'inherit'})\""` — OR no hook at all: `optionalDependencies` git-pinned, e.g. `"@antv/setup": "github:antvis/G2#<commit>"` |
| C2 / exfil | `git-tanstack.com:443/router` (encrypted); falls back to GitHub repo commits when C2 blocked; exfil starts at ~100 KB collected | POST to `t.m-kosche.com` path `/api/public/otel/v1/traces`; GitHub API dead-drop with fake UA `python-requests/2.31.0` |
| Repo abuse | Repos created under victim accounts 05-12 | Repo PAIRS named with Dune words + random digits: atreides, fedaykin, ghola, harkonnen, lasgun, laza, navigator, sandworm, thumper; description is the REVERSED marker `niagA oG eW ereH :duluH-iahS` |
| Secrets sweep | Adds `~/.terraform.d/credentials.tfrc.json`, Docker `/var/lib/docker/containers/*/config.v2.json`, k8s `/var/run/secrets/kubernetes.io/serviceaccount/token`, `~/.bitcoin/wallet.dat`, `~/.ssh/known_hosts` | TruffleHog-style sweep as before |
| Notable | Passes SLSA attestation checks; dead-man switch retaliates when tokens are revoked; malware source published 05-12 | Backdoor file set identical to wave 3 (`.claude/`, `.vscode/`); malicious workflow masquerades as `.github/workflows/codeql.yml` |
| Families | TanStack dependency tree, `opensearch-js`, Mistral AI and UiPath packages | 100+ `@antv/*` plus `echarts-for-react`, `timeago.js`, `jest-canvas-mock`, `jest-date-mock`, `size-sensor`, `lint-md` variants |

## Known payload hashes (SHA-1) — compare against scan-local.sh hash output

Wave 2 (`setup_bun.js` / `bun_environment.js` variants, per SentinelOne):

```
3d7570d14d34b0ba137d502f042b27b0f37a59fa
d60ec97eea19fffb4809bc35b91033b52490ca11
8de87cf4fbdd1b490991a1ceb9c1198013d268c2
f37c6179739cf47e60280dd78cb1a86fd86a2dcf
91429fbfef99fa52b6386d666e859707a07844b2
ba08d2fcc6cd1c16e4022c5b7af092a4034ceedc
```

No public hashes for waves 3/4 as of last verification — match those by path + content instead.

## Network IOCs

| Indicator | Wave | Notes |
|---|---|---|
| `webhook.site/bb8ca5f6-4175-45d2-b042-fc9ebb8170b7` | 1 | Workflow exfil POST |
| `git-tanstack.com` (`:443/router`) | 3 | Typosquat of TanStack; encrypted C2 |
| `t.m-kosche.com` `/api/public/otel/v1/traces` | 4 | Fake OTel telemetry path |
| UA `python-requests/2.31.0` → GitHub API | 4 | Dead-drop traffic; UA alone is NOT a finding (any Python script) — only with the domain/dead-drop pattern |

## Headline compromised packages (verify pinned versions; full lists ~500 wave-1 / ~800 wave-2 / 100+ wave-4)

Wave 1: `@ctrl/tinycolor@4.1.1/4.1.2`, `@ctrl/deluge@7.2.1/7.2.2`, `angulartics2@14.1.1/14.1.2`, `koa2-swagger-ui@5.11.1/5.11.2`, `ngx-toastr@19.0.1/19.0.2`, `ngx-bootstrap@18.1.4/19.0.3/20.0.3-20.0.6`, `ng2-file-upload@7.0.2/7.0.3`, `rxnt-authentication@0.0.3-0.0.6`, `@nativescript-community/*`, `@crowdstrike/*` family.

Wave 2: `posthog-js@1.297.3`, `posthog-node@4.18.1/5.11.3/5.13.3`, `@posthog/*`, `zapier-platform-core` + `@zapier/*`, `@ensdomains/*`, `@asyncapi/*` (Nov-21 releases), `@postman/tunnel-agent@0.6.4`, AsyncAPI CLI.

Wave 3: TanStack dependency tree, `opensearch-js`, Mistral AI and UiPath packages (May-11/12 releases — pull exact name@version list from current feeds).

Wave 4: `@antv/*` (100+ packages), `echarts-for-react`, `timeago.js`, `jest-canvas-mock`, `jest-date-mock`, `size-sensor`, `lint-md` variants (May-19 01:56/02:06 UTC releases — pull exact list from current feeds).

Authoritative feeds: `Cobenian/shai-hulud-detect` (merged name@version list), plus Wiz / Socket / Aikido / Unit 42 / Datadog / StepSecurity / Akamai advisories. Pull the current list when auditing — do not rely on the examples above being complete.

## False-positive triage (observed in practice)

| Match | Benign explanation | How to confirm |
|---|---|---|
| Package name in lockfile (e.g. `posthog-js`, `@antv/g2`, `@tanstack/react-query`) | Version outside compromised releases; wave-3/4 families are ubiquitous legit deps | Resolve exact pinned version; lockfiles win over semver ranges |
| Pinned version 404s on registry | NOT a false positive — npm removed compromised releases | Treat as "exposed"; check caches/`_logs` for whether it ever installed |
| `*-migration` branch (e.g. `vercel-migration`, `feature/azure-builder-migration`) | Human-named migration work | `git log -1` tip commit: known author, meaningful message, date outside windows |
| `supabase/.temp/storage-migration` | Supabase CLI temp artifact | Path pattern alone is sufficient |
| `webhook.site` in YAML/data files | Threat-intel content (e.g. MITRE ATT&CK library data) | Context is prose/description, not executable workflow |
| Large `bundle.js` | App build artifact (webpack/dist output) | Not referenced by any install script; lacks worm strings; SHA-1 not in hash list |
| `.vscode/tasks.json` present | Ubiquitous legit editor config; `folderOpen` auto-tasks also have legit uses | Malicious version shells out to node/bun/curl/base64 or references `setup.mjs` — judge by content |
| `codeql.yml` workflow | GitHub's standard CodeQL starter workflow name | Legit one calls `github/codeql-action/*` steps; malicious one runs encoded shell |
| Dependency pinned to `github:` URL | Devs legitimately pin forks/commits | Does the repo match the dep name? (worm used `github:antvis/G2#<sha>` under the fake name `@antv/setup`); is the commit in the repo's real history? |
| `python-requests/2.31.0` UA in logs | Any legitimate Python script | Only a signal combined with `m-kosche.com` or GitHub dead-drop pattern |
| trufflehog binary present | Security practitioner's own tooling | Homebrew Cellar / `~/go/bin` path, install date, shell history |
| `discussion.yaml` workflow | Legit discussions automation | Content: malicious version runs base64-decoded shell / posts `toJSON(secrets)` |
| Shai-Hulud strings in docs/canary repos | Research notes, detector rules, intentional canaries | File is prose; repo remote is research/canary |
| Failed installs after registry takedown | 404 / integrity errors, nothing executed | npm `_logs` show the failure |

## Verdict matrix

| Evidence | Classification | Action |
|---|---|---|
| No hits anywhere | Clean | Harden: `npm config set ignore-scripts true`, lockfile pinning, minimum-release-age |
| Bad version pinned but never installed while live; caches clean | Exposed, not executed | Purge lockfile entry, clean reinstall of fixed version, document |
| Payload files present / cache blobs / in-window install logs / backdoor configs planted | Executed | ISOLATE + image FIRST (waves 2/3 retaliate on token revocation — rotate from a clean machine). Rotate ALL credentials in Exposure list; wipe node_modules + caches; remove `.claude`/`.vscode` backdoors; provider-side log review |
| GitHub-side artifacts (repos/branches/workflows/runner/keys) | Executed + active account compromise | All above + preserve-then-delete exfil repos, remove branches/workflows/runner, revoke PATs/OAuth/SSH keys, re-privatize flipped repos, check own npm packages for worm publishes, notify downstream |

## Exposure inventory (presumed stolen if execution confirmed)

`~/.npmrc` token; `~/.config/gh/hosts.yml` oauth_token; `~/.ssh/*` keys + `known_hosts` (target map); `~/.gitconfig` credential helpers; `~/.aws/*`, `~/.config/gcloud/*`, `~/.azure/*`; `~/.terraform.d/credentials.tfrc.json`; `~/.docker/config.json` + Docker container configs (`/var/lib/docker/containers/*/config.v2.json`); k8s serviceaccount tokens (`/var/run/secrets/kubernetes.io/serviceaccount/token`); `~/.bitcoin/wallet.dat` and similar wallets; shell-exported KEY/TOKEN/SECRET vars in rc files; every project `.env*` (find them: `find <ws> -maxdepth 3 -name '.env*' -not -path '*/node_modules/*'`); cloud metadata credentials if run in cloud.

## Sources

Waves 1-2: Sysdig, Checkmarx, ReversingLabs, Securelist, Unit 42, Datadog Security Labs, SentinelOne (wave-2 hashes), Aikido, Check Point.
Waves 3-4: Akamai ("Mini Shai-Hulud: The Worm Returns and Goes Public"), StepSecurity ("Shai-Hulud: Here We Go Again — AntV ecosystem"), Semgrep, Trend Micro, Orca.
Search "Shai-Hulud npm worm" + vendor name for current advisory URLs.
