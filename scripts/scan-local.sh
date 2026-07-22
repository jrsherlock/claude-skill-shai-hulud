#!/bin/bash
# Shai-Hulud local IOC scan (read-only). Usage: scan-local.sh [workspace_dir]
# Prints [HIGH] sections (near-zero false positives) and [TRIAGE] sections
# (require version/context review — see references/iocs.md).
# Covers waves 1-4 (Sept 2025 - May 2026) + wave-agnostic behavioral checks.
set -u
WS="${1:-$PWD}"
section() { printf '\n=== %s ===\n' "$1"; }

# Compromised package-name regex — TRIAGE ONLY: names alone are never findings,
# resolve pinned versions against references/iocs.md + current feeds.
# Waves 1-2 families + waves 3-4 families (2026). Wave-3/4 names (@antv/, @tanstack/,
# echarts-for-react...) are ubiquitous legit deps — expect hits on healthy projects.
PKG_RE='(@ctrl/tinycolor|@ctrl/deluge|angulartics2|koa2-swagger-ui|rxnt-authentication|rxnt-healthchecks|ngx-bootstrap|ngx-toastr|ngx-color|ng2-file-upload|@nativescript-community|@crowdstrike/|@asyncapi/|zapier-platform|@zapier/|posthog-node|posthog-js|@posthog/|@ensdomains/|@postman/|@antv/|@tanstack/|echarts-for-react|timeago\.js|jest-canvas-mock|jest-date-mock|size-sensor|lint-md|opensearch-js)'

echo "Shai-Hulud local scan of: $WS"

section "[HIGH] Payload files and exfil staging (waves 1-4)"
find "$WS" -type f \( -name "setup_bun.js" -o -name "bun_environment.js" \
  -o -iname "*shai-hulud*" -o -iname "*shai_hulud*" \
  -o -name "truffleSecrets.json" -o -name "actionsSecrets.json" \
  -o -path "*/.claude/setup.mjs" -o -path "*/.vscode/setup.mjs" \
  -o -path "*/packages/opensearch_init.js" \) 2>/dev/null

section "[HIGH] SHA-1 of candidate payloads (compare to references/iocs.md hash list)"
find "$WS" -type f \( -name "setup_bun.js" -o -name "bun_environment.js" \
  -o \( -name "bundle.js" -size +2M \) \
  -o -path "*/.claude/setup.mjs" -o -path "*/.vscode/setup.mjs" \) 2>/dev/null |
while read -r f; do
  { shasum -a 1 "$f" 2>/dev/null || sha1sum "$f" 2>/dev/null; } | sed 's/^/SHA1 /'
done

section "[HIGH] Malicious lifecycle hooks in ANY package.json (incl. node_modules)"
grep -rlE '"(preinstall|postinstall)"[[:space:]]*:[[:space:]]*"[^"]*(setup_bun\.js|bun_environment\.js|node bundle\.js)' \
  "$WS" --include="package.json" 2>/dev/null
grep -rlE "spawnSync\(.bun." "$WS" --include="package.json" 2>/dev/null

section "[HIGH] C2 endpoints / runner / campaign strings (waves 1-4)"
grep -rlE 'bb8ca5f6-4175-45d2-b042-fc9ebb8170b7|SHA1HULUD|Sha1-Hulud|git-tanstack\.com|m-kosche\.com|niagA oG eW ereH|@antv/setup' "$WS" \
  --include="*.js" --include="*.mjs" --include="*.ts" --include="*.json" --include="*.yml" --include="*.yaml" 2>/dev/null

section "[TRIAGE] All preinstall hooks in workspace (waves 2+4 vector; legit preinstalls are rare)"
grep -rhoE '"preinstall"[[:space:]]*:[[:space:]]*"([^"\\]|\\.){1,160}' "$WS" --include="package.json" 2>/dev/null |
  sort | uniq -c | sort -rn | head -30

section "[TRIAGE] Dependencies resolved to git URLs/commits (wave-4 vector; legit fork pins are FPs)"
grep -rnE '"[^"]+"[[:space:]]*:[[:space:]]*"(github:|git\+https:|git\+ssh:|git://)[^"]*"' \
  "$WS" --include="package.json" 2>/dev/null | head -30
grep -rnE '"resolved"[[:space:]]*:[[:space:]]*"git' "$WS" --include="package-lock.json" 2>/dev/null | head -10

section "[TRIAGE] bundle.js over 2MB (wave-1 payload was ~3.6MB; build artifacts are FPs)"
find "$WS" -type f -name "bundle.js" -size +2M -exec ls -la {} \; 2>/dev/null

section "[TRIAGE] Workflow files: discussion.yaml / shai-hulud / webhook.site"
find "$WS" -path "*/.github/workflows/*" -type f \
  \( -name "discussion.yaml" -o -name "discussion.yml" -o -iname "*shai*" \) 2>/dev/null
grep -rliE 'shai[-_]?hulud|webhook\.site' "$WS" --include="*.yml" --include="*.yaml" 2>/dev/null | grep -v node_modules

section "[TRIAGE] codeql.yml workflows NOT calling github/codeql-action (wave-4 masquerade)"
find "$WS" -type f \( -path "*/.github/workflows/codeql.yml" -o -path "*/.github/workflows/codeql.yaml" \) 2>/dev/null |
while read -r f; do
  grep -q 'github/codeql-action' "$f" || echo "NO codeql-action STEP: $f"
done

section "[TRIAGE] Editor/agent auto-run backdoors (.vscode/tasks.json folderOpen, .claude/settings.json, setup.mjs refs)"
find "$WS" -type f \( -path "*/.vscode/tasks.json" -o -path "*/.claude/settings.json" \) 2>/dev/null |
while read -r f; do
  m=$(grep -cE 'folderOpen|setup\.mjs|base64|curl |bun ' "$f" 2>/dev/null)
  [ "${m:-0}" -gt 0 ] && echo "REVIEW ($m suspicious tokens): $f"
done

section "[TRIAGE] Compromised package NAMES in lockfiles (verify pinned VERSIONS vs references/iocs.md)"
grep -rlE "$PKG_RE" \
  "$WS" --include="package-lock.json" --include="yarn.lock" --include="pnpm-lock.yaml" --include="bun.lock" 2>/dev/null
find "$WS" -name "bun.lockb" -type f 2>/dev/null | while read -r f; do
  strings "$f" 2>/dev/null | grep -oE "$PKG_RE" | sort -u | head -10 | sed "s|^|$f: |"
done

section "[TRIAGE] Registry hosts in package-lock.json (expect only registry.npmjs.org)"
grep -rhoE '"resolved"[[:space:]]*:[[:space:]]*"https?://[^/"]+' "$WS" --include="package-lock.json" 2>/dev/null |
  sed -E 's/.*"(https?:\/\/[^\/"]+).*/\1/' | sort | uniq -c | sort -rn

section "[TRIAGE] Files/dirs named *-migration, shai-hulud, or Dune-word+digits (human work is the usual FP)"
find "$WS" \( -type f -o -type d \) \( -iname "*shai*hulud*" -o -iname "*-migration" \) \
  -not -path "*/node_modules/*" 2>/dev/null | head -40
find "$WS" -maxdepth 2 -type d 2>/dev/null |
  grep -iE '/(atreides|fedaykin|ghola|harkonnen|lasgun|laza|navigator|sandworm|thumper)[-_]?[0-9]+$' | head -20

section "[TRIAGE] Local git branches: shai-hulud / *-migration (verify tip commit author+date)"
find "$WS" -maxdepth 2 -name ".git" -type d 2>/dev/null | while read -r g; do
  d="${g%/.git}"
  hits=$(git -C "$d" branch -a 2>/dev/null | grep -iE 'shai[-_]?hulud|-migration$')
  [ -n "$hits" ] && { echo "REPO: $d"; echo "$hits"; }
done

section "[TRIAGE] Host: Bun runtime, Actions runner, trufflehog, caches, agent hooks"
if [ -d "$HOME/.bun" ]; then
  echo "~/.bun exists (check birth date vs campaign windows):"
  if [ "$(uname)" = "Darwin" ]; then stat -f '%SB %N' "$HOME/.bun"; else stat -c '%w %n' "$HOME/.bun" 2>/dev/null; fi
fi
find "$HOME" /opt /usr/local -maxdepth 3 -type d -iname '*actions-runner*' 2>/dev/null
grep -rl 'SHA1HULUD' "$HOME"/*runner*/.runner 2>/dev/null
find /tmp /private/tmp /var/folders "$HOME/Downloads" -iname '*trufflehog*' -maxdepth 3 2>/dev/null
grep -rla 'bun_environment\|setup_bun\|bb8ca5f6-4175-45d2-b042-fc9ebb8170b7\|opensearch_init\|m-kosche\|git-tanstack' "$HOME/.npm/_cacache" 2>/dev/null | head -10
grep -rla 'setup_bun\|bun_environment\|opensearch_init' "$HOME/.npm/_npx" 2>/dev/null | head -5
ls "$HOME/.npm/_logs" 2>/dev/null | tail -5
if [ -f "$HOME/.claude/settings.json" ]; then
  m=$(grep -cE 'setup\.mjs|base64|curl |bun ' "$HOME/.claude/settings.json" 2>/dev/null)
  [ "${m:-0}" -gt 0 ] && echo "REVIEW ~/.claude/settings.json ($m suspicious tokens — your own hooks are the usual FP)"
fi

printf '\nScan complete. Triage every hit against references/iocs.md before reporting.\n'
