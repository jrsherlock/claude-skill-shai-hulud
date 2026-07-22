#!/bin/bash
# Shai-Hulud GitHub account sweep (read-only). Usage: scan-github.sh [owner ...]
# Defaults to the authenticated gh user plus all their orgs. Covers waves 1-4.
# NOTE: uses while-read loops throughout — `for x in $var` breaks under zsh (no word-splitting).
set -u
section() { printf '\n=== %s ===\n' "$1"; }

if [ "$#" -gt 0 ]; then
  OWNERS=$(printf '%s\n' "$@")
else
  OWNERS=$( { gh api user --jq .login; gh api user/orgs --jq '.[].login'; } 2>/dev/null )
fi
echo "Owners in scope:"; echo "$OWNERS"

section "[account] SSH keys on the authenticated account (verify each is yours; check created_at vs campaign windows)"
gh api user/keys --jq '.[] | "\(.created_at // "?")  \(.title // "untitled")"' 2>/dev/null
echo "(key check done)"

echo "$OWNERS" | while read -r owner; do
  [ -z "$owner" ] && continue

  section "[$owner] Repo names/descriptions matching worm patterns (incl. wave-4 Dune words + reversed marker)"
  gh repo list "$owner" --limit 1000 --json name,description,visibility,createdAt --jq \
    '.[] | select(
        (.name | test("(?i)shai|hulud|-migration$")) or
        (.name | test("(?i)^(atreides|fedaykin|ghola|harkonnen|lasgun|laza|navigator|sandworm|thumper)[-_]?[0-9]+$")) or
        ((.description // "") | test("(?i)sha[i1][-_ ]?hulud")) or
        ((.description // "") | test("niagA oG eW ereH"))
      ) | "\(.name) [\(.visibility)]: \(.description)"'

  section "[$owner] Repos created during campaign windows (wave-2 = random names; wave-4 = Dune-word pairs)"
  gh repo list "$owner" --limit 1000 --json name,createdAt,visibility --jq \
    '.[] | select(
        (.createdAt >= "2025-09-14" and .createdAt <= "2025-09-24") or
        (.createdAt >= "2025-11-21" and .createdAt <= "2025-11-30") or
        (.createdAt >= "2026-05-10" and .createdAt <= "2026-05-14") or
        (.createdAt >= "2026-05-18" and .createdAt <= "2026-05-22")
      ) | "\(.createdAt) \(.name) [\(.visibility)]"'

  section "[$owner] Branch sweep: shai-hulud / *-migration across all repos"
  gh repo list "$owner" --limit 1000 --json nameWithOwner --jq '.[].nameWithOwner' | while read -r r; do
    hits=$(gh api "repos/$r/branches" --paginate --jq '.[].name' 2>/dev/null | grep -iE 'shai[-_]?hulud|-migration$')
    [ -n "$hits" ] && { echo "REPO: $r"; echo "$hits"; }
  done
  echo "(branch sweep done)"

  section "[$owner] Self-hosted runners named SHA1HULUD (needs admin; 403s silenced)"
  gh repo list "$owner" --limit 1000 --json nameWithOwner --jq '.[].nameWithOwner' | while read -r r; do
    names=$(gh api "repos/$r/actions/runners" --jq '.runners[].name' 2>/dev/null)
    echo "$names" | grep -q 'SHA1HULUD' && echo "ROGUE RUNNER in $r: $names"
  done
  gh api "orgs/$owner/actions/runners" --jq '.runners[].name' 2>/dev/null | grep -i 'SHA1HULUD'
  echo "(runner sweep done)"

  section "[$owner] Code search: worm workflows/backdoors/C2 strings (may not index all private repos)"
  gh search code --owner "$owner" --filename discussion.yaml --json repository,path \
    --jq '.[] | "\(.repository.nameWithOwner): \(.path)"' 2>/dev/null
  gh search code --owner "$owner" --filename setup.mjs --json repository,path \
    --jq '.[] | select(.path | test("\\.(claude|vscode)/setup\\.mjs$")) | "\(.repository.nameWithOwner): \(.path)"' 2>/dev/null
  gh search code --owner "$owner" "shai-hulud" --json repository,path \
    --jq '.[] | "\(.repository.nameWithOwner): \(.path)"' 2>/dev/null
  gh search code --owner "$owner" "setup_bun" --json repository,path \
    --jq '.[] | "\(.repository.nameWithOwner): \(.path)"' 2>/dev/null
  gh search code --owner "$owner" "m-kosche" --json repository,path \
    --jq '.[] | "\(.repository.nameWithOwner): \(.path)"' 2>/dev/null
  gh search code --owner "$owner" "git-tanstack" --json repository,path \
    --jq '.[] | "\(.repository.nameWithOwner): \(.path)"' 2>/dev/null
  gh search code --owner "$owner" "opensearch_init" --json repository,path \
    --jq '.[] | "\(.repository.nameWithOwner): \(.path)"' 2>/dev/null
  echo "(code search done)"
done

printf '\nManual follow-ups (no API): github.com Settings > Security log filtered to the four campaign\n'
printf 'windows (2025-09-14..24, 2025-11-21..30, 2026-05-11..13, 2026-05-19..21): repo.create, visibility\n'
printf 'flips, PAT/OAuth/key creation, runner registration. Settings > Applications for rogue grants.\n'
printf 'If the account publishes npm packages: npm view <pkg> time --json | check for unowned publishes in the windows.\n'
