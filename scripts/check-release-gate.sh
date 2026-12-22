#!/usr/bin/env bash
# Refuse a release until docs/security-review-gate.md is signed off for this code.
#
# Prints every unmet condition and exits non-zero. Anything it cannot read counts as
# unmet. Needs the full git history. See "Enforcement" in that document.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

doc=docs/security-review-gate.md
approver=hanthor
min_items=9

unmet=0
fail() {
  if ((!unmet)); then echo "release gate: NOT met ($doc)" >&2; fi
  unmet=1
  printf '  - %s\n' "$1" >&2
}
finish() {
  if ((unmet)); then exit 1; fi
  echo 'release gate: met'
  exit 0
}

if [[ ! -f $doc ]]; then
  fail "$doc not found"
  finish
fi

section=$(awk '/^## / { on = ($0 ~ /^## Review checklist & sign-off[[:space:]]*$/) } on' "$doc")
if [[ -z $section ]]; then
  fail "the 'Review checklist & sign-off' section is missing"
  finish
fi

# count <extended regex>: matching lines in the section.
count() { awk -v re="$1" '$0 ~ re { n++ } END { print n + 0 }' <<<"$section"; }

unticked=$(count '^[[:space:]]*[-*+][[:space:]]+[[][[:space:]]*[]]')
ticked=$(count '^- [[]x[]] ')
if ((unticked > 0)); then fail "$unticked unticked checklist item(s)"; fi
if ((ticked < min_items)); then fail "$ticked ticked items, need at least $min_items"; fi

# field <name>: put the value of '- <name>: <value>' in $value; empty if not usable.
field() {
  local lines
  value=
  lines=$(count "^- $1:")
  if ((lines != 1)); then
    fail "expected one '$1' line, found $lines"
    return
  fi
  value=$(sed -nE "s/^- $1:[[:space:]]*(.*[^[:space:]])?[[:space:]]*\$/\\1/p" <<<"$section")
  if [[ -z $value ]]; then fail "'$1' is empty"; fi
}

field 'Agent reviewer model'
field 'Agent reviewer family'

field 'Final approver'
if [[ -n $value && $value != "$approver" ]]; then
  fail "the final approver is '$value', must be $approver"
fi

field 'Final approval date'
if [[ -n $value ]] && ! { [[ $value =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] &&
  date -d "$value" >/dev/null 2>&1; }; then
  fail "the final approval date '$value' is not a YYYY-MM-DD date"
fi

field 'Commit SHA reviewed'
sha=$value
if [[ -z $sha ]]; then
  finish
elif [[ ! $sha =~ ^[0-9a-f]{40}$ ]]; then
  fail "the reviewed SHA '$sha' is not a full 40-character lowercase commit SHA"
elif [[ $(git cat-file -t "$sha" 2>/dev/null) != commit ]]; then
  fail "the reviewed SHA $sha is not a commit in this repository"
elif ! git merge-base --is-ancestor "$sha" HEAD; then
  fail "the reviewed SHA $sha is not an ancestor of HEAD"
else
  # --no-renames lists both ends of a move, so code moved into docs/ still shows up.
  changed=$(git -c core.quotePath=false diff --name-only --no-renames "$sha" HEAD --)
  while IFS= read -r path; do
    case $path in
      '' | docs/* | README.md | packaging/flatpak/flathub/* | \
        packaging/flatpak/org.tunaos.Remote.metainfo.xml) ;;
      *) fail "changed since the reviewed commit: $path" ;;
    esac
  done <<<"$changed"
fi
finish
