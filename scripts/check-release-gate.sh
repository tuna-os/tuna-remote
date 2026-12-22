#!/usr/bin/env bash
# Refuse a release until docs/security-review-gate.md is signed off for this code.
#
# Prints every unmet condition and exits non-zero. Anything it cannot read counts as
# unmet. Needs the full git history. See "Enforcement" in that document.
set -euo pipefail
export LC_ALL=C
cd "$(git rev-parse --show-toplevel)"

doc=docs/security-review-gate.md
approver=hanthor
min_items=9
manifest=packaging/flatpak/flathub/org.tunaos.Remote.yml

# Matched against the lower-cased reviewer model and family. Names of the families that
# wrote code here ("Code authorship" in the document); add any family that joins them.
authors='claude|anthropic|gemini|google|(^|[^a-z])(opus|sonnet|haiku|fable)([^a-z]|$)'
# No letter at all, template marks, or a word that stands for "not filled in".
placeholder='^[^a-z]*$|[<>]|__|^x+$|(^|[^a-z])(tbd|tbc|todo|fixme|n/a|none|unknown|pending|placeholder)([^a-z]|$)'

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

# Every list item that starts with a bracket is a checklist item, whatever its marker or
# box; only '- [x] ' at the start of a line is ticked.
items=$(count '^[[:space:]>]*(([-*+]|[0-9]+[.)])[[:space:]]*)+[[]')
ticked=$(count '^- [[]x[]] ')
unticked=$((items - ticked))
if ((unticked > 0)); then
  fail "$unticked unticked checklist item(s); a ticked one starts with '- [x] '"
fi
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

for name in 'Agent reviewer model' 'Agent reviewer family'; do
  field "$name"
  if [[ -z $value ]]; then
    continue
  elif [[ ${value,,} =~ $authors ]]; then
    fail "'$name' is '$value', from a model family that wrote the code under review"
  elif [[ ${value,,} =~ $placeholder ]]; then
    fail "'$name' is '$value', a placeholder"
  fi
done

field 'Final approver'
if [[ -n $value && $value != "$approver" ]]; then
  fail "the final approver is '$value', must be $approver"
fi

# Dates are compared in UTC with a day of slack, for approvers in other time zones.
day=86400
field 'Final approval date'
approved=
if [[ -z $value ]]; then
  :
elif ! { [[ $value =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] &&
  approved=$(date -u -d "$value" +%s 2>/dev/null); }; then
  approved=
  fail "the final approval date '$value' is not a YYYY-MM-DD date"
elif ((approved > $(date -u +%s) + day)); then
  fail "the final approval date $value is in the future"
fi

# manifest_at <commit>: the Flathub manifest without its well-formed release pin.
manifest_at() {
  git cat-file blob "$1:$manifest" 2>/dev/null | sed -E \
    -e 's/^( +tag:) v[0-9][0-9A-Za-z.-]*$/\1/' \
    -e 's/^( +commit:) [0-9a-f]{40}$/\1/'
}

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
  # The approval date stands for a whole day, hence two days with the slack.
  reviewed=$(git show -s --format=%ct "$sha")
  if [[ -n $approved ]] && ((approved + 2 * day <= reviewed)); then
    fail "the final approval date is before the reviewed commit was made"
  fi

  # --no-renames lists both ends of a move, so code moved into docs/ still shows up.
  changed=$(git -c core.quotePath=false diff --name-only --no-renames "$sha" HEAD --)
  while IFS= read -r path; do
    case $path in
      '' | docs/* | README.md | packaging/flatpak/flathub/README.md | \
        packaging/flatpak/org.tunaos.Remote.metainfo.xml) ;;
      "$manifest")
        if ! before=$(manifest_at "$sha") || ! after=$(manifest_at HEAD) ||
          [[ $before != "$after" ]]; then
          fail "changed since the reviewed commit, beyond the tag and commit values: $path"
        fi
        ;;
      *) fail "changed since the reviewed commit: $path" ;;
    esac
  done <<<"$changed"
fi
finish
