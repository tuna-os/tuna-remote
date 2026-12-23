#!/usr/bin/env bash
# Tests for check-release-gate.sh. Builds throwaway git repositories in a temporary
# directory; the fixtures come from the real gate document and Flathub manifest, so a
# format change there that the gate cannot read fails here.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
gate=$here/check-release-gate.sh
doc=docs/security-review-gate.md
flathub=packaging/flatpak/flathub
manifest=$flathub/org.tunaos.Remote.yml
now=$(date -u +%s)
# day <offset>: the UTC date that many days from now.
day() { date -u -d "@$((now + $1 * 86400))" +%F; }
today=$(day 0)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Keep the caller's git environment and configuration (signing, hooks) out.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null

failed=0
ok() { printf 'ok    %s\n' "$1"; }
bad() {
  printf 'FAIL  %s\n' "$1"
  sed 's/^/      /' "$work/out"
  failed=1
}

run_gate() { (cd "$1" && "$gate") >"$work/out" 2>&1; }

# expect_pass <name> <repo>
expect_pass() {
  if run_gate "$2"; then ok "$1"; else bad "$1 (expected a pass)"; fi
}

# expect_fail <name> <repo> <text the message must contain>
expect_fail() {
  if run_gate "$2"; then
    bad "$1 (expected a failure)"
  elif grep -qF -- "$3" "$work/out"; then
    ok "$1"
  else
    bad "$1 (failed without saying '$3')"
  fi
}

# The real document with every box unticked and every value to fill in left empty.
sed -E \
  -e 's/^- \[x\]/- [ ]/' \
  -e 's/^(- (Agent reviewer model|Agent reviewer family|Commit SHA reviewed|Final approval date):).*/\1/' \
  "$root/$doc" >"$work/unsigned.md"

commit() { git -C "$1" add -A && git -C "$1" commit -q -m "$2"; }

# new_repo <name>: one commit with code and the unsigned document. Sets $repo and $sha.
new_repo() {
  repo=$work/$1
  mkdir -p "$repo/docs" "$repo/crates/app" "$repo/$flathub"
  git init -q -b main "$repo"
  git -C "$repo" config user.name 'Release Gate Test'
  git -C "$repo" config user.email 'release-gate@example.invalid'
  echo 'fn main() {}' >"$repo/crates/app/main.rs"
  echo 'version' >"$repo/Cargo.toml"
  cp "$work/unsigned.md" "$repo/$doc"
  cp "$root/$manifest" "$repo/$manifest"
  commit "$repo" 'code under review'
  sha=$(git -C "$repo" rev-parse HEAD)
}

# sign <sha>: fill in the document of $repo and commit it.
sign() {
  sed -E \
    -e 's/^- \[ \]/- [x]/' \
    -e 's/^(- Agent reviewer model:).*/\1 example-model-1/' \
    -e 's/^(- Agent reviewer family:).*/\1 Example/' \
    -e "s/^(- Commit SHA reviewed:).*/\\1 $1/" \
    -e "s/^(- Final approval date:).*/\1 $today/" \
    "$work/unsigned.md" >"$repo/$doc"
  commit "$repo" 'sign off'
}

# edit <sed expression> [file]: change the document, or another file, of $repo and
# commit it. An expression that changes nothing fails the commit and so the tests.
edit() {
  sed -E -i -e "$1" "$repo/${2:-$doc}"
  commit "$repo" "edit ${2:-$doc}"
}

new_repo unsigned
expect_fail 'unsigned document' "$repo" 'unticked'

new_repo signed
sign "$sha"
expect_pass 'signed document, only docs changed since' "$repo"

new_repo release-metadata
sign "$sha"
echo notes >"$repo/README.md"
echo steps >"$repo/$flathub/README.md"
echo release >"$repo/packaging/flatpak/org.tunaos.Remote.metainfo.xml"
commit "$repo" 'release metadata'
expect_pass 'release metadata changed after the review' "$repo"

new_repo manifest-bump
sign "$sha"
edit "s/^( +tag:).*/\\1 v9.8.7/; s/^( +commit:).*/\\1 $sha/" "$manifest"
expect_pass 'Flathub manifest: tag and commit bumped' "$repo"

# manifest_edit <name> <sed expression>: an edit the review has to cover.
manifest_edit() {
  new_repo "manifest-${1// /-}"
  sign "$sha"
  edit "$2" "$manifest"
  expect_fail "Flathub manifest: $1" "$repo" "$manifest"
}
manifest_edit 'finish-args changed' 's/--share=network/--filesystem=host/'
manifest_edit 'finish-args added with a bump' \
  's/^( +tag:).*/\1 v9.8.7/; s/^( +)- --share=network/&\n\1- --filesystem=host/'
manifest_edit 'source URL changed' 's/^( +url:).*/\1 https:\/\/example.invalid\/x.git/'
manifest_edit 'build command changed' 's/cargo --offline build/cargo build/'
manifest_edit 'commit is not a SHA' 's/^( +commit:).*/\1 main/'
manifest_edit 'tag is not a version' 's/^( +tag:).*/\1 main/'
manifest_edit 'commit line removed' '/^ +commit:/d'

new_repo manifest-deleted
sign "$sha"
git -C "$repo" rm -q "$manifest"
commit "$repo" 'delete the manifest'
expect_fail 'Flathub manifest: deleted' "$repo" "$manifest"

new_repo flathub-file
sign "$sha"
echo patch >"$repo/$flathub/extra.patch"
commit "$repo" 'add a file next to the manifest'
expect_fail 'new file next to the Flathub manifest' "$repo" "$flathub/extra.patch"

new_repo one-unticked
sign "$sha"
edit '0,/^- \[x\]/s//- [ ]/'
expect_fail 'one unticked box' "$repo" 'unticked'

# The nine standard items stay ticked; one more is there in another form.
n=0
for item in '- [~] extra' '1. [ ] extra' '2) [ ] extra' '1. [x] extra' '* [ ] extra' \
  '  - [ ] extra' '> - [ ] extra' '- [] extra' '- [X] extra' '- [TODO] extra' '-[ ] extra'; do
  new_repo "item-$((++n))"
  sign "$sha"
  edit "0,/^- \\[x\\]/s//$item\\n&/"
  expect_fail "extra item: $item" "$repo" 'unticked'
done

new_repo item-removed
sign "$sha"
edit '0,/^- \[x\]/{/^- \[x\]/d}'
expect_fail 'a checklist item removed' "$repo" 'ticked items'

for field in 'Agent reviewer model' 'Agent reviewer family' 'Commit SHA reviewed' \
  'Final approver' 'Final approval date'; do
  new_repo "empty-${field// /-}"
  sign "$sha"
  edit "s/^(- $field:).*/\\1/"
  expect_fail "empty field: $field" "$repo" "'$field' is empty"
done

new_repo field-missing
sign "$sha"
edit '/^- Agent reviewer family:/d'
expect_fail 'a field line removed' "$repo" "'Agent reviewer family'"

new_repo field-twice
sign "$sha"
edit 's/^- Final approval date:.*/&\n&/'
expect_fail 'a field given twice' "$repo" "'Final approval date'"

# bad_reviewer <field> <value> <text the message must contain>
bad_reviewer() {
  new_repo "reviewer-$((++n))"
  sign "$sha"
  edit "s|^(- $1:).*|\\1 $2|"
  expect_fail "$1: $2" "$repo" "$3"
}
for field in 'Agent reviewer model' 'Agent reviewer family'; do
  for value in ________ TBD tbd. 'TODO: fill in' N/A none unknown '<name>' '?' - xxx; do
    bad_reviewer "$field" "$value" 'placeholder'
  done
done

# Any family may review, including those that wrote code here.
for reviewer in 'claude-opus-5-6 Claude' 'gemini-3 Gemini'; do
  new_repo "reviewer-$((++n))"
  sign "$sha"
  edit "s/^(- Agent reviewer model:).*/\\1 ${reviewer% *}/; s/^(- Agent reviewer family:).*/\\1 ${reviewer#* }/"
  expect_pass "reviewer from an author's family: $reviewer" "$repo"
done

# A name that only looks like a placeholder.
new_repo reviewer-lookalike
sign "$sha"
edit 's/^(- Agent reviewer model:).*/\1 octopus-nonesuch-3.1/'
expect_pass 'reviewer name that contains a placeholder word' "$repo"

new_repo date-tomorrow
sign "$sha"
edit "s/^(- Final approval date:).*/\\1 $(day 1)/"
expect_pass 'approved tomorrow in UTC, today further east' "$repo"

for date in 2099-01-01 "$(day 3)"; do
  new_repo "date-$date"
  sign "$sha"
  edit "s/^(- Final approval date:).*/\\1 $date/"
  expect_fail "approved in the future: $date" "$repo" 'in the future'
done

new_repo date-before-review
sign "$sha"
edit "s/^(- Final approval date:).*/\\1 $(day -3)/"
expect_fail 'approved before the reviewed commit was made' "$repo" 'before the reviewed commit'

for date in 31-01-2026 2026-02-30; do
  new_repo "date-$date"
  sign "$sha"
  edit "s/^(- Final approval date:).*/\\1 $date/"
  expect_fail "bad date: $date" "$repo" 'YYYY-MM-DD'
done

new_repo other-approver
sign "$sha"
edit 's/^(- Final approver:).*/\1 somebody/'
expect_fail 'another final approver' "$repo" 'must be hanthor'

new_repo short-sha
sign "${sha:0:12}"
expect_fail 'abbreviated SHA' "$repo" '40-character'

new_repo unknown-sha
sign 0123456789012345678901234567890123456789
expect_fail 'unknown SHA' "$repo" 'not a commit in this repository'

new_repo non-ancestor
git -C "$repo" checkout -q -b side
echo side >"$repo/docs/side.md"
commit "$repo" 'side branch'
side=$(git -C "$repo" rev-parse HEAD)
git -C "$repo" checkout -q main
sign "$side"
expect_fail 'SHA that is not an ancestor' "$repo" 'not an ancestor'

new_repo code-changed
sign "$sha"
echo '// later' >>"$repo/crates/app/main.rs"
commit "$repo" 'change code after the review'
expect_fail 'crates/ changed after the review' "$repo" 'crates/app/main.rs'

new_repo code-moved
sign "$sha"
git -C "$repo" mv crates/app/main.rs docs/main.rs
commit "$repo" 'move code into docs'
expect_fail 'code moved into docs/ after the review' "$repo" 'crates/app/main.rs'

new_repo version-bumped
sign "$sha"
echo 'version 2' >"$repo/Cargo.toml"
commit "$repo" 'bump the version after the review'
expect_fail 'Cargo.toml changed after the review' "$repo" 'Cargo.toml'

new_repo no-section
sign "$sha"
edit 's/^## Review checklist.*/## Something else/'
expect_fail 'section missing' "$repo" 'section'

new_repo no-document
git -C "$repo" rm -q "$doc"
commit "$repo" 'remove the document'
expect_fail 'document missing' "$repo" 'not found'

# The repository's own document must be refused while it is unsigned. Once the sign-off
# is filled in there is nothing to assert: whether it passes then depends on HEAD.
if grep -qE '^- \[ \]|^- (Agent reviewer model|Agent reviewer family|Commit SHA reviewed|Final approval date):[[:space:]]*$' "$root/$doc"; then
  expect_fail "this repository's unsigned document" "$root" 'release gate: NOT met'
else
  echo "skip  this repository's document is signed off"
fi

if ((failed)); then
  echo 'release gate tests failed' >&2
  exit 1
fi
echo 'release gate tests passed'
