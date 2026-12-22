#!/usr/bin/env bash
# Test that gnome-portal-session.sh cleans up without changing the result of the run.
#
# The document portal mounts a FUSE filesystem at $XDG_RUNTIME_DIR/doc, which can outlive
# the D-Bus session. Stubs stand in for cargo, the session and fusermount3; a directory
# that cannot be emptied stands in for the mount. Run it as a normal user, not as root.
set -euo pipefail
cd "$(dirname "$0")/.."

tmp=$(mktemp -d)
trap 'chmod -R u+w "$tmp"; rm -rf "$tmp"' EXIT
mkdir "$tmp/bin" "$tmp/work"

cat >"$tmp/bin/cargo" <<'STUB'
#!/bin/sh
[ "$1" != metadata ] || echo '{"target_directory": "/nonexistent"}'
STUB
cat >"$tmp/bin/dbus-run-session" <<'STUB'
#!/bin/sh
mkdir -p "$XDG_RUNTIME_DIR/doc/by-app"
chmod 500 "$XDG_RUNTIME_DIR/doc"
exit "$SESSION_STATUS"
STUB
cat >"$tmp/bin/fusermount3" <<'STUB'
#!/bin/sh
[ -z "$MOUNT_STUCK" ] || exit 1
for path; do :; done
chmod 700 "$path"
STUB
chmod +x "$tmp"/bin/*

check() { # what, status of the session, whether the mount is stuck, directories left
  local rc=0 left
  SESSION_STATUS=$2 MOUNT_STUCK=$3 TMPDIR="$tmp/work" PATH="$tmp/bin:$PATH" \
    scripts/gnome-portal-session.sh >"$tmp/out" 2>&1 || rc=$?
  left=$(find "$tmp/work" -mindepth 1 -maxdepth 1 | wc -l)
  if [[ $rc != "$2" || $left != "$4" ]]; then
    cat "$tmp/out"
    echo "FAIL $1: status $rc (want $2), $left directories left (want $4)"
    exit 1
  fi
  echo "PASS $1"
}

check "a passing run stays green and unmounts" 0 "" 0
check "a failing run stays red and unmounts" 3 "" 0
check "a mount that will not go away does not fail a passing run" 0 1 1
