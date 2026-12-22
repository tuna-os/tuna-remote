#!/usr/bin/env bash
# Run the daemon's real portal backend against a real, headless GNOME session.
#
# A private D-Bus session runs PipeWire, `gnome-shell --headless` with a virtual monitor,
# and the GNOME portal. It needs no GPU, no KVM and no display. GNOME's own consent
# dialog opens each time; gnome-portal-helper.py answers it as a person would, and reads
# the pointer and the sessions from the compositor and the portal, not from our code.
# `--unsafe-mode` opens the Shell's Eval method, for this throwaway Shell only.
#
# Logs go to $GNOME_PORTAL_LOGS (default: a temporary directory), and to the output when
# something fails.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ ${1:-} != --inside ]]; then
  cargo build -p tuna-remote-daemon --features media-gst --example gnome_portal
  bin=$(cargo metadata --format-version 1 --no-deps |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/debug/examples/gnome_portal
  work=$(mktemp -d)
  # The portal's document store is a FUSE mount in here, and can outlive the D-Bus session
  # for a moment. Cleaning up must not change the result of the run.
  # shellcheck disable=SC2329 # the trap calls it
  cleanup() {
    for _ in $(seq 20); do
      fusermount3 -u -z "$work/run/doc" 2>/dev/null || true
      rm -rf --one-file-system "$work" 2>/dev/null && return
      sleep 0.1
    done
    echo "warning: could not remove $work" >&2
  }
  trap cleanup EXIT
  logs=${GNOME_PORTAL_LOGS:-$work/logs}
  mkdir -p "$logs" "$work/home"
  mkdir -m 700 "$work/run"
  # Nothing from the caller's own desktop may leak in.
  env -u DISPLAY -u WAYLAND_DISPLAY -u DBUS_SESSION_BUS_ADDRESS -u XDG_CONFIG_HOME \
    -u XDG_CACHE_HOME -u XDG_DATA_HOME -u XDG_STATE_HOME \
    HOME="$work/home" XDG_RUNTIME_DIR="$work/run" XDG_CURRENT_DESKTOP=GNOME \
    XDG_SESSION_TYPE=wayland WAYLAND_DISPLAY=wayland-portal \
    GSETTINGS_BACKEND=memory LIBGL_ALWAYS_SOFTWARE=1 NO_COLOR=1 \
    dbus-run-session -- "$PWD/scripts/gnome-portal-session.sh" --inside "$bin" "$(realpath "$logs")"
  exit
fi

bin=$2
logs=$3
helper() { python3 scripts/gnome-portal-helper.py "$@" 2>>"$logs/helper.log"; }

finish() {
  local rc=$?
  trap - EXIT
  local running
  mapfile -t running < <(jobs -p)
  # The portal may be stopped at this point; only a running process can end.
  kill "${running[@]}" 2>/dev/null || true
  kill -CONT "${running[@]}" 2>/dev/null || true
  if ((rc)); then
    for log in "$logs"/*; do
      echo "::group::$(basename "$log")"
      tail -n 200 "$log"
      echo "::endgroup::"
    done
    echo "FAIL (status $rc)"
  fi
  exit "$rc"
}
trap finish EXIT

fail() {
  echo "FAIL $*"
  exit 1
}

start() { # log name, command...
  local name=$1
  shift
  "$@" >"$logs/$name.log" 2>&1 &
}

wait_bus() { # bus name
  gdbus wait --session --timeout 60 "$1" || fail "$1 did not appear on the bus"
}

owns() { # bus name, process id
  [[ $(gdbus call --session --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus \
    --method org.freedesktop.DBus.GetConnectionUnixProcessID "$1" 2>/dev/null) == "(uint32 $2,)" ]]
}

offers() { # interface of the GNOME portal backend
  gdbus introspect --session --dest org.freedesktop.impl.portal.desktop.gnome \
    --object-path /org/freedesktop/portal/desktop 2>/dev/null | grep -q "interface $1 "
}

within() { # seconds, command...
  local end=$((SECONDS + $1))
  shift
  until "$@"; do
    ((SECONDS < end)) || return 1
    sleep 0.1
  done
}

# Sessions that GNOME itself never cleans up; see the cancelled dialog below.
leftover=
no_sessions() {
  local open
  open=$(helper sessions) || return 1
  ! grep -qvxF -f <(printf '%s' "$leftover") <<<"$open" || [[ -z $open ]]
}

not_active() { [[ $(helper active) == 0 ]]; }

no_streams() {
  pw-dump >"$logs/pw-dump.json" &&
    python3 -c '
import json, sys
for o in json.load(open(sys.argv[1])):
    props = (o.get("info") or {}).get("props") or {}
    if props.get("media.class", "").startswith(("Video", "Stream/Input/Video", "Stream/Output/Video")):
        sys.exit("video stream: %s" % props.get("node.name"))
' "$logs/pw-dump.json" 2>>"$logs/helper.log"
}

require_nothing_shared() { # when
  within 10 no_sessions || fail "sessions left $1: $(helper sessions | tr '\n' ' ')"
  within 10 not_active || fail "the compositor still runs a remote session $1"
  within 10 no_streams || fail "a video stream is left $1"
  echo "PASS nothing is shared $1"
}

shift_held() { [[ $(($(helper pointer | cut -d' ' -f3) & 1)) == 1 ]]; }
shift_released() { [[ $(($(helper pointer | cut -d' ' -f3) & 1)) == 0 ]]; }

echo "== starting GNOME"
start pipewire pipewire
within 30 test -S "$XDG_RUNTIME_DIR/pipewire-0" || fail "PipeWire did not start"
start wireplumber wireplumber
start gnome-shell gnome-shell --headless --wayland --wayland-display "$WAYLAND_DISPLAY" \
  --virtual-monitor 1280x720 --unsafe-mode
for name in Shell Mutter.RemoteDesktop Mutter.ScreenCast Mutter.ServiceChannel; do
  wait_bus "org.gnome.$name"
done
within 60 test -S "$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY" || fail "the Shell opened no display"
helper ready || fail "the Shell did not finish starting"
# The Shell may already have made D-Bus start these two; replace them to get their logs.
start portal-gnome env G_MESSAGES_DEBUG=all /usr/libexec/xdg-desktop-portal-gnome --verbose --replace
portal_gnome_pid=$!
within 60 owns org.freedesktop.impl.portal.desktop.gnome "$portal_gnome_pid" ||
  fail "the GNOME portal backend did not start"
# It takes its name before it offers these, and refuses requests until then.
for name in RemoteDesktop ScreenCast; do
  within 60 offers "org.freedesktop.impl.portal.$name" || fail "GNOME offers no $name portal"
done
start portal /usr/libexec/xdg-desktop-portal --verbose --replace
portal_pid=$!
within 60 owns org.freedesktop.portal.Desktop "$portal_pid" || fail "the portal did not start"
helper animate
require_nothing_shared "before the first run"

echo "== the user shares and allows control"
helper centre || fail "could not place the pointer"
start check "$bin" check
run=$!
helper share || fail "could not answer the consent dialog"
rc=0
wait "$run" || rc=$?
cat "$logs/check.log"
((rc == 0)) || fail "the portal check failed"
# The example asked for (0.25, 0.75) of a 1280x720 monitor.
pointer=$(helper pointer)
[[ $pointer == "320 540 "* ]] || fail "the compositor has the pointer at: $pointer"
echo "PASS the compositor moved the pointer to 320 540"
require_nothing_shared "after the revoke"

echo "== the user cancels the dialog"
start denied "$bin" check
run=$!
helper cancel || fail "could not cancel the consent dialog"
rc=0
wait "$run" || rc=$?
cat "$logs/denied.log"
((rc == 1)) || fail "a cancelled dialog gave status $rc, not 1"
grep -q '^FAIL view consent: portal error: user denied portal consent dialog$' "$logs/denied.log" ||
  fail "a cancelled dialog was not reported as denied by the user"
if grep -q '^PASS video frame\|^frame:' "$logs/denied.log"; then
  fail "the screen was captured after a cancelled dialog"
fi
# GNOME 50's portal backend sometimes forgets the Mutter session that it prepared for the
# dialog. Our process has exited, so it cannot hold it. The checks below still require
# that no remote session is running and no stream exists.
leftover=$(helper sessions | grep '^/org/gnome/Mutter/RemoteDesktop/' || true)
[[ -z $leftover ]] || echo "note: GNOME kept an unused session: $leftover"
require_nothing_shared "after the cancelled dialog"

# Sets `holder` to a process that shares the screen and holds Left Shift down, and opens
# file descriptor 3 as its standard input.
hold() { # log name
  mkfifo "$XDG_RUNTIME_DIR/$1"
  exec 3<>"$XDG_RUNTIME_DIR/$1"
  "$bin" hold <&3 >"$logs/$1.log" 2>&1 &
  holder=$!
  helper share || fail "could not answer the consent dialog"
  within 60 grep -q '^HOLDING$' "$logs/$1.log" || fail "the session was not held open"
  cat "$logs/$1.log"
  # Without this, "nothing is left" below would prove nothing.
  local open
  open=$(helper sessions)
  for owner in /org/freedesktop/portal /org/gnome/Mutter/RemoteDesktop /org/gnome/Mutter/ScreenCast; do
    grep -q "^$owner/" <<<"$open" || fail "no $owner session is open: $open"
  done
  if not_active; then fail "the compositor runs no remote session"; fi
  if no_streams; then fail "no video stream is open"; fi
  within 5 shift_held || fail "the compositor does not see the held key"
}

killed() { # when
  kill -KILL "$holder" 2>/dev/null || fail "the process ended before it was killed $1"
  wait "$holder" 2>/dev/null || true
  exec 3>&-
  echo "killed $1"
}

echo "== the process is killed while it has control"
hold hold
killed "while it had control"
require_nothing_shared "after the kill"
within 10 shift_released || fail "a key is still held down after the kill"
echo "PASS the held key was released after the kill"

echo "== the process is killed in the middle of a revoke"
hold hold-revoke
# A stopped portal cannot answer, so the revoke is certainly unfinished at the kill.
kill -STOP "$portal_pid"
within 5 grep -q '^State:.T' "/proc/$portal_pid/status" || fail "the portal did not stop"
echo revoke >&3
# The revoke first releases the key, so the compositor shows that it is under way.
within 2 shift_released || fail "the revoke did not start"
killed "during the revoke"
kill -CONT "$portal_pid"
if grep -q '^[A-Z]* revoke' "$logs/hold-revoke.log"; then
  cat "$logs/hold-revoke.log"
  fail "the revoke finished before the kill"
fi
require_nothing_shared "after the kill during the revoke"
echo PASS
