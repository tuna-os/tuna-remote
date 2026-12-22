#!/usr/bin/env python3
"""The person at the desktop, for scripts/gnome-portal-session.sh.

Answers GNOME's own consent dialog through the accessibility bus, and reads what the
compositor and the portal say about pointers and sessions without using our code.

  ready            wait until GNOME Shell has finished starting, and start counting
  share | cancel   answer the consent dialog
  animate          keep something moving on the screen, so that there are frames
  centre           put the pointer in the middle of the screen
  pointer          print "x y modifiers" as the compositor sees them
  active           print how many remote sessions the compositor has running
  sessions         print every live portal, remote-desktop and screen-cast session
"""

import re
import sys
import time

import gi

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi, Gio, GLib  # noqa: E402

DIALOG_APP = "xdg-desktop-portal-gnome"
TIMEOUT = 30
SESSION_TREES = [
    ("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop/session"),
    ("org.gnome.Mutter.RemoteDesktop", "/org/gnome/Mutter/RemoteDesktop/Session"),
    ("org.gnome.Mutter.ScreenCast", "/org/gnome/Mutter/ScreenCast/Session"),
]


def call(dest, path, interface, method, args=None):
    bus = Gio.bus_get_sync(Gio.BusType.SESSION)
    return bus.call_sync(
        dest, path, interface, method, args, None, Gio.DBusCallFlags.NO_AUTO_START, 5000
    ).unpack()


def shell_eval(code):
    ok, result = call(
        "org.gnome.Shell",
        "/org/gnome/Shell",
        "org.gnome.Shell",
        "Eval",
        GLib.Variant("(s)", (code,)),
    )
    if not ok:
        sys.exit(f"GNOME Shell refused to evaluate {code!r}: {result}")
    return result


def wait_for(what, probe):
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        try:
            found = probe()
        except GLib.Error as e:  # widgets come and go while we look
            print(f"retrying: {e.message}", file=sys.stderr)
            found = None
        if found:
            return found
        time.sleep(0.1)
    dump()
    sys.exit(f"timed out waiting for {what}")


def children(node):
    return [c for c in map(node.get_child_at_index, range(node.get_child_count())) if c]


def walk(node):
    yield node
    for child in children(node):
        yield from walk(child)


def showing(node):
    return node.get_state_set().contains(Atspi.StateType.SHOWING)


def dialogs():
    # A cached tree can miss widgets that appeared a moment ago.
    desktop = Atspi.get_desktop(0)
    desktop.clear_cache()
    apps = [a for a in children(desktop) if a.get_name() == DIALOG_APP]
    return [w for app in apps for w in children(app) if showing(w)]


def actions(node):
    return [Atspi.Action.get_action_name(node, i) for i in range(node.get_n_actions())]


def describe(node):
    states = [s.value_nick for s in node.get_state_set().get_states()]
    return f"{node.get_role_name()} {node.get_name()!r} actions={actions(node)} states={states}"


def dump():
    """Show the accessible widgets, to repair this script after a GNOME change."""
    try:
        for app in children(Atspi.get_desktop(0)):
            print(f"application {app.get_name()!r}", file=sys.stderr)
            if app.get_name() == DIALOG_APP:
                for node in walk(app):
                    print(f"  {describe(node)}", file=sys.stderr)
    except GLib.Error as e:
        print(f"could not list the widgets: {e.message}", file=sys.stderr)


def find(role, name, action):
    """The visible widget of the consent dialog that offers `action`."""
    for dialog in dialogs():
        for node in walk(dialog):
            if (
                node.get_role() == role
                and name in (None, node.get_name())
                and action in actions(node)
                and showing(node)
                and node.get_state_set().contains(Atspi.StateType.SENSITIVE)
            ):
                return node
    return None


def press(role, name, action):
    node = wait_for(f"{name or role.value_nick} in the dialog", lambda: find(role, name, action))
    Atspi.Action.do_action(node, actions(node).index(action))


def turn_on(role, name, action, state):
    """Operate a toggle until it is on; one that is already on stays untouched."""

    def is_on():
        node = find(role, name, action)
        return node and node.get_state_set().contains(state)

    wait_for(f"{name or role.value_nick} in the dialog", lambda: find(role, name, action))
    if not is_on():
        press(role, name, action)
    wait_for(f"{name or role.value_nick} to turn on", is_on)


def answer(share):
    wait_for("the consent dialog", dialogs)
    if share:
        # The virtual monitor is the only display, so its button is the only toggle.
        turn_on(Atspi.Role.TOGGLE_BUTTON, None, "click", Atspi.StateType.PRESSED)
        turn_on(Atspi.Role.SWITCH, "Allow Remote Interaction", "toggle", Atspi.StateType.CHECKED)
    press(Atspi.Role.BUTTON, "Share" if share else "Cancel", "click")
    wait_for("the consent dialog to close", lambda: not dialogs())


def session_paths(dest, path):
    """Paths of the session objects below `path`; no such tree means no sessions."""
    try:
        (xml,) = call(dest, path, "org.freedesktop.DBus.Introspectable", "Introspect")
    except GLib.Error as e:
        if e.matches(Gio.dbus_error_quark(), Gio.DBusError.UNKNOWN_METHOD) or e.matches(
            Gio.dbus_error_quark(), Gio.DBusError.UNKNOWN_OBJECT
        ):
            return []
        raise
    found = [path] if re.search(r'<interface name="org\.(gnome|freedesktop\.portal)', xml) else []
    for name in re.findall(r'<node name="([^"/]+)"', xml):
        found += session_paths(dest, f"{path}/{name}")
    return found


def pointer():
    return [int(n) for n in re.findall(r"-?\d+", shell_eval("global.get_pointer()"))]


def centre_pointer():
    """GNOME clips the first move away from the corner where the pointer starts."""
    shell_eval(
        "global.testPointer ??= imports.gi.Clutter.get_default_backend().get_default_seat()"
        ".create_virtual_device(imports.gi.Clutter.InputDeviceType.POINTER_DEVICE);"
        "global.testPointer.notify_absolute_motion(global.get_current_time() * 1000, 640, 360); 0"
    )
    return pointer()[:2] == [640, 360]


def main():
    match sys.argv[1:]:
        case ["ready"]:
            wait_for(
                "GNOME Shell to start",
                lambda: shell_eval("Main.layoutManager._startingUp") == "false",
            )
            # The compositor announces every remote session that starts, ours or not.
            shell_eval(
                "global.testActive = new Set();"
                "global.backend.get_remote_access_controller().connect('new-handle', (_, handle) => {"
                " global.testActive.add(handle);"
                " handle.connect('stopped', () => global.testActive.delete(handle)); }); 0"
            )
        case ["share"]:
            answer(True)
        case ["cancel"]:
            answer(False)
        case ["animate"]:
            shell_eval(
                "global.testActor = new imports.gi.St.Widget({width: 40, height: 40,"
                " style: 'background-color: red'});"
                "Main.uiGroup.add_child(global.testActor);"
                "global.testTimer = setInterval(() => {"
                " global.testActor.x = (global.testActor.x + 10) % 400; }, 50); 0"
            )
        case ["centre"]:
            wait_for("the pointer to be in the middle", centre_pointer)
        case ["pointer"]:
            print(*pointer())
        case ["active"]:
            print(shell_eval("global.testActive.size"))
        case ["sessions"]:
            for dest, path in SESSION_TREES:
                for session in session_paths(dest, path):
                    print(session)
        case _:
            sys.exit(__doc__)


main()
