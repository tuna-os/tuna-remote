"""The eyes and hands of one user, for `flatpak_lab.py`, which runs outside the container.

Reads one JSON request per line, `[function, arguments...]`, and answers each with one line:
`{"ok": result}` or `{"error": text}`. The app is used only as a person or a screen reader
would: widgets are found by their accessible role and name, the rest is pointer and keys.
"""

import json
import re
import subprocess
import sys
import time

import gi

import desktop
from desktop import OUT, run, shell, start, wait

gi.require_version("Atspi", "2.0")
gi.require_version("GdkPixbuf", "2.0")
from gi.repository import Atspi, GdkPixbuf, GLib  # noqa: E402

APP = "org.tunaos.Remote"
# Names on the accessibility bus.
APP_PROGRAM = "tuna-remote"
PORTAL_PROGRAM = "xdg-desktop-portal-gnome"


# --- Widgets

def widgets(root):
    """All widgets on the screen below `root`, hidden pages left out."""
    todo = [root]
    while todo:
        node = todo.pop()
        try:
            if node is not root and not node.get_state_set().contains(Atspi.StateType.SHOWING):
                continue
            children = [node.get_child_at_index(i) for i in range(node.get_child_count())]
        except GLib.Error:
            continue  # It went away while we looked.
        yield node
        todo += [c for c in reversed(children) if c]


def window(of):
    """A program with an open window on the accessibility bus, or None."""
    top = Atspi.get_desktop(0)
    for i in range(top.get_child_count()):
        app = top.get_child_at_index(i)
        try:
            if app and app.get_name() == of and app.get_child_count():
                return app
        except GLib.Error:
            pass  # A program that has just ended.
    return None


def describe(node):
    return node.get_role_name(), node.get_name() or ""


def find(role, name, of=APP_PROGRAM):
    if not (root := window(of)):
        return None
    for node in widgets(root):
        try:
            if describe(node) == (role, name):
                return node
        except GLib.Error:
            pass
    return None


def tree(of=APP_PROGRAM):
    root = window(of)
    return [" ".join(describe(n)) for n in widgets(root)] if root else []


def sees(pattern):
    """The text that matches `pattern` on a visible label of the app, or None."""
    if not (root := window(APP_PROGRAM)):
        return None
    for node in widgets(root):
        try:
            role, name = describe(node)
        except GLib.Error:
            continue
        if role == "label" and (match := re.search(pattern, name)):
            return match.group(0)
    return None


def has(state, node):
    return node.get_state_set().contains(getattr(Atspi.StateType, state))


def can_press(name):
    node = find("button", name)
    return bool(node and has("SENSITIVE", node))


def press(name, seconds=20):
    """Press a button of the app once it can be pressed."""
    wait(f"the button {name!r}", lambda: can_press(name), seconds)
    time.sleep(0.5)  # A dialog that is still opening ignores the press.
    assert find("button", name).do_action(0), f"cannot press {name!r}"


def show_page(name):
    """Choose a page in the header bar."""
    assert wait(f"the page {name!r}", lambda: find("page tab", name)).do_action(0)


def enter(label, text):
    """Fill in the field with this label."""
    field = wait(f"the field {label!r}", lambda: find("text", label))
    assert field.set_text_contents(text), "cannot enter text"


# --- Pointer, keys and pictures

def place(node):
    """Where a widget of the app is on the screen: left, top, width, height."""
    frame = wait("the window of the app", lambda: shell(f"""(() => {{
        const w = global.get_window_actors().map(a => a.meta_window)
            .find(w => w.get_wm_class() === '{APP}');
        if (!w) return null;
        w.activate(0);
        const r = w.get_frame_rect();
        return [r.x, r.y];
    }})()"""))
    r = node.get_extents(Atspi.CoordType.WINDOW)
    return frame[0] + r.x, frame[1] + r.y, r.width, r.height


def viewer():
    """Where the helper sees the remote screen."""
    return place(wait("the viewer", lambda: find("image", "Remote screen")))


def click_and_type_in_viewer():
    """Click in the middle of the viewer and press the A key."""
    x, y, w, h = viewer()
    x, y = x + w // 2, y + h // 2
    desktop.move(x - 2, y)
    time.sleep(0.3)
    desktop.move(x, y)
    time.sleep(0.3)
    for state in (1, 0):
        shell(f"global._hand.notify_button(global.get_current_time(), 1, {state}) ?? 1")
        time.sleep(0.2)
    shell("""(() => {
        const t = imports.gi.Clutter.InputDeviceType.KEYBOARD_DEVICE;
        global._keys ??= global.stage.context.get_backend()
            .get_default_seat().create_virtual_device(t);
        return 1;
    })()""")
    for state in (1, 0):
        shell(f"global._keys.notify_key(global.get_current_time(), 30, {state}) ?? 1")
        time.sleep(0.2)


def screenshot(name="screen"):
    path = OUT / f"{name}.png"
    path.unlink(missing_ok=True)
    run("gdbus", "call", "--session", "--dest", "org.gnome.Shell.Screenshot", "--object-path",
        "/org/gnome/Shell/Screenshot", "--method", "org.gnome.Shell.Screenshot.Screenshot",
        "false", "false", str(path))
    return str(path)


def viewer_colours():
    """The mean colour in the middle of each quarter of what the viewer shows of 800x600."""
    left, top, width, height = viewer()
    image = GdkPixbuf.Pixbuf.new_from_file(screenshot("viewer"))
    pixels, stride, step = image.get_pixels(), image.get_rowstride(), image.get_n_channels()
    scale = min(width / 800, height / 600)
    colours = []
    for qy in (-1, 1):
        for qx in (-1, 1):
            cx = round(left + width / 2 + qx * 200 * scale)
            cy = round(top + height / 2 + qy * 150 * scale)
            starts = [y * stride + x * step
                      for y in range(cy - 5, cy + 5) for x in range(cx - 5, cx + 5)]
            spot = [pixels[i:i + 3] for i in starts]
            colours.append([round(sum(p[c] for p in spot) / len(spot)) for c in range(3)])
    return colours


# --- The portal dialog and the desktop

def answer_portal(share):
    """Allow interaction, choose the second screen and share it; or cancel."""
    if not share:
        return desktop.answer(desktop.CANCEL)
    desktop.answer(desktop.ALLOW_INTERACTION, desktop.SECOND_SCREEN)
    screenshot("portal-dialog")
    # Checked where the dialog can be read; the session itself proves the rest.
    if switch := find("switch", "Allow Remote Interaction", PORTAL_PROGRAM):
        assert has("CHECKED", switch), "Allow Remote Interaction is off"
    desktop.answer(desktop.SHARE)


def screen_saver(method, *args, check=True):
    return run("gdbus", "call", "--session", "--dest", "org.gnome.ScreenSaver", "--object-path",
               "/org/gnome/ScreenSaver", "--method", f"org.gnome.ScreenSaver.{method}", *args,
               check=check)


def lock_screen():
    """What Super+L does."""
    screen_saver("Lock")
    wait("the screen to lock", lambda: screen_saver("GetActive").startswith("(true"))


def unlock_screen():
    screen_saver("SetActive", "false")
    wait("the screen to unlock", lambda: screen_saver("GetActive").startswith("(false"))


def dialog_open():
    """Whether the dialog of the portal is open, also behind a lock screen."""
    return desktop.dialog() is not None


def start_session(*monitors):
    # Before anything can start the portal, which looks for it only once.
    OUT.mkdir(exist_ok=True)
    start("session-manager", "python3", str(desktop.HERE / "stand_ins.py"), "session-manager")
    run("gdbus", "wait", "--session", "--timeout", "10", "org.gnome.SessionManager")
    desktop.start_session(*monitors)
    # What a screen reader does to make programs describe their widgets.
    run("gdbus", "call", "--session", "--dest", "org.a11y.Bus", "--object-path", "/org/a11y/bus",
        "--method", "org.freedesktop.DBus.Properties.Set", "org.a11y.Status", "IsEnabled",
        "<true>")
    Atspi.init()


def show_target():
    """Cover the second screen with the window that logs its input."""
    log = start("target", "python3", str(desktop.HERE / "target.py"), "Meta-1")
    wait("the target window", lambda: log.exists() and "window " in log.read_text())


def move_on_shared_screen():
    """Pass over the second screen with the pointer, and leave it again."""
    for x, y in ((1380, 100), (1400, 120), (10, 10)):
        desktop.move(x, y)
        time.sleep(0.3)


def target_events():
    """The input that reached the target. Its own pointer motion is not interesting."""
    lines = (OUT / "target.log").read_text().splitlines()
    return [e for e in lines if e.startswith("Meta-1 ")]


def launch(bootstrap):
    desktop.move(10, 10)
    start("app", "flatpak", "run", f"--env=TUNA_REMOTE_BOOTSTRAP={bootstrap}", APP, "--live")
    wait("the app", lambda: find("button", "Connect"), 60)


def kill_app():
    run("flatpak", "kill", APP)


def stop():
    """Close the app and the target and unlock the screen, whatever state they are in."""
    screen_saver("SetActive", "false", check=False)
    run("systemctl", "--user", "stop", "lab-app", "lab-target", check=False)
    run("flatpak", "kill", APP, check=False)
    wait("the app to close", lambda: not window(APP_PROGRAM))


def logs():
    text = [run("journalctl", "--user", "--no-pager", "-n", "200", check=False)]
    text += [f"--- {p.name}\n{p.read_text(errors='replace')}" for p in sorted(OUT.glob("*.log"))]
    return "\n".join(text)


def command_output(*cmd):
    return run(*cmd)


def succeeds(*cmd):
    return subprocess.run(cmd, capture_output=True).returncode == 0


CALLS = {f.__name__: f for f in (
    answer_portal, can_press, click_and_type_in_viewer, command_output, dialog_open, enter,
    kill_app, launch, lock_screen, logs, move_on_shared_screen, press, screenshot, sees, show_page,
    show_target, start_session, stop, succeeds, target_events, tree, unlock_screen,
    viewer_colours, desktop.sharing)}


def main():
    for line in sys.stdin:
        name, *args = json.loads(line)
        # libatspi remembers widgets; ask again each time.
        if name != "start_session":
            Atspi.get_desktop(0).clear_cache()
        try:
            reply = {"ok": CALLS[name](*args)}
        except Exception as e:  # The other side decides what a failure means.
            reply = {"error": f"{type(e).__name__}: {e} {getattr(e, 'stderr', '') or ''}"}
        print(json.dumps(reply), flush=True)


main()
