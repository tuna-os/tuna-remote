"""A headless GNOME session, and a user in front of it.

Runs as the user `lab` in a container of the image in this directory. The part of the user
is played through a virtual pointer inside the shell, which needs `--unsafe-mode`.
"""

import json
import os
import pathlib
import subprocess
import time

RUNTIME = f"/run/user/{os.getuid()}"
SESSION = {
    "XDG_CURRENT_DESKTOP": "GNOME",
    "XDG_SESSION_TYPE": "wayland",
    "WAYLAND_DISPLAY": "wayland-0",
}
os.environ.update(
    SESSION,
    XDG_RUNTIME_DIR=RUNTIME,
    DBUS_SESSION_BUS_ADDRESS=f"unix:path={RUNTIME}/bus",
)
OUT = pathlib.Path("/tmp/lab")
HERE = pathlib.Path(__file__).parent

# Where things are in the portal dialog of GNOME 50, from its top left corner.
ALLOW_INTERACTION = (583, 105)
SECOND_SCREEN = (500, 342)
WINDOWS = (276, 213)
FIRST_WINDOW = (330, 275)
SHARE = (616, 23)
CANCEL = (48, 23)


def run(*cmd, check=True):
    return subprocess.run(cmd, check=check, capture_output=True, text=True).stdout


def start(name, *cmd, env=()):
    log = OUT / f"{name}.log"
    log.unlink(missing_ok=True)
    run("systemctl", "--user", "reset-failed")
    run("systemd-run", "--user", "--quiet", f"--unit=lab-{name}",
        f"--property=StandardOutput=append:{log}", f"--property=StandardError=append:{log}",
        *(f"--setenv={e}" for e in env), *cmd)
    return log


def wait(what, condition, seconds=20):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if result := condition():
            return result
        time.sleep(0.2)
    raise AssertionError(f"timed out: {what}")


def shell(script):
    """Evaluate JavaScript in GNOME Shell; the result must fit in JSON."""
    out = run("gdbus", "call", "--session", "--dest", "org.gnome.Shell", "--object-path",
              "/org/gnome/Shell", "--method", "org.gnome.Shell.Eval", f"JSON.stringify({script})",
              check=False)
    if not out.startswith("(true, "):
        return None
    # A GVariant string that holds JSON, which itself holds the JSON we made.
    text = out.strip().removeprefix("(true, '").removesuffix("')")
    return json.loads(json.loads(text.replace("\\\\", "\\"))) if text else None


def dialog():
    return shell("""(() => {
        const w = global.get_window_actors().map(a => a.meta_window)
            .find(w => w.get_wm_class() === 'xdg-desktop-portal-gnome');
        if (!w) return null;
        w.activate(0);
        const r = w.get_frame_rect();
        return [r.x, r.y];
    })()""")


def move(x, y):
    """Move the user's own pointer, which is created on first use."""
    shell(f"""(() => {{
        const t = imports.gi.Clutter.InputDeviceType.POINTER_DEVICE;
        global._hand ??= global.stage.context.get_backend()
            .get_default_seat().create_virtual_device(t);
        global._hand.notify_absolute_motion(global.get_current_time(), {x}, {y});
        return 1;
    }})()""")


def answer(*points):
    """Click in the dialog, as the user would."""
    wait("the dialog", dialog)
    time.sleep(1)
    for x, y in points:
        left, top = dialog()
        move(left + x - 1, top + y)
        move(left + x, top + y)
        time.sleep(0.3)
        for state in (1, 0):
            shell(f"global._hand.notify_button(global.get_current_time(), 1, {state}) ?? 1")
            time.sleep(0.1)
        time.sleep(0.5)
    if points[-1] in (SHARE, CANCEL):
        wait("the dialog to close", lambda: not dialog())


def sharing():
    """Whether the shell shows that something is being shared."""
    return shell("Main.panel.statusArea.screenSharing.visible")


def start_session(*monitors):
    """Start GNOME Shell with these virtual screens and wait until it is ready."""
    OUT.mkdir(exist_ok=True)
    run("systemctl", "--user", "set-environment", *(f"{k}={v}" for k, v in SESSION.items()))
    # The portals start only in a graphical session, which a unit has to declare.
    units = pathlib.Path.home() / ".config/systemd/user"
    units.mkdir(parents=True, exist_ok=True)
    (units / "lab-session.target").write_text(
        "[Unit]\nBindsTo=graphical-session.target\nBefore=graphical-session.target\n")
    run("systemctl", "--user", "daemon-reload")
    run("systemctl", "--user", "start", "pipewire", "wireplumber", "lab-session.target")
    start("shell", "gnome-shell", "--headless", "--unsafe-mode",
          *(a for size in monitors for a in ("--virtual-monitor", size)))
    wait("GNOME Shell", lambda: shell("Main.layoutManager._startingUp") is False, 60)
    shell("Main.overview.hide() ?? 1")
    move(10, 10)
    time.sleep(1)
