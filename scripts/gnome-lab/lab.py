#!/usr/bin/env python3
"""Run `desktop_check` against a real GNOME Shell and its real portal dialog.

Runs as the user `lab` in the container that `scripts/gnome-lab.sh` starts. The part of the
user is played through a virtual pointer inside the shell, which needs `--unsafe-mode`.
"""

import json
import os
import pathlib
import subprocess
import sys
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


def check(*args):
    return start("check", str(HERE / "desktop_check"), *args, env=[f"CAPTURE_FILE={OUT}/video"])


def finish(log):
    wait("the check to finish",
         lambda: run("systemctl", "--user", "is-active", "lab-check", check=False).strip()
         not in ("active", "activating"), 40)
    text = log.read_text()
    print(text)
    assert "revoke: Ok(())" in text, "the revoke was not confirmed"
    wait("the shell to stop showing a shared screen", lambda: sharing() is False)
    return text


def show_target():
    """Open a window on each screen that logs its input."""
    log = start("target", "python3", str(HERE / "target.py"))
    wait("the target windows", lambda: log.exists() and log.read_text().count("window ") == 2)
    return log


def assert_input_arrived(target):
    """The check clicks in the middle of what is shared: the 800x600 screen or its window."""
    time.sleep(1)
    events = [e for e in target.read_text().splitlines() if e.startswith("Meta-1")]
    print("\n".join(events))
    assert "Meta-1 move 400 300" in events, "the pointer is in the wrong place"
    assert events[events.index("Meta-1 move 400 300") + 1:] == [
        "Meta-1 button-press 1",
        "Meta-1 button-release 1",
        "Meta-1 scroll 0.0 1.0",
        "Meta-1 key-press 30",
        # The check leaves the key down; ending the session releases it.
        "Meta-1 key-release 30",
    ], "the input did not arrive as sent"


def control_of_a_screen():
    target = show_target()
    log = check()
    answer(ALLOW_INTERACTION, SECOND_SCREEN, SHARE)
    text = finish(log)
    assert "PASS" in text and "10 frames of 800x600" in text
    assert_input_arrived(target)
    # The video must decode to a picture.
    run("gst-launch-1.0", "-q", "filesrc", f"location={OUT}/video", "!", "h264parse", "!",
        "openh264dec", "!", "videoconvert", "!", "pngenc", "snapshot=true", "!",
        "filesink", f"location={OUT}/frame.png")
    assert (OUT / "frame.png").stat().st_size > 1000


def control_of_a_window():
    target = show_target()
    log = check()
    # The list starts with the window that was opened last.
    answer(ALLOW_INTERACTION, WINDOWS, FIRST_WINDOW, SHARE)
    text = finish(log)
    assert "PASS" in text and "of 800x600" in text
    assert_input_arrived(target)


def control_needs_the_switch_in_the_dialog():
    log = check()
    answer(SECOND_SCREEN, SHARE)
    text = finish(log)
    assert "pointer false, keyboard false" in text
    assert "InteractionNotAllowed" in text and "PASS" not in text


def cancelling_shares_nothing():
    log = check()
    answer(CANCEL)
    wait("the check to fail", lambda: "UserDenied" in log.read_text())
    assert sharing() is False
    print(log.read_text())


def stopping_from_the_system_menu_ends_the_session():
    log = check("--wait-for-desktop")
    answer(ALLOW_INTERACTION, SECOND_SCREEN, SHARE)
    wait("the check to wait", lambda: "stop sharing" in log.read_text(), 30)
    assert sharing() is True
    # What the button in the top bar does.
    shell("Main.panel.statusArea.screenSharing._stopSharing() ?? 1")
    text = finish(log)
    assert "desktop: ended the session" in text and "PASS" in text


def killing_the_app_ends_the_session():
    log = check("--wait-for-desktop")
    answer(ALLOW_INTERACTION, SECOND_SCREEN, SHARE)
    wait("the check to wait", lambda: "stop sharing" in log.read_text(), 30)
    assert sharing() is True
    run("systemctl", "--user", "kill", "--signal=KILL", "lab-check")
    wait("the shell to stop showing a shared screen", lambda: sharing() is False)
    assert "revoke" not in log.read_text(), "the check had time to clean up"


def killing_the_app_during_a_revoke_ends_the_session():
    log = check("--wait-for-desktop")
    answer(ALLOW_INTERACTION, SECOND_SCREEN, SHARE)
    wait("the check to wait", lambda: "stop sharing" in log.read_text(), 30)
    assert sharing() is True
    # A portal that does not answer keeps the revoke from finishing.
    portal = ("systemctl", "--user", "kill", "xdg-desktop-portal.service")
    run(*portal, "--signal=STOP")
    try:
        run("systemctl", "--user", "kill", "--signal=INT", "lab-check")
        wait("the revoke to start", lambda: "revoke: starting" in log.read_text(), 5)
        time.sleep(0.3)
        assert sharing() is True, "the revoke was over before the kill"
        run("systemctl", "--user", "kill", "--signal=KILL", "lab-check")
    finally:
        run(*portal, "--signal=CONT")
    wait("the shell to stop showing a shared screen", lambda: sharing() is False)
    assert "after" not in log.read_text(), "the revoke had time to finish"


def main():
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
          "--virtual-monitor", "1280x720", "--virtual-monitor", "800x600")
    wait("GNOME Shell", lambda: shell("Main.layoutManager._startingUp") is False, 60)
    shell("Main.overview.hide() ?? 1")
    move(10, 10)
    time.sleep(1)

    failed = []
    for scenario in (
        control_of_a_screen,
        control_of_a_window,
        control_needs_the_switch_in_the_dialog,
        cancelling_shares_nothing,
        stopping_from_the_system_menu_ends_the_session,
        killing_the_app_ends_the_session,
        killing_the_app_during_a_revoke_ends_the_session,
    ):
        print(f"=== {scenario.__name__}", flush=True)
        try:
            scenario()
            print("ok\n")
        except (AssertionError, ValueError, subprocess.CalledProcessError) as e:
            failed.append(scenario.__name__)
            print(f"FAILED: {e!r}\n")
        run("systemctl", "--user", "stop", "lab-check", "lab-target", check=False)
        time.sleep(1)
    if failed:
        print(run("journalctl", "--user", "--no-pager", "-n", "60",
                  "-t", "xdg-desktop-portal-gnome", "-t", "gnome-shell", "-t", "pipewire"))
        sys.exit(f"failed: {', '.join(failed)}")
    print("PASS: all scenarios")


main()
