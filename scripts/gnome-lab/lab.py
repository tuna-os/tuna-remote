#!/usr/bin/env python3
"""Run `desktop_check` against a real GNOME Shell and its real portal dialog.

Runs as the user `lab` in the container that `scripts/gnome-lab.sh` starts.
"""

import subprocess
import sys
import time

from desktop import (ALLOW_INTERACTION, CANCEL, FIRST_WINDOW, HERE, OUT, SECOND_SCREEN, SHARE,
                     WINDOWS, answer, run, sharing, shell, start, start_session, wait)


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
    start_session("1280x720", "800x600")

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
