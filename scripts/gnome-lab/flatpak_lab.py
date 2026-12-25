#!/usr/bin/env python3
"""Two installed Flatpaks, a helper and a sharer, in a session through two GNOME desktops.

`scripts/flatpak-lab.sh` starts the containers and this program, which runs outside them:
    flatpak_lab.py <helper container> <sharer container> <bootstrap address> <output directory>
Each container runs `agent.py`, which is the user of that desktop.
"""

import configparser
import json
import pathlib
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

APP = "org.tunaos.Remote"
MANIFEST = pathlib.Path(__file__).parents[2] / "packaging/flatpak/org.tunaos.Remote.yml"

CODE = r"^[0-9A-Z]{4}-[0-9A-Z]{4}$"
CODE_FIELD = "Code (e.g. 7K3Q-9F2M)"
# What the sharer's page says between "Connect" and the question whether to share.
CONNECTING = r"^(Connecting…|Connected —)"
CONNECT_FAILED = r"(?i).*(did not work|failed|error|not the one).*"
REQUEST_CONTROL = "Request Mouse & Keyboard Control"
REVOKE = "End & Revoke Session"
END = "End Session"
LOCKED = r"Your screen is locked\. Unlock your screen before sharing it with a helper\."

# The quarters of the target window (`target.py`), and how far video coding may move a colour.
COLOURS = [(0xC0, 0x20, 0x20), (0x20, 0xA0, 0x20), (0x20, 0x40, 0xC0), (0xE0, 0xC0, 0x20)]
TOLERANCE = 40

# Without a GPU, video needs these elements. The Flatpak runtime gets the first two from
# its extension `codecs-extra`, not from the runtime itself.
ELEMENTS = ["x264enc", "avdec_h264", "h264parse", "pipewiresrc"]


class Desktop:
    """One container, and the user in it. Any function of `agent.py` can be called."""

    def __init__(self, name, container):
        self.name = name
        self.agent = subprocess.Popen(self.command(container), stdin=subprocess.PIPE,
                                      stdout=subprocess.PIPE, text=True)

    @staticmethod
    def command(container):
        return ["podman", "exec", "--interactive", "--user", "lab", "--workdir", "/home/lab",
                container, "python3", "-u", "/lab/agent.py"]

    def __getattr__(self, function):
        def call(*args):
            self.agent.stdin.write(json.dumps([function, *args]) + "\n")
            self.agent.stdin.flush()
            line = self.agent.stdout.readline()
            assert line, f"{self.name}: the agent is gone"
            reply = json.loads(line)
            assert "error" not in reply, f"{self.name}: {function}{args}: {reply['error']}"
            return reply["ok"]
        return call

    def wait_to_see(self, pattern, seconds=30):
        return wait(f"{self.name} sees {pattern!r}", lambda: self.sees(pattern), seconds)


def wait(what, condition, seconds=30):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if result := condition():
            return result
        time.sleep(0.3)
    raise AssertionError(f"timed out: {what}")


def step(text):
    print(f"  {text}", flush=True)


# --- Checks without a desktop, tested by `test_flatpak_lab.py`

def shows_target(colours):
    """Whether these are the colours of the target window, each in its own quarter."""
    return len(colours) == len(COLOURS) and all(
        abs(seen - expected) <= TOLERANCE
        for quarter, wanted in zip(colours, COLOURS)
        for seen, expected in zip(quarter, wanted))


def manifest_permissions(text):
    """The `finish-args` of a manifest, in the form of `flatpak info --show-permissions`."""
    keys = {"--share": "shared", "--socket": "sockets", "--device": "devices"}
    found, inside = {}, False
    for line in text.splitlines():
        if not line.startswith((" ", "#")) and line.strip():
            inside = line.strip() == "finish-args:"
        elif inside and line.strip().startswith("- "):
            option, _, value = line.strip()[2:].strip("'\"").partition("=")
            if option == "--talk-name":
                found.setdefault("Session Bus Policy", {})[value] = {"talk"}
            else:
                # An option that is not known here must fail, not be ignored.
                found.setdefault("Context", {}).setdefault(keys[option], set()).add(value)
    assert found, "no finish-args in the manifest"
    return found


def installed_permissions(text):
    parser = configparser.ConfigParser(delimiters="=", interpolation=None)
    parser.optionxform = str
    parser.read_string(text)
    return {s: {k: set(filter(None, v.split(";"))) for k, v in parser[s].items()}
            for s in parser.sections()}


# --- Scenarios

def connect(helper, sharer, bootstrap):
    """Up to the question whether the helper may see the screen."""
    for desktop in (helper, sharer):
        desktop.launch(bootstrap)
    sharer.show_target()
    helper.show_page("Give Help")
    helper.press("New Support Session")
    code = helper.wait_to_see(CODE, 60)
    step("the helper has a code")
    for attempt in range(1, 4):
        sharer.enter(CODE_FIELD, code)
        sharer.press("Connect")
        sharer.wait_to_see(CONNECTING, 10)
        # Looking for the helper takes a while, and ends with a text when it finds nobody.
        wait("an answer to the code",
             lambda: sharer.can_press("Allow View-Only") or not sharer.sees(CONNECTING), 90)
        if sharer.can_press("Allow View-Only"):
            break
        step(f"attempt {attempt}: {sharer.sees(CONNECT_FAILED)!r}")
    assert sharer.can_press("Allow View-Only"), "the sharer never found the helper"
    helper.wait_to_see("waiting for the sharer to approve viewing")
    assert sharer.sharing() is False, "shared before anyone agreed"
    assert not shows_target(helper.viewer_colours()), "video before anyone agreed"
    step("connected")


def view(helper, sharer, bootstrap):
    """Up to a helper who sees the screen of the sharer."""
    connect(helper, sharer, bootstrap)
    sharer.press("Allow View-Only")
    sharer.answer_portal(True)
    helper.wait_to_see("view-only")
    sharer.wait_to_see("Sharing your screen")
    assert sharer.sharing() is True, "GNOME does not show that the screen is shared"
    try:
        wait("the first picture", lambda: shows_target(helper.viewer_colours()), 10)
    except AssertionError:
        # Known: a screen on which nothing moves sends one frame, and that one can get lost
        # while the stream starts. See "Two-Flatpak lane" in docs/e2e-harness.md.
        step("NOTE: no picture of a still screen; moving the pointer of the sharer")
        sharer.move_on_shared_screen()
        wait(f"the video; the viewer shows {helper.viewer_colours()}",
             lambda: shows_target(helper.viewer_colours()))
    step("the helper sees the shared screen")


def control(helper, sharer, bootstrap):
    """Up to a helper whose click and key arrived."""
    view(helper, sharer, bootstrap)
    before = len(sharer.target_events())  # Only the sharer's own pointer.
    helper.click_and_type_in_viewer()
    time.sleep(3)  # Nothing to wait for: it must not arrive.
    early = sharer.target_events()[before:]
    assert not early, f"input without control: {early}"
    step("view-only: the click and the key did not arrive")

    helper.press(REQUEST_CONTROL)
    sharer.press("Allow Control")
    helper.wait_to_see("Controlling")
    helper.click_and_type_in_viewer()

    def pressed():
        return [e for e in sharer.target_events() if " move " not in e]

    wait("the click and the key", lambda: len(pressed()) >= 4, 10)
    time.sleep(1)  # Anything held back from before would arrive now.
    expected = ["Meta-1 button-press 1", "Meta-1 button-release 1",
                "Meta-1 key-press 30", "Meta-1 key-release 30"]
    assert pressed() == expected, f"not the input that was sent: {pressed()}"
    events = sharer.target_events()
    _, _, x, y = events[events.index("Meta-1 button-press 1") - 1].split()
    # The viewer is smaller than the screen, so one of its pixels is more than one there.
    assert abs(int(x) - 400) <= 4 and abs(int(y) - 300) <= 4, f"clicked at {x}, {y}"
    step("control: the click and the key arrived, once, in the right place")


def assert_over(helper, sharer):
    wait("GNOME to stop sharing", lambda: sharer.sharing() is False)
    wait("the helper to lose the session", lambda: not helper.can_press(END), 60)
    assert not helper.can_press(REQUEST_CONTROL)
    assert not shows_target(helper.viewer_colours()), "the helper still shows the screen"


def full_session(helper, sharer, bootstrap):
    control(helper, sharer, bootstrap)
    sharer.press(REVOKE)
    sharer.wait_to_see("^Session ended and portal access revoked")
    helper.wait_to_see("^Session ended")
    assert_over(helper, sharer)


def cancelled_portal_dialog(helper, sharer, bootstrap):
    connect(helper, sharer, bootstrap)
    sharer.press("Allow View-Only")
    sharer.answer_portal(False)
    sharer.wait_to_see("declined in the system dialog")
    helper.wait_to_see("declined screen sharing")
    assert_over(helper, sharer)


def killed_sharer(helper, sharer, bootstrap):
    control(helper, sharer, bootstrap)
    sharer.kill_app()
    # Nobody could say goodbye, so the helper finds out when the connection times out.
    helper.wait_to_see("Connection lost", 60)
    assert_over(helper, sharer)


def assert_refused_for_lock(helper, sharer):
    """Nothing was shared while locked, and unlocking does not bring a second try."""
    assert sharer.sharing() is False, "shared a locked screen"
    sharer.unlock_screen()
    time.sleep(5)  # Nothing to wait for: it must not happen.
    assert not sharer.dialog_open(), "a portal dialog after unlocking"
    assert sharer.sees(LOCKED), "the locked-screen message is gone"
    assert_over(helper, sharer)
    step("locked screen: the sharer said so, shared nothing and did not try again")


def locked_before_consent(helper, sharer, bootstrap):
    connect(helper, sharer, bootstrap)
    sharer.lock_screen()
    # Pressed as a screen reader does it, which works behind the lock screen.
    sharer.press("Allow View-Only")
    sharer.wait_to_see(LOCKED)
    assert not sharer.dialog_open(), "the portal dialog opened on a locked screen"
    assert_refused_for_lock(helper, sharer)


def locked_during_dialog(helper, sharer, bootstrap):
    connect(helper, sharer, bootstrap)
    sharer.press("Allow View-Only")
    wait("the portal dialog", sharer.dialog_open)
    sharer.lock_screen()
    sharer.wait_to_see(LOCKED)
    wait("the portal dialog to close", lambda: not sharer.dialog_open())
    assert_refused_for_lock(helper, sharer)


def check_sandbox(desktop):
    """What was installed: its permissions, and the video elements that it can use."""
    shown = desktop.command_output("flatpak", "info", "--show-permissions", APP)
    wanted = manifest_permissions(MANIFEST.read_text())
    installed = installed_permissions(shown)
    assert installed == wanted, f"permissions {installed}, but the manifest has {wanted}"
    step(f"{desktop.name}: the permissions are those of the manifest")
    # If the sandbox cannot start, this fails with the reason.
    desktop.command_output("flatpak", "run", "--command=true", APP)
    missing = []
    for element in ELEMENTS:
        found = desktop.succeeds("flatpak", "run", "--command=gst-inspect-1.0", APP,
                                 "--exists", element)
        step(f"{desktop.name}: {element}: {'found' if found else 'MISSING'}")
        if not found:
            missing.append(element)
    assert not missing, f"no {', '.join(missing)} in the sandbox"


def main():
    helper_container, sharer_container, bootstrap, out = sys.argv[1:]
    out = pathlib.Path(out)
    helper = Desktop("helper", helper_container)
    sharer = Desktop("sharer", sharer_container)
    both = (helper, sharer)
    failed = []

    def attempt(name, action):
        print(f"=== {name}", flush=True)
        try:
            action()
            print(f"PASS {name}\n", flush=True)
            return
        except Exception as e:  # Whatever went wrong, the other scenarios still count.
            failed.append(f"{name}: {e!r}")
            print(f"FAIL {name}: {e!r}", flush=True)
        for desktop in both:
            try:
                picture = desktop.screenshot(f"failed-{name}")
                print(f"--- {desktop.name}: {picture}, and the widgets:")
                print("\n".join(line for line in desktop.tree() if line.split()[1:]))
                print(f"--- {desktop.name}: logs\n{desktop.logs()}", flush=True)
            except Exception as e:
                print(f"--- {desktop.name}: nothing more to show: {e!r}", flush=True)

    def desktops():
        # Two screens for the sharer: one for the app, one to share.
        helper.start_session("1280x900")
        sharer.start_session("1280x720", "800x600")

    def sandbox():
        with ThreadPoolExecutor() as pool:
            list(pool.map(check_sandbox, both))

    attempt("desktops", desktops)
    if not failed:
        attempt("sandbox", sandbox)
        for scenario in (full_session, cancelled_portal_dialog, killed_sharer,
                         locked_before_consent, locked_during_dialog):
            attempt(scenario.__name__, lambda: scenario(helper, sharer, bootstrap))
            for desktop in both:
                try:
                    desktop.stop()
                except AssertionError as e:
                    failed.append(f"stop after {scenario.__name__}: {e!r}")
                    print(e)
    out.mkdir(parents=True, exist_ok=True)
    for desktop in both:
        try:
            (out / f"{desktop.name}.log").write_text(desktop.logs())
        except AssertionError as e:
            print(e)
    if failed:
        # With the reasons: this may be all that is left of a long log.
        sys.exit("\n".join(f"FAIL: {f}" for f in failed))
    print("PASS: all scenarios")


if __name__ == "__main__":
    main()
