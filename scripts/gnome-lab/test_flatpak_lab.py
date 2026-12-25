"""Tests for the parts of `flatpak_lab.py` that need no desktop. Run this file."""

import re
import unittest
from unittest import mock

import flatpak_lab as lab

SHOWN = """[Context]
shared=network;ipc;
sockets=wayland;fallback-x11;
devices=dri;

[Session Bus Policy]
org.freedesktop.portal.Desktop=talk
"""


class Permissions(unittest.TestCase):
    wanted = lab.manifest_permissions(lab.MANIFEST.read_text())

    def test_the_manifest_of_the_app_matches(self):
        self.assertEqual(lab.installed_permissions(SHOWN), self.wanted)

    def test_any_difference_is_noticed(self):
        for old, new in [("devices=dri;", "devices=all;"), ("ipc;", ""),
                         ("devices=dri;", "devices=dri;\nfilesystems=home;"),
                         ("Desktop=talk", "Desktop=own"),
                         ("[Session", "[System Bus Policy]\nx.y=talk\n\n[Session")]:
            with self.subTest(new):
                self.assertNotEqual(lab.installed_permissions(SHOWN.replace(old, new)),
                                    self.wanted)

    def test_an_unknown_option_is_an_error(self):
        with self.assertRaises(KeyError):
            lab.manifest_permissions("finish-args:\n  - --filesystem=home\n")


class Picture(unittest.TestCase):
    def test_colours_may_shift_a_little(self):
        self.assertTrue(lab.shows_target([[c + 9 for c in q] for q in lab.COLOURS]))

    def test_other_pictures_are_not_the_target(self):
        for picture in ([[0, 0, 0]] * 4, [[255, 255, 255]] * 4, lab.COLOURS[::-1], []):
            with self.subTest(picture):
                self.assertFalse(lab.shows_target(picture))


class FakeDesktop:
    """Shows one status after another, one for each time that somebody looks at it."""
    wait_to_see = lab.Desktop.wait_to_see
    name = "fake"

    def __init__(self, *attempts):
        self.attempts = list(attempts)
        self.status = ["7K3Q-9F2M waiting for the sharer to approve viewing"]

    def press(self, name):
        if name == "Connect":
            self.status = list(self.attempts.pop(0))

    def sees(self, pattern):
        text = self.status.pop(0) if len(self.status) > 1 else self.status[0]
        found = re.search(pattern.strip("^$") if "7K3Q" in text else pattern, text)
        return found and found.group(0)

    def can_press(self, _name):
        return self.status[0].startswith("Connected")

    def sharing(self):
        return False

    def viewer_colours(self):
        return []

    def __getattr__(self, _function):
        return lambda *args: None


class Connecting(unittest.TestCase):
    failure = ["Connecting…", "Connecting…",
               "connection failed: No addressing information available"]

    def connect(self, *attempts):
        sharer = FakeDesktop(*attempts)
        clock = iter(range(10_000))
        with mock.patch.multiple(lab.time, sleep=lambda _s: None, monotonic=lambda: next(clock)), \
                mock.patch.object(lab, "step") as step:
            lab.connect(FakeDesktop(), sharer, "bootstrap")
        return [call.args[0] for call in step.call_args_list]

    def test_any_failure_is_reported_and_tried_again(self):
        steps = self.connect(self.failure, ["Connecting…", "Connected — verify"])
        self.assertEqual(steps[1], f"attempt 1: {self.failure[-1]!r}")
        self.assertEqual(steps[-1], "connected")

    def test_it_gives_up_after_three_attempts(self):
        with self.assertRaisesRegex(AssertionError, "never found the helper"):
            self.connect(*[self.failure] * 3)


class LockingDesktop:
    """A sharer whose screen can lock, and a helper who gets nothing."""
    wait_to_see = lab.Desktop.wait_to_see
    name = "fake"

    def __init__(self, flaw=None):
        self.flaw, self.locked, self.dialog, self.message, self.calls = flaw, False, False, None, []

    def refuse(self):
        self.message = "Your screen is locked. Unlock your screen before sharing it with a helper."
        self.dialog = self.flaw == "dialog stays"

    def lock_screen(self):
        self.calls.append("lock")
        self.locked = True
        if self.dialog:
            self.refuse()

    def unlock_screen(self):
        self.calls.append("unlock")
        self.locked = False
        self.dialog = self.dialog or self.flaw == "retry"

    def press(self, name):
        self.calls.append(name)
        if name != "Allow View-Only":
            return
        if self.locked and self.flaw != "dialog opens":
            self.refuse()
            return
        if self.locked:  # The flaw: the message, and a dialog all the same.
            self.refuse()
        self.dialog = True

    def dialog_open(self):
        return self.dialog

    def sees(self, pattern):
        found = self.message and re.search(pattern, self.message)
        return found and found.group(0)

    def sharing(self):
        return self.flaw == "shares"

    def can_press(self, _name):
        return False

    def viewer_colours(self):
        return []


class LockedScreen(unittest.TestCase):
    scenarios = (lab.locked_before_consent, lab.locked_during_dialog)

    def run_scenario(self, scenario, sharer):
        clock = iter(range(10_000))
        with mock.patch.multiple(lab.time, sleep=lambda _s: None, monotonic=lambda: next(clock)), \
                mock.patch.object(lab, "step"), mock.patch.object(lab, "connect"):
            scenario(LockingDesktop(), sharer, "bootstrap")

    def test_the_screen_is_locked_at_the_right_time(self):
        for scenario, order in zip(self.scenarios, (["lock", "Allow View-Only", "unlock"],
                                                    ["Allow View-Only", "lock", "unlock"])):
            with self.subTest(scenario.__name__):
                sharer = LockingDesktop()
                self.run_scenario(scenario, sharer)
                self.assertEqual(sharer.calls, order)

    def test_sharing_a_dialog_or_a_retry_fails(self):
        for scenario in self.scenarios:
            for flaw in ("shares", "retry"):
                with self.subTest(scenario.__name__, flaw=flaw), self.assertRaises(AssertionError):
                    self.run_scenario(scenario, LockingDesktop(flaw))
        for scenario, flaw in zip(self.scenarios, ("dialog opens", "dialog stays")):
            with self.subTest(scenario.__name__, flaw=flaw), self.assertRaises(AssertionError):
                self.run_scenario(scenario, LockingDesktop(flaw))


if __name__ == "__main__":
    unittest.main()
