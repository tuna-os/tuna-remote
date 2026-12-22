"""Tests for the parts of `flatpak_lab.py` that need no desktop. Run this file."""

import unittest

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


if __name__ == "__main__":
    unittest.main()
