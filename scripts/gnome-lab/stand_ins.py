"""The two services of a real desktop without which GNOME in the lab cannot lock the screen.

Run as `stand_ins.py gdm` (system bus, as root) or `stand_ins.py session-manager` (session
bus). Neither locks anything: the lock screen and the portal stay those of GNOME.

- GNOME Shell has a lock screen only where GDM answers with its version.
- The portal that reports a locked screen to an app asks GNOME's screen saver only where
  `org.gnome.SessionManager` is running.
"""

import sys

from gi.repository import Gio, GLib

GDM = """<node><interface name="org.gnome.DisplayManager.Manager">
  <property name="Version" type="s" access="read"/>
</interface></node>"""


def main():
    loop = GLib.MainLoop()
    if sys.argv[1] == "gdm":
        bus = Gio.bus_get_sync(Gio.BusType.SYSTEM)
        bus.register_object("/org/gnome/DisplayManager/Manager",
                            Gio.DBusNodeInfo.new_for_xml(GDM).interfaces[0], None,
                            lambda *_: GLib.Variant("s", "50.0"), None)
        name = "org.gnome.DisplayManager"
    else:
        assert sys.argv[1] == "session-manager", sys.argv[1]
        bus = Gio.bus_get_sync(Gio.BusType.SESSION)
        # Owning the name is enough; calls to it fail, and their callers go on without.
        name = "org.gnome.SessionManager"
    Gio.bus_own_name_on_connection(bus, name, Gio.BusNameOwnerFlags.NONE, None,
                                   lambda *_: sys.exit(f"cannot own {name}"))
    loop.run()


main()
