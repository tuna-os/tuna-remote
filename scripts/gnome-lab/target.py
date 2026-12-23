"""A full-screen window per monitor that logs the input it receives.

With the name of a monitor as argument: a window on that monitor only, with a different
colour in each quarter, so that a picture of it can be recognised.
"""
import sys

import gi

gi.require_version("Gdk", "4.0")
gi.require_version("Gtk", "4.0")
from gi.repository import Gdk, Gtk


def log(*a):
    print(*a, flush=True)


def watch(window, name):
    motion = Gtk.EventControllerMotion()
    motion.connect("motion", lambda _c, x, y: log(name, "move", round(x), round(y)))
    window.add_controller(motion)

    click = Gtk.GestureClick(button=0)
    click.connect("pressed", lambda g, *_: log(name, "button-press", g.get_current_button()))
    click.connect("released", lambda g, *_: log(name, "button-release", g.get_current_button()))
    window.add_controller(click)
    scroll = Gtk.EventControllerScroll(flags=Gtk.EventControllerScrollFlags.BOTH_AXES)
    scroll.connect("scroll", lambda _c, dx, dy: log(name, "scroll", dx, dy))
    window.add_controller(scroll)

    def on_key(what):
        def handler(_c, _keyval, code, _state):
            log(name, what, code - 8)
            return False
        return handler

    keys = Gtk.EventControllerKey()
    keys.connect("key-pressed", on_key("key-press"))
    keys.connect("key-released", on_key("key-release"))
    window.add_controller(keys)


def quarters():
    """The colours are those that `flatpak_lab.py` expects."""
    css = Gtk.CssProvider()
    css.load_from_string("#q0 { background: #c02020; } #q1 { background: #20a020; }"
                         "#q2 { background: #2040c0; } #q3 { background: #e0c020; }")
    Gtk.StyleContext.add_provider_for_display(
        Gdk.Display.get_default(), css, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
    grid = Gtk.Grid(row_homogeneous=True, column_homogeneous=True)
    for i in range(4):
        grid.attach(Gtk.Box(name=f"q{i}", hexpand=True, vexpand=True), i % 2, i // 2, 1, 1)
    return grid


def on_activate(app):
    monitors = Gdk.Display.get_default().get_monitors()
    for i in range(monitors.get_n_items()):
        monitor = monitors.get_item(i)
        name = monitor.get_connector()
        if sys.argv[1:] and name not in sys.argv[1:]:
            continue
        window = Gtk.ApplicationWindow(application=app, title=name)
        window.set_child(quarters() if sys.argv[1:] else Gtk.Label(label=name))
        watch(window, name)
        window.fullscreen_on_monitor(monitor)
        window.present()
        g = monitor.get_geometry()
        log("window", name, g.x, g.y, g.width, g.height)


app = Gtk.Application(application_id="org.example.Target")
app.connect("activate", on_activate)
app.run([])
