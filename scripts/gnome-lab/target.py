"""A full-screen window per monitor that logs the input it receives."""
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


def on_activate(app):
    monitors = Gdk.Display.get_default().get_monitors()
    for i in range(monitors.get_n_items()):
        monitor = monitors.get_item(i)
        name = monitor.get_connector()
        window = Gtk.ApplicationWindow(application=app, title=name)
        window.set_child(Gtk.Label(label=name))
        watch(window, name)
        window.fullscreen_on_monitor(monitor)
        window.present()
        g = monitor.get_geometry()
        log("window", name, g.x, g.y, g.width, g.height)


app = Gtk.Application(application_id="org.example.Target")
app.connect("activate", on_activate)
app.run([])
