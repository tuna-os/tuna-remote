//! The keys that the helper holds down in the remote screen.
//!
//! Free of GTK, like [`crate::controller`], so that it is tested without a display.

use std::collections::BTreeSet;

use tuna_remote_protocol::InputEvent;

/// Tracks held keys so that nothing stays pressed on the other desktop. Takes XKB
/// keycodes, which are evdev codes plus 8.
#[derive(Debug, Default)]
pub struct HeldKeys(BTreeSet<u32>);

impl HeldKeys {
    /// `None` for a repeat, because the other desktop repeats held keys itself.
    pub fn press(&mut self, xkb: u32) -> Option<InputEvent> {
        let keycode = xkb.checked_sub(8).filter(|c| *c > 0)?;
        self.0.insert(keycode).then_some(event(keycode, true))
    }

    /// `None` if the press was never sent.
    pub fn release(&mut self, xkb: u32) -> Option<InputEvent> {
        let keycode = xkb.checked_sub(8)?;
        self.0.remove(&keycode).then_some(event(keycode, false))
    }

    pub fn release_all(&mut self) -> Vec<InputEvent> {
        let held = std::mem::take(&mut self.0);
        held.into_iter().map(|k| event(k, false)).collect()
    }
}

fn event(keycode: u32, pressed: bool) -> InputEvent {
    InputEvent::KeyboardKey { keycode, pressed }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_key_is_pressed_and_released_once() {
        let mut held = HeldKeys::default();
        assert_eq!(held.press(38), Some(event(30, true)));
        assert_eq!(held.press(38), None, "key repeat");
        assert_eq!(held.press(50), Some(event(42, true)));
        assert_eq!(held.release(38), Some(event(30, false)));
        assert_eq!(held.release(38), None);
        assert_eq!(held.release_all(), [event(42, false)]);
        assert_eq!(held.release_all(), []);
        assert_eq!(held.release(50), None);
    }

    #[test]
    fn codes_below_the_first_key_are_ignored() {
        let mut held = HeldKeys::default();
        for xkb in [0, 7, 8] {
            assert_eq!(held.press(xkb), None);
            assert_eq!(held.release(xkb), None);
        }
    }
}
