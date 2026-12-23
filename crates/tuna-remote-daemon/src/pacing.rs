//! Keeps the shared screen live on a slow connection.
//!
//! Relays limit how fast they pass data on, and buffers on the way hide that from the
//! sender: without a limit, seconds of old video pile up there. So the capture waits while a
//! frame has been on its way for too long. It waits before the encoder, where a skipped
//! frame costs nothing: the next one is made from the newest picture, and no later frame
//! refers to one that was never sent.

use std::collections::BTreeMap;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How long a frame may be on its way before the capture waits. Must be longer than a normal
/// round trip, or a good connection with a distant peer would lose frames.
const MAX_FRAME_AGE: Duration = Duration::from_millis(200);

#[derive(Default)]
struct State {
    /// Frames the peer has not acknowledged yet, with the time each was sent.
    on_the_way: BTreeMap<u64, Instant>,
    next: u64,
    stopped: bool,
}

/// Shared by the capture, which waits, and the sender, which reports the frames.
#[derive(Default)]
pub struct FramePacer {
    state: Mutex<State>,
    changed: Condvar,
}

/// A frame on its way to the peer. Drop it when the frame has arrived or was given up.
pub struct FrameOnTheWay {
    pacer: Arc<FramePacer>,
    id: u64,
}

impl FramePacer {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn frame_sent(self: &Arc<Self>) -> FrameOnTheWay {
        let mut state = self.state();
        let id = state.next;
        state.next += 1;
        state.on_the_way.insert(id, Instant::now());
        FrameOnTheWay {
            pacer: self.clone(),
            id,
        }
    }

    /// Block until the connection has room for another frame, or until [`Self::stop`].
    pub fn wait_for_room(&self) {
        let full = |s: &mut State| {
            !s.stopped
                && s.on_the_way
                    .first_key_value()
                    .is_some_and(|(_, sent)| sent.elapsed() >= MAX_FRAME_AGE)
        };
        drop(
            self.changed
                .wait_while(self.state(), full)
                .unwrap_or_else(PoisonError::into_inner),
        );
    }

    /// Never block again: the capture is being torn down.
    pub fn stop(&self) {
        self.state().stopped = true;
        self.changed.notify_all();
    }
}

impl Drop for FrameOnTheWay {
    fn drop(&mut self) {
        self.pacer.state().on_the_way.remove(&self.id);
        self.pacer.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn waits(pacer: &Arc<FramePacer>) -> std::thread::JoinHandle<()> {
        let pacer = pacer.clone();
        std::thread::spawn(move || pacer.wait_for_room())
    }

    #[test]
    fn waits_for_an_old_frame_to_arrive_but_not_for_a_new_one() {
        let pacer = Arc::new(FramePacer::default());
        pacer.wait_for_room();
        let first = pacer.frame_sent();
        std::thread::sleep(MAX_FRAME_AGE);
        let second = pacer.frame_sent();
        let waiting = waits(&pacer);
        std::thread::sleep(Duration::from_millis(50));
        assert!(!waiting.is_finished(), "the first frame is late");
        drop(first);
        waiting.join().unwrap();
        drop(second);
    }

    #[test]
    fn stopping_ends_the_wait() {
        let pacer = Arc::new(FramePacer::default());
        let _late = pacer.frame_sent();
        std::thread::sleep(MAX_FRAME_AGE);
        let waiting = waits(&pacer);
        std::thread::sleep(Duration::from_millis(50));
        assert!(!waiting.is_finished());
        pacer.stop();
        waiting.join().unwrap();
    }
}
