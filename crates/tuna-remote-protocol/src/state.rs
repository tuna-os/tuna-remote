//! Session state machine and 3-point consent verification types.
//!
//! Matches `docs/protocol-sketch.md` §3 and `docs/security-model.md` §4.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Exact session states from `docs/protocol-sketch.md` §3.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionState {
    #[serde(rename = "WAITING_FOR_SHARER")]
    WaitingForSharer,
    #[serde(rename = "DISCOVERED")]
    Discovered,
    #[serde(rename = "CONNECTED")]
    Connected,
    #[serde(rename = "VIEWING")]
    Viewing,
    #[serde(rename = "CONTROLLING")]
    Controlling,
    #[serde(rename = "ENDED")]
    Ended { revoked: bool },
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum StateError {
    #[error("invalid state transition from {from:?} to {to:?}")]
    InvalidTransition {
        from: SessionState,
        to: SessionState,
    },

    #[error("remote input rejected in state {0:?} (CONTROLLING required)")]
    InputNotAllowed(SessionState),
}

/// Deterministic state machine enforcing view-before-control and irreversible end/revoke.
#[derive(Clone, Debug)]
pub struct SessionStateMachine {
    state: SessionState,
}

impl SessionStateMachine {
    pub fn new(initial: SessionState) -> Self {
        Self { state: initial }
    }

    pub fn state(&self) -> SessionState {
        self.state
    }

    pub fn is_ended(&self) -> bool {
        matches!(self.state, SessionState::Ended { .. })
    }

    /// True strictly when state is `CONTROLLING`.
    pub fn accepts_remote_input(&self) -> bool {
        matches!(self.state, SessionState::Controlling)
    }

    /// True when screen viewing is active (`VIEWING` or `CONTROLLING`).
    pub fn allows_media(&self) -> bool {
        matches!(
            self.state,
            SessionState::Viewing | SessionState::Controlling
        )
    }

    pub fn mark_discovered(&mut self) -> Result<(), StateError> {
        self.transition(SessionState::WaitingForSharer, SessionState::Discovered)
    }

    pub fn mark_connected(&mut self) -> Result<(), StateError> {
        match self.state {
            SessionState::WaitingForSharer | SessionState::Discovered => {
                self.state = SessionState::Connected;
                Ok(())
            }
            other => Err(StateError::InvalidTransition {
                from: other,
                to: SessionState::Connected,
            }),
        }
    }

    pub fn grant_view(&mut self) -> Result<(), StateError> {
        self.transition(SessionState::Connected, SessionState::Viewing)
    }

    pub fn grant_control(&mut self) -> Result<(), StateError> {
        // Control MUST escalate from VIEWING, never directly from CONNECTED or WAITING.
        self.transition(SessionState::Viewing, SessionState::Controlling)
    }

    pub fn release_control(&mut self) -> Result<(), StateError> {
        self.transition(SessionState::Controlling, SessionState::Viewing)
    }

    pub fn end(&mut self, revoked: bool) -> SessionState {
        if !matches!(self.state, SessionState::Ended { .. }) {
            self.state = SessionState::Ended { revoked };
        }
        self.state
    }

    fn transition(
        &mut self,
        expected_from: SessionState,
        to: SessionState,
    ) -> Result<(), StateError> {
        if self.state == expected_from {
            self.state = to;
            Ok(())
        } else {
            Err(StateError::InvalidTransition {
                from: self.state,
                to,
            })
        }
    }
}

/// Three independent consent enforcement points (`docs/security-model.md` §4).
///
/// All three must agree before remote input can reach `libei`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsentTriad {
    /// 1. Compositor-owned xdg-desktop-portal RemoteDesktop session is active with device access.
    pub portal_control_active: bool,
    /// 2. p2panda-auth 2-member group grants `Write` (control) permission to helper.
    pub group_control_granted: bool,
    /// 3. Daemon state machine is explicitly in `CONTROLLING` with libei opened.
    pub daemon_state: SessionState,
}

impl ConsentTriad {
    /// Returns `true` ONLY when all three independent enforcement points agree.
    pub fn is_control_allowed(&self) -> bool {
        self.portal_control_active
            && self.group_control_granted
            && self.daemon_state == SessionState::Controlling
    }

    /// Returns `true` when view-only screen sharing is permitted.
    pub fn is_view_allowed(&self, portal_view_active: bool, group_view_granted: bool) -> bool {
        portal_view_active
            && group_view_granted
            && matches!(
                self.daemon_state,
                SessionState::Viewing | SessionState::Controlling
            )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_machine_enforces_view_before_control_and_input_gating() {
        let mut sm = SessionStateMachine::new(SessionState::WaitingForSharer);
        assert!(!sm.accepts_remote_input());
        // Cannot jump straight from Waiting/Connected to Controlling
        assert!(sm.grant_control().is_err());

        sm.mark_discovered().unwrap();
        assert!(!sm.accepts_remote_input());

        sm.mark_connected().unwrap();
        assert!(!sm.accepts_remote_input());
        assert!(sm.grant_control().is_err());

        sm.grant_view().unwrap();
        assert!(sm.allows_media());
        assert!(!sm.accepts_remote_input());

        sm.grant_control().unwrap();
        assert!(sm.accepts_remote_input());

        sm.release_control().unwrap();
        assert!(!sm.accepts_remote_input());
        assert!(sm.allows_media());

        sm.end(true);
        assert!(!sm.accepts_remote_input());
        assert!(!sm.allows_media());
        assert!(sm.grant_view().is_err());
    }

    #[test]
    fn consent_triad_requires_all_three_enforcement_points() {
        let allowed = ConsentTriad {
            portal_control_active: true,
            group_control_granted: true,
            daemon_state: SessionState::Controlling,
        };
        assert!(allowed.is_control_allowed());

        // Disabling any single point blocks control
        assert!(!ConsentTriad {
            portal_control_active: false,
            ..allowed
        }
        .is_control_allowed());
        assert!(!ConsentTriad {
            group_control_granted: false,
            ..allowed
        }
        .is_control_allowed());
        assert!(!ConsentTriad {
            daemon_state: SessionState::Viewing,
            ..allowed
        }
        .is_control_allowed());
    }

    #[test]
    fn input_gate_is_closed_in_every_state_except_controlling() {
        for st in [
            SessionState::WaitingForSharer,
            SessionState::Discovered,
            SessionState::Connected,
            SessionState::Viewing,
            SessionState::Ended { revoked: false },
            SessionState::Ended { revoked: true },
        ] {
            assert!(
                !SessionStateMachine::new(st).accepts_remote_input(),
                "{st:?}"
            );
            let triad = ConsentTriad {
                portal_control_active: true,
                group_control_granted: true,
                daemon_state: st,
            };
            assert!(!triad.is_control_allowed(), "{st:?}");
        }
        assert!(SessionStateMachine::new(SessionState::Controlling).accepts_remote_input());
    }

    #[test]
    fn ended_session_cannot_be_revived() {
        let mut sm = SessionStateMachine::new(SessionState::Controlling);
        sm.end(true);
        assert!(sm.grant_view().is_err());
        assert!(sm.grant_control().is_err());
        assert!(sm.mark_connected().is_err());
        assert_eq!(sm.end(false), SessionState::Ended { revoked: true });
    }

    // ---- Mutation-testing pins (issue #104) ----

    const ALL_STATES: [SessionState; 7] = [
        SessionState::WaitingForSharer,
        SessionState::Discovered,
        SessionState::Connected,
        SessionState::Viewing,
        SessionState::Controlling,
        SessionState::Ended { revoked: false },
        SessionState::Ended { revoked: true },
    ];

    #[test]
    fn every_transition_succeeds_only_from_its_source_states() {
        use SessionState::*;
        type Op = fn(&mut SessionStateMachine) -> Result<(), StateError>;
        let ops: [(&str, Op, &[SessionState], SessionState); 5] = [
            (
                "mark_discovered",
                SessionStateMachine::mark_discovered,
                &[WaitingForSharer],
                Discovered,
            ),
            (
                "mark_connected",
                SessionStateMachine::mark_connected,
                &[WaitingForSharer, Discovered],
                Connected,
            ),
            (
                "grant_view",
                SessionStateMachine::grant_view,
                &[Connected],
                Viewing,
            ),
            (
                "grant_control",
                SessionStateMachine::grant_control,
                &[Viewing],
                Controlling,
            ),
            (
                "release_control",
                SessionStateMachine::release_control,
                &[Controlling],
                Viewing,
            ),
        ];
        for (name, op, from, to) in ops {
            for start in ALL_STATES {
                let mut sm = SessionStateMachine::new(start);
                let result = op(&mut sm);
                if from.contains(&start) {
                    assert_eq!(result, Ok(()), "{name} from {start:?}");
                    assert_eq!(sm.state(), to, "{name} from {start:?}");
                } else {
                    assert_eq!(
                        result,
                        Err(StateError::InvalidTransition { from: start, to }),
                        "{name} from {start:?}"
                    );
                    assert_eq!(sm.state(), start, "{name} must not move {start:?}");
                }
            }
        }
    }

    #[test]
    fn state_predicates_are_exact_in_every_state() {
        use SessionState::*;
        for st in ALL_STATES {
            let sm = SessionStateMachine::new(st);
            assert_eq!(sm.state(), st);
            assert_eq!(sm.is_ended(), matches!(st, Ended { .. }), "{st:?}");
            assert_eq!(
                sm.allows_media(),
                matches!(st, Viewing | Controlling),
                "{st:?}"
            );
            assert_eq!(sm.accepts_remote_input(), st == Controlling, "{st:?}");
        }
    }

    #[test]
    fn end_moves_a_live_session_to_ended_and_reports_it() {
        for st in &ALL_STATES[..5] {
            for revoked in [false, true] {
                let mut sm = SessionStateMachine::new(*st);
                assert_eq!(sm.end(revoked), SessionState::Ended { revoked });
                assert_eq!(sm.state(), SessionState::Ended { revoked });
                assert!(sm.is_ended());
            }
        }
    }

    #[test]
    fn consent_gates_follow_their_truth_tables() {
        for st in ALL_STATES {
            for portal in [false, true] {
                for group in [false, true] {
                    let triad = ConsentTriad {
                        portal_control_active: portal,
                        group_control_granted: group,
                        daemon_state: st,
                    };
                    assert_eq!(
                        triad.is_control_allowed(),
                        portal && group && st == SessionState::Controlling,
                        "control {triad:?}"
                    );
                    assert_eq!(
                        triad.is_view_allowed(portal, group),
                        portal
                            && group
                            && matches!(st, SessionState::Viewing | SessionState::Controlling),
                        "view {st:?} portal={portal} group={group}"
                    );
                }
            }
        }
    }
}
