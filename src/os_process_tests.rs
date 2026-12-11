use super::fake::{Answer, FakeProcess};
use super::{Exit, OsProcess};
use crate::identity::Liveness;

/// Mutant: `Exit::Recheck => Liveness::Dead`.
#[skuld::test]
fn a_look_is_dead_only_once_the_process_has_exited() {
    let running = FakeProcess::new([Answer::Running]);
    let look = running.exited().expect("the scripted look");
    assert!(matches!(look, Exit::Running(_)), "{look:?}");
    assert_eq!(Exit::Exited.liveness(), Liveness::Dead);
    assert_eq!(look.liveness(), Liveness::Alive);
    assert_eq!(Exit::Recheck.liveness(), Liveness::Alive);
}
