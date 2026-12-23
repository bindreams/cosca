use super::fake::{Answer, FakeProcess};
use super::{Exit, OsProcess};
use crate::identity::Liveness;

/// Mutants: `Exit::Recheck => Liveness::Dead`; `Exit::Begun(_) => Liveness::Alive`.
#[skuld::test]
fn a_look_is_dead_only_once_the_exit_has_begun() {
    let running = FakeProcess::new([Answer::Running]);
    let look = running.exited().expect("the scripted look");
    assert!(matches!(look, Exit::Running(_)), "{look:?}");
    assert_eq!(Exit::Exited.liveness(), Liveness::Dead);
    let begun = Exit::Begun(std::io::ErrorKind::PermissionDenied.into());
    assert_eq!(begun.liveness(), Liveness::Dead);
    assert_eq!(look.liveness(), Liveness::Alive);
    assert_eq!(Exit::Recheck.liveness(), Liveness::Alive);
}
