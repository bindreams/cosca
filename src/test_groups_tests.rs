//! Unit tests for the group rules, and re-exec tests that drive one real `NAMESPACES` test, one real `ROOT` test, one real `CGROUP` test and one real `TRACER` test under chosen environments. None of the bodies runs, so they are safe on any host. The re-exec tests, which exercise the macro's expansion, run on Linux only.

use crate::test_groups::{require_consent, require_enabled};
use crate::test_harness::{
    CGROUP, CTRL_PROXY, DRIVE_MAPPING, ELEVATION_ROUTES, NAMESPACES, PATH_PROBES, ROOT, SETUID, SHELL_EXECUTE,
    SHELL_PROBES, STRAY_SIGNAL, TRACER, UID_SWITCH, UNPRIVILEGED, WM_CLOSE,
};

fn env<'a>(vars: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |name| vars.iter().find(|(n, _)| *n == name).map(|(_, v)| v.to_string())
}

/// Mutant: a set group variable counts as consent.
#[skuld::test]
fn group_on_without_consent_fails_and_names_the_consent_variable() {
    for vars in [&[("COSCA_TEST_TRACER", "1")][..], &[("COSCA_TEST_TRACER", "2")]] {
        let why = require_consent("COSCA_TEST_TRACER", "does a thing", env(vars))
            .err()
            .expect("no consent");
        assert!(why.contains("COSCA_TEST_TRACER_CONSENT=1"), "{why}");
    }
}

/// Mutant: consent defaults to given.
#[skuld::test]
fn unset_consent_fails_and_names_the_variables() {
    let why = require_consent("COSCA_TEST_TRACER", "does a thing", env(&[]))
        .err()
        .expect("no consent");
    assert!(
        why.contains("COSCA_TEST_TRACER_CONSENT=1") && why.contains("COSCA_TEST_TRACER=0"),
        "{why}"
    );
}

/// Mutant: any non-empty consent counts.
#[skuld::test]
fn consent_other_than_1_fails() {
    for value in ["0", "yes", "true", " 1", ""] {
        let vars = [("COSCA_TEST_TRACER_CONSENT", value)];
        assert!(
            require_consent("COSCA_TEST_TRACER", "does a thing", env(&vars)).is_err(),
            "consent {value:?} was accepted"
        );
    }
}

/// Mutant: `require_enabled` asks for consent as well, so a group lacking only consent is ignored
/// instead of failing at setup.
#[skuld::test]
fn require_enabled_fails_only_for_0() {
    assert!(require_enabled("COSCA_TEST_X", env(&[])).is_ok());
    assert!(require_enabled("COSCA_TEST_X", env(&[("COSCA_TEST_X", "2")])).is_ok());
    let why = require_enabled("COSCA_TEST_X", env(&[("COSCA_TEST_X", "0")])).unwrap_err();
    assert!(why.contains("COSCA_TEST_X=0"), "{why}");
}

/// Mutants: setup grants without consent; the setup reads the group variable, which `requires` alone owns; it grants
/// a disabled group, so its tests run without consent when ignored tests are asked for.
#[skuld::test]
fn require_consent_grants_only_on_exactly_1() {
    assert!(require_consent("COSCA_TEST_X", "does a thing", env(&[("COSCA_TEST_X_CONSENT", "1")])).is_ok());
    let off = [("COSCA_TEST_X", "0"), ("COSCA_TEST_X_CONSENT", "1")];
    if let Err(why) = require_consent("COSCA_TEST_X", "does a thing", env(&off)) {
        panic!("the setup asked the off-switch again: {why}");
    }
    for vars in [
        &[][..],
        &[("COSCA_TEST_X_CONSENT", "yes")],
        &[("COSCA_TEST_X", "0")],
        &[("COSCA_TEST_X", "0"), ("COSCA_TEST_X_CONSENT", "yes")],
    ] {
        let why = require_consent("COSCA_TEST_X", "does a thing", env(vars))
            .err()
            .expect("no consent");
        assert!(
            why.contains("does a thing") && why.contains("COSCA_TEST_X_CONSENT=1"),
            "{why}"
        );
    }
}

/// Mutant: a row's fixture carries no label, or another row's, so `SKULD_LABELS=<label>` selects none of its tests (or someone else's).
#[skuld::test]
fn every_group_fixture_carries_exactly_its_label() {
    for (fixture, label) in [
        ("root", ROOT),
        ("namespaces", NAMESPACES),
        ("drive_mapping", DRIVE_MAPPING),
        ("setuid", SETUID),
        ("path_probes", PATH_PROBES),
        ("shell_execute", SHELL_EXECUTE),
        ("shell_probes", SHELL_PROBES),
        ("elevation_routes", ELEVATION_ROUTES),
        ("cgroup", CGROUP),
        ("tracer_group", TRACER),
        ("uid_switch", UID_SWITCH),
        ("stray_signal", STRAY_SIGNAL),
        ("unprivileged", UNPRIVILEGED),
        ("ctrl_proxy", CTRL_PROXY),
        ("wm_close", WM_CLOSE),
    ] {
        assert_eq!(skuld::fixture::collect_fixture_labels(&[fixture]), [label], "{fixture}");
    }
}

#[cfg(target_os = "linux")]
mod reexec {
    use crate::test_reexec::{command, suite_outcome, with_json_events, SuiteOutcome, NOCAPTURE};

    /// A real `NAMESPACES` test: it unshares namespaces, so only a granted group may run it.
    const NAMESPACES_TEST: &str =
        "os_process::linux::open::open_namespace_tests::namespaces_a_status_mounted_over_below_proc_keeps_live_foreign_kills_working";

    /// A real `ROOT` test: it needs a DAC bypass, so only a granted group may run it.
    const ROOT_TEST: &str = "lookup::lookup_base_tests::a_denied_candidate_is_denied_by_an_exec_child";

    /// A real `CGROUP` test, outside `containment::cgroup`, so only its fixture labels it `cgroup`.
    /// It makes cgroup leaves, so only a granted group may run it.
    const CGROUP_TEST: &str =
        "child::spawn::spawn_tests::cgroup_sync_identity_failure_settles_the_leaf_verdict_before_the_kill";

    /// A real `TRACER` test: it attaches a tracer with `ptrace`, so only a granted group may run it.
    const TRACER_TEST: &str = "child::owned::owned_tests::tracer::try_wait_leaves_a_ptrace_stop_for_the_tracer";

    struct Case {
        test: &'static str,
        var: &'static str,
        label: &'static str,
    }

    const NAMESPACES: Case = Case {
        test: NAMESPACES_TEST,
        var: "COSCA_TEST_NAMESPACES",
        label: "namespaces",
    };
    const ROOT: Case = Case {
        test: ROOT_TEST,
        var: "COSCA_TEST_ROOT",
        label: "root",
    };

    const CGROUP: Case = Case {
        test: CGROUP_TEST,
        var: "COSCA_TEST_CGROUP",
        label: "cgroup",
    };

    const TRACER: Case = Case {
        test: TRACER_TEST,
        var: "COSCA_TEST_TRACER",
        label: "tracer",
    };

    /// Re-execs this binary on exactly the case's test with the group's variables set as given (`None` removes them).
    fn run_case(case: &Case, group: Option<&str>, consent: Option<&str>) -> (SuiteOutcome, bool, String) {
        run_case_with(case, group, consent, None)
    }

    /// [`run_case`] with `SKULD_LABELS` set to `labels`.
    fn run_case_with(
        case: &Case,
        group: Option<&str>,
        consent: Option<&str>,
        labels: Option<&str>,
    ) -> (SuiteOutcome, bool, String) {
        let mut cmd = command(std::env::current_exe().expect("current_exe"));
        cmd.args(["--test-threads=1", "--exact", case.test, NOCAPTURE]);
        with_json_events(&mut cmd);
        let consent_var = format!("{}_CONSENT", case.var);
        for (var, value) in [
            (case.var, group),
            (consent_var.as_str(), consent),
            ("SKULD_LABELS", labels),
        ] {
            match value {
                Some(value) => cmd.env(var, value),
                None => cmd.env_remove(var),
            };
        }
        let output = crate::test_spawn::output_captured(&mut cmd).expect("re-exec this test binary");
        let outcome = suite_outcome(&output.stdout).expect("the child reports its suite");
        (
            outcome,
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        )
    }

    fn assert_group_zero_reports_ignored(case: &Case) {
        let (outcome, success, stdout) = run_case(case, Some("0"), None);
        assert_eq!(
            outcome,
            SuiteOutcome {
                test_count: 1,
                passed: 0,
                failed: 0,
                ignored: 1
            },
            "{stdout}"
        );
        assert!(success, "{stdout}");
    }

    fn assert_consent_refused(case: &Case, consent: Option<&str>) {
        assert_consent_refused_with(case, None, consent);
    }

    fn assert_consent_refused_with(case: &Case, group: Option<&str>, consent: Option<&str>) {
        let (outcome, success, stdout) = run_case(case, group, consent);
        assert_eq!(outcome.failed, 1, "{stdout}");
        assert_eq!(outcome.passed + outcome.ignored, 0, "{stdout}");
        assert!(!success, "{stdout}");
        assert!(stdout.contains(&format!("{}_CONSENT=1", case.var)), "{stdout}");
    }

    fn assert_label_selects(case: &Case) {
        let (outcome, _, stdout) = run_case_with(case, Some("0"), None, Some(case.label));
        assert_eq!(outcome.test_count, 1, "{stdout}");
        let (outcome, _, stdout) = run_case_with(case, Some("0"), None, Some(&format!("!{}", case.label)));
        assert_eq!(outcome.test_count, 0, "{stdout}");
    }

    /// Mutant: the group's `requires` never fails, so `=0` runs the test.
    #[skuld::test]
    fn group_zero_reports_ignored() {
        assert_group_zero_reports_ignored(&NAMESPACES);
    }

    /// Mutant: the group's setup does not check consent (the body then runs where it may).
    #[skuld::test]
    fn unset_consent_fails() {
        assert_consent_refused(&NAMESPACES, None);
    }

    /// Mutant: an enabled group needs no consent. `=1` is not consent.
    #[skuld::test]
    fn group_one_without_consent_fails() {
        assert_consent_refused_with(&NAMESPACES, Some("1"), None);
    }

    /// Mutant: any non-empty consent counts.
    #[skuld::test]
    fn consent_other_than_1_fails() {
        assert_consent_refused(&NAMESPACES, Some("yes"));
    }

    /// Mutant: the group's fixture carries no label, so `SKULD_LABELS=namespaces` selects none of its tests.
    #[skuld::test]
    fn the_group_label_selects_its_tests() {
        assert_label_selects(&NAMESPACES);
    }

    /// Mutant: the `ROOT` row's `requires` never fails, so `=0` runs the test.
    #[skuld::test]
    fn root_group_zero_reports_ignored() {
        assert_group_zero_reports_ignored(&ROOT);
    }

    /// Mutant: an enabled `ROOT` group needs no consent. `=1` is not consent.
    #[skuld::test]
    fn root_group_one_without_consent_fails() {
        assert_consent_refused_with(&ROOT, Some("1"), None);
    }

    /// Mutant: the `ROOT` setup does not check consent.
    #[skuld::test]
    fn root_unset_consent_fails() {
        assert_consent_refused(&ROOT, None);
    }

    /// Mutant: any non-empty consent counts for `ROOT`.
    #[skuld::test]
    fn root_consent_other_than_1_fails() {
        assert_consent_refused(&ROOT, Some("yes"));
    }

    /// Mutant: the `ROOT` fixture carries no label. The test drops the module default
    /// (`labels = []`), so the fixture's label alone selects it.
    #[skuld::test]
    fn the_root_label_selects_its_tests() {
        assert_label_selects(&ROOT);
    }

    /// Mutant: the `CGROUP` row's `requires` never fails, so `=0` runs the test.
    #[skuld::test]
    fn cgroup_group_zero_reports_ignored() {
        assert_group_zero_reports_ignored(&CGROUP);
    }

    /// Mutant: an enabled `CGROUP` group needs no consent. `=1` is not consent.
    #[skuld::test]
    fn cgroup_group_one_without_consent_fails() {
        assert_consent_refused_with(&CGROUP, Some("1"), None);
    }

    /// Mutant: the `CGROUP` setup does not check consent.
    #[skuld::test]
    fn cgroup_unset_consent_fails() {
        assert_consent_refused(&CGROUP, None);
    }

    /// Mutant: any non-empty consent counts for `CGROUP`.
    #[skuld::test]
    fn cgroup_consent_other_than_1_fails() {
        assert_consent_refused(&CGROUP, Some("yes"));
    }

    /// Mutant: the `CGROUP` fixture carries no label. The test sits outside `containment::cgroup`,
    /// so the fixture's label alone selects it.
    #[skuld::test]
    fn the_cgroup_label_selects_its_tests() {
        assert_label_selects(&CGROUP);
    }

    /// Mutant: the `TRACER` row's `requires` never fails, so `=0` runs the test.
    #[skuld::test]
    fn tracer_group_zero_reports_ignored() {
        assert_group_zero_reports_ignored(&TRACER);
    }

    /// Mutant: an enabled `TRACER` group needs no consent. `=1` is not consent.
    #[skuld::test]
    fn tracer_group_one_without_consent_fails() {
        assert_consent_refused_with(&TRACER, Some("1"), None);
    }

    /// Mutant: the `TRACER` setup does not check consent.
    #[skuld::test]
    fn tracer_unset_consent_fails() {
        assert_consent_refused(&TRACER, None);
    }

    /// Mutant: any non-empty consent counts for `TRACER`.
    #[skuld::test]
    fn tracer_consent_other_than_1_fails() {
        assert_consent_refused(&TRACER, Some("yes"));
    }

    /// Mutant: the `TRACER` fixture carries no label, so `SKULD_LABELS=tracer` selects none of its tests.
    #[skuld::test]
    fn the_tracer_label_selects_its_tests() {
        assert_label_selects(&TRACER);
    }
}
