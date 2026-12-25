"""Throwaway: runs, on macOS, the tests that the reset of a macOS child's signals (#1095 C2a) can affect, then applies each mutant and expects the test that names it to fail.

Run from the root of a checkout, on macOS. `check` as the argument only checks that each `old` occurs once.
"""

import subprocess
import sys
from pathlib import Path

SIGNAL = Path("src/signal.rs")
CORE = Path("src/child/spawn/fork_exec.rs")
SYSTEM = Path("src/child/spawn/fork_exec/macos.rs")

PENDING = "a_reset_child_keeps_a_caught_default_ignored_signal_pending_for_the_program"

DECIDES = "    if NOT_TERMINATING.contains(&signal) || STOPS.contains(&signal) {\n"
FORK_FAILED = "        Err(errno) => {\n            signals.in_parent();\n"
FORKED = "            signals.in_parent();\n            drop(write);\n"

ASKS = "unsafe { libc::pthread_main_np() } == 1"
STARTS = """        let companion = if on_main_thread {
            None
        } else {
            Some(Companion::start().map_err(SpawnError::Thread)?)
        };
"""
BLOCK = "        let mask = set_thread_mask(Some(&every_signal())).map_err(SpawnError::Mask)?;\n"
FORK = """    let signals = SignalPlan::before_fork(kind, handlers)?;
    // SAFETY: the caller's contract.
    match unsafe { fork(kind) } {
        Err(errno) => {
            signals.in_parent();
            Err(platform::fork_error(errno))
        }
        // SAFETY: this is the child, and the contract of `spawn` binds `first` and `steps`.
        Ok(Fork::Child) => unsafe {
            run_child(
                status.read.as_raw_fd(),
                write.as_raw_fd(),
                parent_end,
                &signals,
                program,
                first,
                steps,
                step_exit,
            )
        },
        Ok(Fork::Parent(child)) => {
            signals.in_parent();
            drop(write);
            Ok(Spawned { child, status })
        }
    }
"""
# Its own `fork`: `fork_libc` asserts that the forking thread holds `spawn_lock`, which would fail before the directory does.
FORK_ON_ANOTHER_THREAD = """    struct Moved<T>(T);
    unsafe impl<T> Send for Moved<T> {}
    impl<T> Moved<T> {
        fn take(self) -> T {
            self.0
        }
    }
    let _ = fork;
    let fork: ForkFn = |_| match unsafe { libc::fork() } {
        0 => Ok(Fork::Child),
        pid => Ok(Fork::Parent(NewChild { pid })),
    };
    let made = Moved(move || {
""" + FORK + """    });
    std::thread::scope(|scope| scope.spawn(move || Moved(made.take()())).join().unwrap().take())
"""

RESETS = "            reset_handlers(self.kind)?;\n"
LEAVES = "            if false {\n                reset_handlers(self.kind)?;\n            }\n"
IGNORED = "        if handler == libc::SIG_IGN {\n"
NOT_TERMINATING_TOO = "        if handler == libc::SIG_IGN || NOT_TERMINATING.contains(&signal) {\n"
IGNORED_NOT_KEPT = "        if false {\n"
AT_DEFAULT = """        if handler == libc::SIG_DFL {
            if kind != CloneKind::Plain && STOPS.contains(&signal) {
                // SAFETY: the caller's contract, with a signal libc accepts.
                unsafe { set_ignore_in_child(signal) }?;
            }
            continue;
        }
"""
BLOCKS_NONE = BLOCK.replace("Some(&every_signal())", "None")
START = "Some(Companion::start().map_err(SpawnError::Thread)?)"
ENDS = "    _ = ended.recv();\n"
ENDS_UNRETIRED = ENDS + "    if true {\n        return;\n    }\n"
RESTORED = """        let restored = set_thread_mask(Some(&self.mask));
        debug_assert_eq!(restored.err(), None, "pthread_sigmask(SIG_SETMASK)");
"""
WHY_THEN = """        // Only now that this thread accepts signals again: one that came between an earlier end and the restore would
        // be lost.
"""
END = "        drop(self.companion);\n"
JOINS = """            let joined = thread.join();
            debug_assert!(joined.is_ok(), "the companion panicked");
"""
RESTORES = "            match libc::sigprocmask(libc::SIG_SETMASK, &self.mask, std::ptr::null_mut()) {\n"
RESTORES_NOTHING = "            match libc::sigprocmask(libc::SIG_BLOCK, &self.mask, std::ptr::null_mut()) {\n"

FIRST = """        if let Some(Err(failure)) = first.map(|first| first(reporter)) {
            reporter.fail(Record::Step(failure))
        }
"""
RESET = """        if let Err(errno) = signals.in_child() {
            reporter.fail(Record::Reset(errno as u16))
        }
"""

STORM = "no_signal_of_a_storm_is_lost_or_outlives_a_spawn"
STORM_OF_WORKER = "no_signal_of_a_storm_is_lost_or_outlives_a_spawn_of_a_dispatch_worker"
# Their breaks need a signal at one moment of a spawn, so each must fail ten runs out of ten.
STORMS = {STORM, STORM_OF_WORKER}
REFUSED = "a_spawn_whose_companion_cannot_start_fails_before_the_fork"

MUTANTS = [
    ("the reset leaves the handlers", "a_reset_child_dies_of_a_terminating_signal_this_process_catches", SYSTEM, RESETS, LEAVES),
    ("a caught default-ignored signal gets SIG_DFL", PENDING, CORE, DECIDES, "    if STOPS.contains(&signal) {\n"),
    ("SIGCHLD is not in NOT_TERMINATING", PENDING, SIGNAL, "    libc::SIGCHLD,\n", ""),
    ("SIGURG is not in NOT_TERMINATING", PENDING, SIGNAL, "    libc::SIGURG,\n", ""),
    ("SIGWINCH is not in NOT_TERMINATING", PENDING, SIGNAL, "    libc::SIGWINCH,\n", ""),
    ("SIGCONT is not in NOT_TERMINATING", PENDING, SIGNAL, "    libc::SIGCONT,\n", ""),
    ("SIGIO is not in NOT_TERMINATING", PENDING, SIGNAL, '    #[cfg(target_os = "macos")]\n    libc::SIGIO,\n', ""),
    ("SIGINFO is not in NOT_TERMINATING", PENDING, SIGNAL, '    #[cfg(target_os = "macos")]\n    libc::SIGINFO,\n', ""),
    ("the reset skips NOT_TERMINATING", "a_caught_default_ignored_signal_raised_before_the_reset_runs_no_handler_of_this_process", CORE, IGNORED, NOT_TERMINATING_TOO),
    ("the parent blocks no signal", "a_signal_that_arrives_before_the_reset_acts_after_it", SYSTEM, BLOCK, BLOCKS_NONE),
    ("the reset sets ignored signals to SIG_DFL", "an_ignored_signal_stays_ignored_in_the_program_of_a_reset_child", CORE, IGNORED, IGNORED_NOT_KEPT),
    ("the child does not restore the mask", "a_reset_childs_program_gets_the_spawning_threads_mask", SYSTEM, RESTORES, RESTORES_NOTHING),
    ("the parent does not restore the mask", "a_reset_spawn_leaves_the_calling_threads_mask_as_it_was", CORE, FORKED, "            drop(write);\n"),
    ("the parent does not restore the mask after a failed fork", "a_reset_spawn_whose_fork_fails_leaves_the_calling_threads_mask_as_it_was", CORE, FORK_FAILED, "        Err(errno) => {\n"),
    ("there is no companion", "a_signal_that_only_the_calling_thread_accepts_is_handled_during_a_spawn", SYSTEM, ASKS, "true"),
    ("the companion starts after the block", "a_signal_that_only_the_calling_thread_accepts_is_handled_during_a_spawn", SYSTEM, STARTS + BLOCK, BLOCK + STARTS),
    ("the main thread gets a companion too", "a_signal_sent_while_the_only_thread_spawns_is_handled_on_it", SYSTEM, ASKS, "false"),
    ("the fork is made on another thread", "a_child_of_a_thread_with_its_own_directory_starts_in_it", CORE, FORK, FORK_ON_ANOTHER_THREAD),
    ("a caught stop signal gets SIG_DFL", "a_caught_stop_signal_does_not_stop_an_ordinary_spawn", CORE, DECIDES, "    if NOT_TERMINATING.contains(&signal) {\n"),
    ("the reset comes before the first step", "a_caught_signal_pending_at_the_fork_ends_a_child_whose_id_has_come", CORE, FIRST + RESET, RESET + FIRST),
    ("the walk leaves out the SIG_DFL case", "a_stop_signal_at_its_default_stops_an_ordinary_spawn_until_it_is_continued", CORE, AT_DEFAULT, "        _ = kind;\n"),
    ("the companion ends without looking", "the_companion_handles_a_signal_it_was_given_before_it_ends", SYSTEM, ENDS, ENDS_UNRETIRED),
    ("the spawn goes on without a companion", REFUSED, SYSTEM, START, "Companion::start().ok()"),
    ("the block comes first and is not undone", REFUSED, SYSTEM, STARTS + BLOCK, BLOCK + STARTS),
    *[
        row
        for storm in (STORM, STORM_OF_WORKER)
        for row in (
            ("the companion ends before the restore", storm, SYSTEM, RESTORED + WHY_THEN + END, END + RESTORED),
            ("the companion is not joined", storm, SYSTEM, JOINS, "            drop(thread);\n"),
            ("there is no companion", storm, SYSTEM, ASKS, "true"),
        )
    ],
]


def run(expression):
    command = ["cargo", "nextest", "run", "--locked", "--no-fail-fast", "-E", expression]
    done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return done.returncode, done.stdout


def main():
    for name, _, path, old, _ in MUTANTS:
        found = path.read_text(encoding="utf-8").count(old)
        if found != 1:
            sys.exit(f"{name}: {found} places in {path}")
    if sys.argv[1:] == ["check"]:
        return
    code, output = run("test(/child::spawn::/) | test(/drain_edge_tests::/) | test(/teardown_policy::/) | test(/os_process::macos/) | test(/suspended/) | binary(suspended) | binary(spawn_io)")
    print(output, flush=True)
    if code != 0:
        sys.exit(f"BASELINE failed: nextest {code}")
    print("BASELINE green", flush=True)
    wrong = []
    for name, test, path, old, new in MUTANTS:
        original = path.read_text(encoding="utf-8")
        path.write_text(original.replace(old, new), encoding="utf-8")
        runs = 10 if test in STORMS else 1
        failed = 0
        try:
            for _ in range(runs):
                code, output = run(f"test(/(^|::){test}$/)")
                # 100 is nextest's code for a run with failed tests.
                if code != 100 or "panicked at" not in output:
                    break
                failed += 1
        finally:
            path.write_text(original, encoding="utf-8")
        caught = failed == runs
        print(f"===== {'CAUGHT' if caught else 'NOT CAUGHT'} {failed}/{runs}: {name} ({test}), nextest {code}", flush=True)
        print("\n".join(output.splitlines()[-45:]), flush=True)
        if not caught:
            wrong.append(name)
    if wrong:
        sys.exit(f"not caught: {wrong}")


if __name__ == "__main__":
    main()
