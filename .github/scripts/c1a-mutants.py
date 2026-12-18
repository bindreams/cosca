"""Throwaway: applies each mutant, runs the one test that names it, and expects that test to fail."""

import subprocess
import sys
from pathlib import Path

CORE = Path("src/child/spawn/fork_exec.rs")
MACOS = Path("src/child/spawn/fork_exec/macos.rs")
PROGRAM = Path("src/child/spawn/program/macos.rs")

EXEC = "let errno = program.exec();"
STEP = "write_record(write, Record::Step(failure)).unwrap_or(());\n            libc::_exit(step_exit)"
EXECVE = "libc::execve(self.path, self.argv.as_ptr(), self.envp.as_ptr());"

MUTANTS = [
    ("wrong exec errno", "an_exec_that_fails_gives_its_errno_record", CORE, EXEC, "let _ = program.exec(); let errno = libc::EACCES;"),
    ("exec after a failed step", "a_step_that_fails_gives_its_record_and_the_program_never_runs", CORE, STEP, STEP.replace("libc::_exit", "program.exec(); libc::_exit")),
    ("127 after a failed step", "a_step_that_fails_gives_its_record_and_the_program_never_runs", CORE, STEP, STEP.replace("_exit(step_exit)", "_exit(127)")),
    ("no ready record", "a_child_that_was_ready_and_execed_is_started", CORE, "match write_record(write, Record::Ready) {", "match Ok::<(), i32>(()) {"),
    ("no exec", "a_child_that_was_ready_and_execed_is_started", CORE, EXEC, "let errno = libc::ENOENT;"),
    ("parent's environment", "the_child_gets_exactly_the_env_block_built_in_the_parent", PROGRAM, EXECVE, EXECVE.replace("self.envp.as_ptr()", "(*libc::_NSGetEnviron()).cast::<*const libc::c_char>().cast_const()")),
    ("SIGPIPE on the channel", "a_record_write_to_a_gone_reader_leaves_the_child_alive", CORE, "platform::prepare_write_end(&write)?;", ""),
    ("records on the old pipe", "records_after_a_move_reach_the_moved_pipe_and_it_ends_at_exec", CORE, "if let Err(e) = platform::put_on(write, self.fd) {", "if let Err(e) = Ok::<(), i32>(()) {"),
    ("moved end not close-on-exec", "the_moved_write_end_is_closed_by_the_exec", MACOS, "set_cloexec(fd)\n", "{ let _ = fd; Ok(()) }\n"),
    ("SIGPIPE on the moved pipe", "a_record_write_to_a_gone_moved_reader_leaves_the_child_alive", MACOS, "\n            .and_then(|()| set_no_sigpipe(write));", ";"),
]


def run(expression):
    command = ["cargo", "nextest", "run", "--locked", "--lib", "--no-fail-fast", "-E", expression]
    done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return done.returncode, done.stdout


def main():
    code, output = run("test(/fork_exec::macos_tests::/)")
    print(output, flush=True)
    if code != 0:
        sys.exit(f"BASELINE failed: nextest {code}")
    print("BASELINE green", flush=True)
    wrong = []
    for name, test, path, old, new in MUTANTS:
        original = path.read_text()
        if original.count(old) != 1:
            sys.exit(f"{name}: {original.count(old)} places in {path}")
        path.write_text(original.replace(old, new))
        try:
            code, output = run(f"test(/fork_exec::macos_tests::{test}$/)")
        finally:
            path.write_text(original)
        # 100 is nextest's code for a run with failed tests.
        caught = code == 100 and "panicked at" in output
        print(f"===== {'CAUGHT' if caught else 'NOT CAUGHT'}: {name} ({test}), nextest {code}", flush=True)
        print("\n".join(output.splitlines()[-45:]), flush=True)
        if not caught:
            wrong.append(name)
    if wrong:
        sys.exit(f"not caught: {wrong}")


main()
