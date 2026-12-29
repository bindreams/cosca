# cosca

Unified cross-platform subprocess management: spawning, stdio, process trees, stable identity, and elevation.

`std::process` hands you a child and little else. It cannot tell you whether the process you spawned is still the process you think it is, cannot tear down a process tree, cannot address a process it did not spawn, and cannot run one elevated. This crate covers those, with one API across Linux, macOS, and Windows, a `tokio` mirror behind a feature flag, and identities that can be written to disk and restored after a restart (`serde` feature).

On Linux, cosca needs `openat2` (kernel 5.6 or newer, and not blocked by a seccomp filter or an LSM): it reads `/proc` only through a checked directory fd. Without it a by-pid identity read fails with `Error::Unsupported` saying so. On kernels before 6.9, which read a child's identity from `/proc`, a spawn keeps such a child without an identity (`Child::id()` is `None`); a tree-walk spawn needs the identity and fails with that error inside `Error::MayHaveStarted`, since the child has already started when the spawn reads its identity.

The API is not stable; expect breaking changes in any 0.x release.

Platform requirements, including Linux 5.6 or newer, are in the crate documentation.

The design rules every change follows are in [docs/principles.md](docs/principles.md).

## Stopping a child

`terminate`, `terminate_tree`, `graceful_shutdown` and `graceful_shutdown_tree` ask a child to stop. What they send is an action the command carries, `Command::graceful_stop`: without one, `SIGTERM` on Unix and `Ctrl+Break` on Windows, as `stop::default` says. What each stop reaches on each platform is in the [`cosca::stop`](src/stop.rs) docs.

On Unix, a chosen signal, to the child or its whole tree:

```rust,ignore-windows
let mut command = cosca::run(["my-service"]);
command.contain().graceful_stop(|target| cosca::stop::send_signal(target, cosca::Signal::Int));
```

On Windows, Ctrl+C in place of Ctrl+Break goes through a helper process, and reaches a child only if its Ctrl+C is not ignored, which a console process group (`contain` makes one, except on a `pseudoconsole()`) causes unless the child has `new_console()`, and a creator that ignores Ctrl+C causes too. The `cosca::stop` docs have the example, with `cosca::init_helpers()` first thing in `main`: a Windows stop that would start the program as its own proxy panics if the program never called it.

## Running tests

Run the suite with [`cargo nextest`](https://nexte.st/) (`cargo install cargo-nextest`):
`cargo nextest run`. It's what CI runs, and nextest isolates each test in its own process.

The suite signals process groups and creates cgroup leaves and Job Objects, so run it in a VM
([`scripts/devvm`](scripts/README.md)), a container or CI, never directly on your machine. See
[principle 10](docs/principles.md#10-system-affecting-tests-run-in-a-sandbox).

### The harness

The lib and every integration test target run on [skuld](https://github.com/bindreams/skuld)
(`harness = false` in `Cargo.toml`), not libtest. Each target's `main` ends with
`test_harness::run_suite()`, from [`src/test_harness.rs`](src/test_harness.rs). It calls
`libtest_names()`, so test names keep libtest's `module::path::name` shape for nextest filters, and
`require_known_labels()`, so a name in `SKULD_LABELS` that the binary doesn't declare fails at
startup instead of selecting nothing (or, negated, everything). Labels are declared in the same
file. `SKULD_LABELS=<label>` selects a lane's tests, and only skuld binaries honour it: libtest
binaries ignore it and would run whole.

Libtest's `#[test]` never runs in a `harness = false` target, so
[`.github/libtest-lint`](.github/libtest-lint/src/main.rs) fails on any such attribute in a tracked
source file, whatever its `cfg`, and on any target left on the default harness. It parses source
and needs no build of the crate, so it runs in about a second as a prek hook and in CI's Lint job.

### Temp directories

The directories and files the tests take from `tempfile`'s default go in the system's temp
directory. To put them elsewhere, set `COSCA_TESTING_TEMP_ROOT` to a directory, in the environment
or in a `.env` file in the directory the tests start in; the file's value wins. Each package's tests
start in the package's own directory, so `cosca-path`'s tests read `cosca-path/.env`. A relative
path is taken from that directory, so `COSCA_TESTING_TEMP_ROOT=.tmp/tests` keeps them inside the
checkout, under the ignored `.tmp/`. An empty value means the system's directory. The tests write
many short-lived executables, which an antivirus scans one by one unless the directory is excluded.

- Of a `.env` file only the variable's own line is read, and by itself: the last such line, if there
  are several, and a value cannot span lines. A line that does not parse panics, naming the
  variable. The file is UTF-8: one that starts with a UTF-16 byte order mark or holds a NUL byte
  (Windows PowerShell 5.1's `>` and `Out-File` write UTF-16) panics the same way.
- In an unquoted or double-quoted value `\` starts an escape, so `D:\cosca-tmp` does not parse and
  `C:\new` holds a newline. On Windows write the path with forward slashes (`D:/cosca-tmp`) or in
  single quotes (`'D:\cosca-tmp'`), which are read literally.
- In an unquoted or double-quoted value `$name` is replaced by the environment's value of that name
  (nothing, when it is unset); single quotes keep it literal. Only a value that holds a `$` and
  becomes empty panics, naming the variable, so check a path with a `$` carefully: a name that is
  unset inside a longer path just vanishes from it. A `$` in a trailing ` #` comment does not count.
- The root's path has no whitespace or characters a shell reads as syntax: some tests put it on a
  command line unquoted.
- The process that resolves the root must be able to write to it; a test binary that cannot
  panics, naming the variable and the path. The processes it starts take the root as is and do not
  check, so the rule covers every identity the run drops to (a fixture that runs unprivileged, a root
  fixture without `CAP_DAC_OVERRIDE`). For a run as root or as another user, set no root (neither in
  the environment nor in `.env`) or one every identity of the run can write.
- On Unix the shim tests check every ancestor of the root: each is owned by the caller or by root,
  and none is group- or other-writable unless it is sticky. The root is made with mode 0700. They
  also refuse a root on a non-local filesystem (NFS, WSL's `/mnt/*`).
- Only what the tests take from `tempfile`'s default moves; paths they choose themselves (`/tmp`,
  `std::env::temp_dir()`) do not.

Parsing and resolution are in
[`cosca-path/src/test_temp_root.rs`](cosca-path/src/test_temp_root.rs).

### Doc tests

nextest doesn't run doctests, so CI runs them separately with `cargo test --doc`. An example that would act on a real process (spawn, open, kill) is `no_run`: it compiles and never runs. Claude Code agents in this repo deny plain
`cargo test` (`.claude/settings.json`), so an agent can't run that step locally either.

This file's Rust blocks are doctests too. Every fenced block names its language (rustdoc reads a fence
with none as Rust), and a block for one platform is tagged for the others to skip (`rust,ignore-windows`),
since a hidden `# ` line would show in the README.

### Test groups

A test group is declared once in [`src/test_groups.rs`](src/test_groups.rs) and gates its tests
the way [principles 9 and 10](docs/principles.md#9-tests-fail-loudly-and-never-silently-skip)
describe: `COSCA_TEST_<GROUP>=0` turns the group off (its tests report as ignored), and a
system-affecting group also fails without `COSCA_TEST_<GROUP>_CONSENT=1`. To keep a group off
on your machine without exporting variables each time, set the `=0` switches in the `[env]`
table of `~/.cargo/config.toml`.

Every switch, with `COSCA_TEST_` left off. Each is on unless set to `0`; "CI default" is what
`.github/test-group-defaults.env` gives the CI jobs, whose lanes turn a group on by setting it. A group
with a consent column of "yes" fails without `<GROUP>_CONSENT=1`.

| Switch               | Gates                                                                                     | Consent | CI default |
| -------------------- | ----------------------------------------------------------------------------------------- | ------- | ---------- |
| `ROOT`               | library tests that need a DAC bypass (run as root)                                        | yes     | off        |
| `UID_SWITCH`         | tests that run as real root and spawn and signal processes under other real uids          | yes     | off        |
| `NAMESPACES`         | tests that unshare namespaces and mount (Linux)                                           | yes     | off        |
| `TRACER`             | tests that attach a tracer to their own children, as a debugger would                     | yes     | off        |
| `SETUID`             | tests that run a setuid-root copy of the test helper                                      | yes     | off        |
| `CGROUP`             | tests that create, kill and remove cgroup v2 leaves, and fail on a leaf left behind       | yes     | off        |
| `ELEVATION`          | tests that elevate with `sudo`, `doas`, `pkexec`, `osascript` or `ShellExecuteEx`         | yes     | off        |
| `STRAY_SIGNAL`       | tests whose failure may signal an unrelated process                                       | yes     | off        |
| `DRIVE_MAPPING`      | the Windows test that maps a drive letter for the whole logon session                     | yes     | off        |
| `PATH_PROBES`        | Windows path-resolution canaries and surveys, which execute helper copies and make links  | yes     | off        |
| `SHELL_EXECUTE`      | Windows probes that elevate through `ShellExecuteEx` and register volatile App Paths keys | yes     | off        |
| `SHELL_PROBES`       | Windows probes that execute batch files through `ShellExecuteEx`                          | yes     | off        |
| `ELEVATION_ROUTES`   | Windows token and logon probes: derived tokens, scratch accounts, a scheduled task        | yes     | off        |
| `CTRL_PROXY`         | Windows tests that run the console-event proxy, which sends Ctrl+C or Ctrl+Break          | yes     | off        |
| `WM_CLOSE`           | Windows tests that open windows, desktops and a window station and post `WM_CLOSE`        | yes     | off        |
| `DEFAULT_TERMINAL`   | Windows tests whose new consoles your default terminal may show on your screen            | yes     | off        |
| `PIDFD_GROUP_SIGNAL` | tests that need Linux 6.9+ (`pidfd_send_signal` on a process group)                       | no      | on         |
| `PIDFD_GET_INFO`     | tests that need Linux 6.13+ (`PIDFD_GET_INFO` answers a cgroup id)                        | no      | on         |
| `UNPRIVILEGED`       | tests that mean something only without privilege (`RLIMIT_NPROC` does not bind root)      | no      | on         |
| `NON_ROOT`           | `cosca-path` tests of permission denial, which root bypasses                              | no      | on         |

A group with no consent variable asks for no consent. Where the host lacks what its tests need (a
kernel floor, a non-root user), they fail naming the switch, and `=0` turns the group off
there.

`ELEVATION` is an ordinary group of this kind: tests that really elevate with `sudo`, `doas`, `pkexec`,
`osascript` or `ShellExecuteEx(runas)`. `COSCA_TEST_ELEVATION=0` turns it off, and it needs
`COSCA_TEST_ELEVATION_CONSENT=1`. Run it only in a sandbox, set up as the elevation lanes in `.github/workflows/ci.yaml` do (passwords,
polkit, `doas`; on Linux `.github/scripts/elevation-lane.sh` is the whole lane). Those setups change system policy (the polkit rule, the macOS authorization right, the Windows
`ConsentPromptBehaviorAdmin` value), so undo them when you are done: `unattended-gui-elevation.py` saves the prior
state and restores it with `--revert` (same guard and root check as enabling; on Linux pass the same `--user`), and
`elevation-lane-sudoers.sh --cleanup` and `elevation-lane-linux.sh --cleanup` undo the rest.

`STRAY_SIGNAL` (`COSCA_TEST_STRAY_SIGNAL`) holds the tests that may signal an unrelated process of yours.
It needs `COSCA_TEST_STRAY_SIGNAL_CONSENT=1`, which CI sets; on your own machine set
`COSCA_TEST_STRAY_SIGNAL=0` to skip it, or run it in a container or VM.

`CTRL_PROXY` (`COSCA_TEST_CTRL_PROXY`, Windows) holds the tests that run the console-event proxy, which sends Ctrl+C or
Ctrl+Break to every process on a console. It needs `COSCA_TEST_CTRL_PROXY_CONSENT=1`, which CI's Windows job sets;
on your own machine set `COSCA_TEST_CTRL_PROXY=0` to skip it.

`WM_CLOSE` (`COSCA_TEST_WM_CLOSE`, Windows) holds the tests of `stop::send_wm_close`, which open windows and a console,
create desktops and a window station, start a process on one of them, and post `WM_CLOSE` to top-level windows of the
desktop. It needs `COSCA_TEST_WM_CLOSE_CONSENT=1`, which CI's Windows job sets, and fails without it; on your own
machine set `COSCA_TEST_WM_CLOSE=0` to skip it. Its window station test also needs an elevated Administrator, because
Windows lets only members of Administrators name a window station.

`DEFAULT_TERMINAL` (`COSCA_TEST_DEFAULT_TERMINAL`, Windows) holds the tests that start a `new_console()` child, whose
console Windows may hand to your default terminal, which shows it in a window. It needs
`COSCA_TEST_DEFAULT_TERMINAL_CONSENT=1`, which CI's Windows job sets, and fails without it; on your own machine set
`COSCA_TEST_DEFAULT_TERMINAL=0` to skip it.

`PIDFD_GET_INFO` (`COSCA_TEST_PIDFD_GET_INFO`) holds the cgroup tests that read a task's cgroup id through its
pidfd, which needs Linux 6.13+. The library supports older kernels, which read it through `/proc`. Its
precondition asks the kernel, so on an older one the tests fail naming the switch; set
`COSCA_TEST_PIDFD_GET_INFO=0` there to report them as ignored.

`X64_EMULATION` (`COSCA_TEST_X64_EMULATION`, ARM64 Windows) holds the tests that run an x64 child. They need an x64
build of `cosca_testbin_held_start`, named by `COSCA_TESTCFG_X64_HELD_START`, and fail without it; CI's Windows ARM64
job builds one. Set `COSCA_TEST_X64_EMULATION=0` to skip them.

### Tests that need root

Two test groups run only as root (principles 9 and 10 in `docs/principles.md`):

- `ROOT` (`COSCA_TEST_ROOT`): the library tests that need a DAC bypass (`SKULD_LABELS=root`).
- `UID_SWITCH` (`COSCA_TEST_UID_SWITCH`): `foreign_kill_surfaces_permission_denied` in
  `tests/process_root.rs`. It runs as real root, spawns children under two other real uids and
  re-execs itself as one of them.

For each group, `=0` turns it off: its tests report as ignored. Otherwise
`COSCA_TEST_<GROUP>_CONSENT=1` is required, and without it the test fails. An ordinary
(unprivileged) run sets both switches to `0`. CI's test jobs do this through `.github/test-group-defaults.env`; the root lanes in
`.github/workflows/ci.yaml` turn `ROOT` on, and turn `UID_SWITCH` on only in the lanes that are real
root (Linux root, `DAC_READ_SEARCH`, foreign `TMPDIR`, and macOS).

Run them in a throwaway container. Two steps, because `--network none` (below) cannot itself fetch anything: first a networked step
populates a named `CARGO_HOME` volume with cosca's own dependencies and `cargo-nextest` itself,
then the actual test run is fully offline and network-isolated:

```sh
( set -e
docker volume create cosca-root-test-cargo-home >/dev/null
docker volume create cosca-root-test-target >/dev/null

# 1. Networked: fetch dependencies and install cargo-nextest into the shared CARGO_HOME.
docker run --rm \
    -v "$PWD":/repo:ro \
    -v cosca-root-test-cargo-home:/usr/local/cargo \
    -v cosca-root-test-target:/target \
    -e CARGO_TARGET_DIR=/target \
    -w /repo \
    rust:1 \
    bash -c 'cargo fetch --locked && cargo install cargo-nextest --locked --quiet'

# 2. Offline and network-isolated: the two groups' tests (`PRIVILEGE_TESTS` in ci.yaml). Each
#    _CONSENT=1 consents to that group inside the sandbox; `=0` on the group would skip it.
docker run --rm --network none \
    -v "$PWD":/repo:ro \
    -v cosca-root-test-cargo-home:/usr/local/cargo:ro \
    -v cosca-root-test-target:/target \
    -e CARGO_TARGET_DIR=/target \
    -e CARGO_NET_OFFLINE=true \
    -e SKULD_LABELS=root \
    -e COSCA_TEST_ROOT_CONSENT=1 \
    -e COSCA_TEST_UID_SWITCH_CONSENT=1 \
    -w /repo \
    rust:1 \
    cargo nextest run --offline --no-tests=fail -E "binary(cosca) | binary(process_root)"
)
docker volume rm cosca-root-test-cargo-home cosca-root-test-target
```

- The container's default user is already root, so no `sudo` is needed inside it; the two
  `_CONSENT=1` variables unlock the tests' real privilege and stay inside the container. The repo
  is mounted read-only and the build goes to throwaway named volumes, so nothing on the host is
  touched.
- Don't lift the inner `cargo nextest run` out of the container and run it with `sudo` on the
  host: the consent variables are real, standing consent to switch uids and spawn/kill
  processes, and this project's own rule is that system-affecting tests run in a container or VM,
  never against this machine's own services.

## Checks

CI verifies the code in two ways only: prek hooks and tests. The Lint job runs `prek run --all-files`, minus the platform-dependent hooks (`cargo-clippy`, `cargo-doc`: they check the host target); every Test lane runs `cargo-doc` for its own platform after its tests, and the three lanes marked `lint` in the matrix run `cargo-clippy` last. A new check is therefore a hook in `prek.toml` or a test, and runs on a developer's machine as it does in CI, so each hook has to be fast enough for that. `cargo-clippy` is a pre-push hook (`prek run --hook-stage pre-push cargo-clippy`); `msrv-check`, which checks the workspace with its `rust-version` for each OS, runs in a CI job of its own and on request (`prek run --hook-stage manual msrv-check --all-files`); the rest run on commit. The `musl-check` hook needs `rustup target add x86_64-unknown-linux-musl`, and `msrv-check` needs that Rust version installed with the docs.rs targets `Cargo.toml` lists. The `actionlint` hook lints each workflow `run:` block with `shellcheck` only when it is on `PATH`; CI's runner has it, so install it locally to get the same findings.

## License

<img align="right" width="150px" height="150px" src="https://www.apache.org/foundation/press/kit/img/the-apache-way-badge/ASF_Badge_apacheway-purple.png">

Copyright 2026, Anna Zhukova

This project is licensed under the Apache 2.0 license. The license text can be found at [LICENSE](/LICENSE).

`src/quote/posix.rs` is a Rust port of the `internal/foundation/shlex` package from [JetBrains qodana-cli](https://github.com/JetBrains/qodana-cli), used under that project's Apache 2.0 license.
