#!/usr/bin/env bash
# Runs inside the virtme-ng guest of the "Old kernel" steps in ci.yaml. Checks which kernel booted, then runs the
# elevation shim's, the fork-exec core's and the process groups' tests on it: first as the unprivileged user that
# built them, with a setuid-root copy of the test binary for the tests that need one, then as root for the tests that
# need root. `holders::of`'s tests run as that user too: on the oldest kernel `fdinfo` shows no inode and is not
# readable by a process that is not dumpable, and `statx` names no mount. Its root caller's test runs in the root run.
# It writes <result file> only on full success ("ok <tag> <uname -r>"); the host step reads that file, so a guest that
# failed, or never ran, cannot pass the job.
# Usage: shim-old-kernel-guest.sh <kernel tag, such as v5.6> <result file> <uid> <gid> <test binary>
set -euo pipefail

kernel="${1:?kernel tag}"
result="${2:?result file}"
uid="${3:?uid of the user that built the tests}"
gid="${4:?gid of the user that built the tests}"
testbin="${5:?the built cosca_testbin}"

rm -f "$result"
trap 'status=$?; if ((status != 0)); then echo "failed (exit $status)" >"$result"; fi' EXIT

release="$(uname -r)"
echo "uname -r: $release"
want="${kernel#v}"
# `6.1` names 6.1.x, never 6.10.
if [[ "$release" != "$want" && "$release" != "$want".* && "$release" != "$want"-* ]]; then
    echo "booted $release, not $kernel"
    exit 1
fi

# `devvm/lane-env.sh` turns off the default-off groups and those whose kernel feature this kernel lacks; each run then
# opts in to its own.
. "$(dirname "${BASH_SOURCE[0]}")/../../devvm/lane-env.sh"
# As in the step that built the tests: cargo builds cosca again under another value.
export CARGO_INCREMENTAL=0
groups_unprivileged=(COSCA_TEST_SETUID=1 COSCA_TEST_SETUID_CONSENT=1)
groups_root=(COSCA_TEST_NAMESPACES=1 COSCA_TEST_NAMESPACES_CONSENT=1
    COSCA_TEST_TRACER=1 COSCA_TEST_TRACER_CONSENT=1 COSCA_TEST_UID_SWITCH=1 COSCA_TEST_UID_SWITCH_CONSENT=1
    "SKULD_LABELS=namespaces | tracer | uid_switch")
filter='test(elevation::shim::) | test(child::spawn::fork_exec) | test(child::spawn::fork_spawn)'
# Before Linux 5.14 a process that is not dumpable may not read its own `fdinfo`.
filter+=' | test(a_caller_that_is_not_dumpable_opens_and_kills_a_process)'
# A process group's kill, terminate, graceful shutdown and drop, sync and async. `test(child::graceful)` matches
# `tokio::child::graceful` too, and `tokio::child::child_tests` holds the async drop's.
group_filter='test(containment::unix::) | test(child::group_) | test(child::drop_) | test(child::graceful)'
group_filter+=' | test(child::root_left_group_tests) | test(child::root_state_tests)'
group_filter+=' | test(child::root_number_matrix_tests) | test(child::foreign_reap_tree_tests)'
group_filter+=' | test(child::spawn::identity_group_tests) | test(tokio::child::child_tests)'
root_only=(namespaces_a_kill_tree_answers_as_documented_under_each_hidepid)
# This test needs more than Linux 5.6: a `/proc` mount with a `hidepid` of its own and `hidepid=4` (5.8).
if [[ "$want" == 5.6 ]]; then
    group_filter="($group_filter) & !test(namespaces_a_kill_tree_answers_as_documented_under_each_hidepid)"
    root_only=()
fi
filter+=" | ($group_filter)"
nextest=(cargo nextest run --locked --features tokio --lib --no-fail-fast --no-tests=fail -E "$filter")
# The public `kill_tree`, `terminate_tree` and graceful shutdown. On Linux, `contain_without_cgroup` gives these tests
# a session, and so a process group.
public_group_filter='(binary(spawn_io) & (test(=unix_kill_tree_reaps_the_grandchild)'
public_group_filter+=' | test(=unix_terminate_tree_reaps_the_grandchild)))'
public_group_filter+=' | (binary(tokio_control) & (test(=async_kill_tree_tears_down_tree)'
public_group_filter+=' | test(=async_graceful_tree_cancel_does_not_escalate)))'

passed() { # <log> <test name>: the log says the test passed
    grep -E "^[[:space:]]*PASS .*[: ]$2\$" "$1" >/dev/null || {
        echo "the test $2 did not pass or did not run"
        return 1
    }
}

# The setuid-root copy of the test binary, in a directory the unprivileged user can enter.
helper_dir="$(mktemp -d)"
chmod 755 "$helper_dir"
helper="$helper_dir/cosca_testbin_setuid"
cp "$testbin" "$helper"
chown root:root "$helper"
chmod 4755 "$helper"

# The same-uid tests, as the user that built them: with no capability, the kernel validates the
# credentials a peer sends (SCM_CREDENTIALS), which root skips.
unpriv_log="$(mktemp)"
status=0
setpriv --reuid="$uid" --regid="$gid" --clear-groups env "${groups_unprivileged[@]}" "COSCA_TESTCFG_SETUID_HELPER=$helper" \
    "${nextest[@]}" --test spawn_io --test tokio_control -E "$public_group_filter" >"$unpriv_log" 2>&1 || status=$?
cat "$unpriv_log"
((status == 0)) || exit "$status"
for name in foreign_writer_of_a_is_refused owner_exit_before_answer_is_123 owner_pidfd_errno_mapping \
    owner_pidfd_emfile_is_116_not_123 owner_exit_kills_the_program_despite_fd_copies \
    a_signal_after_the_answer_and_before_the_start_is_not_started \
    the_kernel_refuses_credentials_that_are_not_the_senders setuid_shim_is_refused_before_anything \
    the_vfork_kind_returns_only_after_the_child_ran_its_steps \
    a_fork_without_exec_holding_the_channel_does_not_hold_the_return \
    a_child_fd_on_the_status_channels_number_does_not_hide_a_failed_exec \
    a_failed_exec_is_an_error_with_two_of_fds_0_to_2_closed \
    kill_group_sends_by_the_number_on_a_kernel_without_the_group_flag \
    each_send_by_the_group_number_has_its_own_check_right_before_it \
    a_root_in_the_group_is_reached_by_its_one_resend_whatever_the_listing_found \
    a_sigterm_to_a_group_in_the_callers_session_names_the_refuser \
    a_caller_that_is_not_dumpable_opens_and_kills_a_process \
    unix_kill_tree_reaps_the_grandchild unix_terminate_tree_reaps_the_grandchild \
    kill_group_signals_by_the_route_the_running_kernel_has \
    dropping_a_running_process_group_child_still_kills_the_group_and_does_not_warn \
    a_drop_after_its_own_wait_below_6_9_kills_the_group_by_its_number \
    child_graceful_shutdown_tree_tears_down_tree async_graceful_shutdown_tree_graceful_root_sigterm \
    async_kill_tree_tears_down_tree async_graceful_tree_cancel_does_not_escalate; do
    passed "$unpriv_log" "$name"
done

# `holders::of`'s, as the same user. The test that is not dumpable prints whether it could read its own `fdinfo`.
holders_log="$(mktemp)"
setpriv --reuid="$uid" --regid="$gid" --clear-groups \
    cargo nextest run --locked --features tokio --no-fail-fast --no-tests=fail --lib --test holders \
    --success-output immediate \
    -E 'test(holders::) | binary(holders)' >"$holders_log" 2>&1 || status=$?
cat "$holders_log"
((status == 0)) || exit "$status"
for name in a_caller_that_is_not_dumpable_names_a_holder a_holder_the_caller_may_not_look_at_is_refused \
    a_process_that_has_the_file_open_is_named a_caller_that_cannot_read_its_own_fdinfo_still_asks; do
    passed "$holders_log" "$name"
done

# The tests that need root: pid namespaces, a tracer, a real uid switch. The second `-E` adds `holders::of`'s;
# the labels leave only the one whose root caller switches a holder to another uid.
root_log="$(mktemp)"
env "${groups_root[@]}" "${nextest[@]}" -E 'test(holders::)' >"$root_log" 2>&1 || status=$?
cat "$root_log"
((status == 0)) || exit "$status"
for name in owner_reaped_and_reused_after_a_is_123 owner_pid_reused_before_connect_never_starts \
    reaped_childs_pid_reused_leaves_the_stranger_alive \
    traced_zombie_waits_for_the_tracer_and_reports_the_exact_status cosca_with_ruid_ne_euid_starts \
    missing_proc_is_refused_and_says_proc_must_be_mounted a_root_caller_names_another_users_holder \
    "${root_only[@]}" \
    namespaces_a_member_with_a_stat_mounted_over_it_is_found_by_its_number \
    namespaces_two_sessions_read_as_0_are_not_one_session; do
    passed "$root_log" "$name"
done

echo "ok $kernel $release" >"$result"
