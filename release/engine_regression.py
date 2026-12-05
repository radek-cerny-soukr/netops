import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, as_completed
from concurrent.futures.process import BrokenProcessPool
from contextlib import contextmanager
import json
import multiprocessing
import os
from pathlib import Path
import signal
import sys
import sysconfig
import tempfile
from threading import Event, Thread

from unit_shards import ShardError, check, ordered_partitions

ROLES = ("core", "helper", "auditor", "admin")
ADMIN_SHARDS = 6
PARALLEL_ROLES = ("core", "helper", "admin-1")
PYTEST_OPTIONS = ("-q", "--tb=long", "-p", "no:cacheprovider")
PROGRESS_SECONDS = 30
# These cases exercise the Darwin socket path, which intentionally uses /tmp
# even when TMPDIR points elsewhere.
ROOT_TMP_CASES = {
    "helper": frozenset({
        "tests/test_proxy.py::test_darwin_askpass_bind_failure_removes_its_directory",
        "tests/test_proxy.py::test_darwin_askpass_socket_is_owner_only_and_ignores_long_tmpdir",
    }),
}
# Seconds from engine profiling. An entry names either an entire module or a
# case (including a parametrized case). Unmeasured cases of a module with an entry
# share the rest of its seconds, each at least 0.02 s; cases of modules without an
# entry count 0.02 s.
PYTEST_SECONDS = {
    "core": {
        "tests/test_mutation_core_session.py": 14.12,
        "tests/test_fortinet_session.py": 11.15,
        "tests/test_capture_limits.py": 7.61,
        "tests/test_spawn_contract.py": 6.78,
        "tests/test_askpass_program.py": 6.31,
        "tests/test_session.py": 5.07,
        "tests/test_mutation_core_ssh.py": 3.47,
        "tests/test_malformed_inputs.py": 1.78,
        "tests/test_abandoned_workspaces.py": 1.70,
        "tests/test_sandbox_guard.py": 0.96,
        "tests/test_ssh_stream_block.py": 0.56,
        "tests/test_audit_processes.py": 0.56,
        "tests/test_bounded_inputs.py": 0.51,
    },
    "helper": {
        "tests/test_wifi_rest.py": 124,
        "tests/test_typed_secret_anchor_round5.py": 88,
        "tests/test_cut_floor_round7.py": 83,
        "tests/test_malformed_inputs.py": 55,
        "tests/test_error_branches_helper_proxy.py": 51,
        "tests/test_response_floor_1_0_8_and_main.py": 31,
        "tests/test_typed_secret_anchor_round3.py": 30,
        "tests/test_fortios_diagnostics.py": 30,
        "tests/test_proxy_contracts.py": 28,
        "tests/test_typed_secret_anchor_round4.py": 27,
        "tests/test_schema_report_redaction.py": 27,
        "tests/test_connection_pacing.py": 27,
        "tests/test_config_diff_fortios_line.py": 27,
        "tests/test_locate_review_replays.py": 26,
        "tests/test_structural_floor_round6.py": 25,
        "tests/test_locate_parallel_worker.py": 24,
        "tests/test_ssh_wire_safety.py": 23,
        "tests/test_xe_probes_xe_probes.py": 22,
        "tests/test_cli_errors.py": 21,
        "tests/test_locate_linux.py": 18,
        "tests/test_transport_classes_wire.py": 16,
        "tests/test_cut_floor_round7.py::test_fuzz_cut_of_a_json_document_keeps_the_released_floor": 36,
        "tests/test_typed_secret_anchor_round5.py::test_fuzz_value_is_hidden": 34,
        "tests/test_proxy_contracts.py::test_dependency_free_proxy_contracts": 27,
        "tests/test_cut_floor_round7.py::test_review_input_redact_then_cut[15899-16000]": 25,
        "tests/test_typed_secret_anchor_round3.py::test_proxy_rule_scales_linearly[lines]": 25,
        "tests/test_wifi_rest.py::test_triage_with_and_without_token_and_failed_rest": 24,
        "tests/test_wifi_rest.py::test_large_rest_lists_are_paged_after_parsing[wifi_clients-client-records]": 23,
        "tests/test_cut_floor_round7.py::test_fuzz_cut_redact_output_keeps_the_released_floors": 21,
        "tests/test_error_branches_helper_proxy.py::test_an_ssh_child_that_ignores_its_end_is_killed_and_reported_as_a_timeout": 20,
        "tests/test_schema_report_redaction.py::test_random_reports_page_into_valid_json_without_known_secrets": 18,
        "tests/test_malformed_inputs.py::test_operator_preflight_refuses_every_broken_file": 17,
        "tests/test_wifi_rest.py::test_large_rest_lists_are_paged_after_parsing[wifi_aps_live-managed_ap-records]": 16,
        "tests/test_secret_canaries.py::test_no_canary_leaves_the_helper": 16,
        "tests/test_error_branches_helper_proxy.py::test_a_request_the_server_can_no_longer_receive_ends_the_session": 15,
        "tests/test_response_floor_1_0_8_and_main.py::test_floor_ranges_keep_linear_time": 15,
        "tests/test_malformed_inputs.py::test_proxy_start_refuses_a_broken_runner_file_without_a_traceback": 13,
        "tests/test_review_regressions.py::test_peak_memory_of_the_line_diff_stays_within_what_it_charges": 12,
        "tests/test_config_cisco_ios.py::test_large_feed_has_no_whole_input_decode_or_split_copy": 12,
    },
    "admin-1": {
        "tests/test_fortios_a3_ipv6.py::test_address6_group6_and_blackhole_route_are_applied_read_back_and_undone": 15,
        "tests/test_fortios_a3_ipv6.py::test_group_update_and_delete_with_undo": 13,
        "tests/test_fortios_a3_ipv6.py::test_an_object_of_an_active_policy_changes_only_with_endpoint_impact": 10,
        "tests/test_fortios_a3_ipv6.py::test_route_update_and_delete_with_undo": 9,
        "tests/test_fortios_a3_ipv6.py::test_a_member_change_through_groups_with_a_space_reaches_the_policy_that_uses_them": 8,
        "tests/test_fortios_a3_ipv6.py::test_address6_range_and_fqdn_are_created_and_undone": 7,
        "tests/test_fortios_a3_ipv6.py::test_router_static6_undo_compares_key_and_attributes": 6,
        "tests/test_fortios_a3_ipv6.py::test_the_simulator_shows_created_objects_as_the_lab_device": 6,
        "tests/test_fortios_a3_ipv6.py::test_ipv6_group_with_a_member_name_containing_spaces_can_be_changed_and_undone[update]": 6,
    },
}
# Seconds per module from the 1.0.14 Admin run and the 1.0.16 profiling run on
# the local AMD host (JUnit times summed per file). Unmeasured modules use the
# 1.0.14 mean for modules under 10 s.
ADMIN_DEFAULT_WEIGHT = 3.3
ADMIN_WEIGHTS = {
    "tests/test_af34_r2.py": 85.9,
    "tests/test_af34_r3.py": 63.3,
    "tests/test_af34_r4.py": 71.5,
    "tests/test_af34_secrets.py": 114.2,
    "tests/test_af5_r2.py": 53.2,
    "tests/test_af7b_guards.py": 30.1,
    "tests/test_af7b_ports.py": 29.3,
    "tests/test_af7b_r2b.py": 21.2,
    "tests/test_changeset.py": 97.0,
    "tests/test_changeset_m1.py": 33.7,
    "tests/test_changeset_m2.py": 86.1,
    "tests/test_cisco_context_profiles.py": 33.8,
    "tests/test_cisco_forwarding_profiles.py": 19.2,
    "tests/test_cisco_identity.py": 91.6,
    "tests/test_cisco_maintenance_profiles.py": 9.5,
    "tests/test_cisco_port_settings.py": 28.4,
    "tests/test_cisco_routing_profiles.py": 43.9,
    "tests/test_downstream_switch_execution.py": 10.2,
    "tests/test_e15_fortios_snmp.py": 29.4,
    "tests/test_e15_fortios_users.py": 64.3,
    "tests/test_e15_fortios_webfilter.py": 60.2,
    "tests/test_eos_boot_operation.py": 1.5,
    "tests/test_eos_e21_guards.py": 12.3,
    "tests/test_eos_e21_maintenance.py": 0.1,
    "tests/test_eos_e21_profiles.py": 32.6,
    "tests/test_eos_eos_dynamic_routing.py": 10.4,
    "tests/test_eos_eos_static_routing.py": 10.9,
    "tests/test_eos_management_identity.py": 26.2,
    "tests/test_eos_restore_operation.py": 2.9,
    "tests/test_execute_notify_and_budget.py": 22.0,
    "tests/test_exos_aaa.py": 39.7,
    "tests/test_exos_acl.py": 10.2,
    "tests/test_exos_maintenance.py": 0.5,
    "tests/test_exos_port_admin_poe.py": 12.7,
    "tests/test_exos_secret_transport.py": 0.1,
    "tests/test_exos_switch_aggregation.py": 15.7,
    "tests/test_exos_switch_ip_routing.py": 11.1,
    "tests/test_exos_switch_port_controls.py": 21.8,
    "tests/test_fabric_engine_backup.py": 69.2,
    "tests/test_fabric_engine_exec.py": 0.3,
    "tests/test_fabric_engine_mcp_workflows.py": 7.8,
    "tests/test_fabric_engine_pair.py": 4.0,
    "tests/test_fabric_engine_profiles.py": 0.2,
    "tests/test_firewall_policy.py": 10.8,
    "tests/test_fortiadc_admin_runtime.py": 12.1,
    "tests/test_fortiadc_admin_session_scope.py": 16.2,
    "tests/test_fortiadc_audit_read.py": 52.9,
    "tests/test_fortiadc_e17_profiles.py": 14.7,
    "tests/test_fortiadc_e18_actions.py": 10.9,
    "tests/test_fortiadc_snmp_lifecycle.py": 23.2,
    "tests/test_fortinet_ssh_operation.py": 22.0,
    "tests/test_fortios_a1_services.py": 103.8,
    "tests/test_fortios_a2_policy.py": 92.5,
    "tests/test_fortios_a3_ipv6.py": 286.6,
    "tests/test_fortios_address_rename.py": 11.2,
    "tests/test_fortios_admin_trusthost.py": 30.8,
    "tests/test_fortios_ap.py": 19.0,
    "tests/test_fortios_firewall_addresses.py": 16.2,
    "tests/test_fortios_firewall_commit.py": 32.1,
    "tests/test_fortios_firewall_services.py": 11.1,
    "tests/test_fortios_lab_measurement.py": 25.7,
    "tests/test_fortios_maintenance.py": 0.2,
    "tests/test_fortios_management_tables.py": 144.5,
    "tests/test_fortios_network.py": 25.2,
    "tests/test_fortios_ntp.py": 72.5,
    "tests/test_fortios_oneshot.py": 16.1,
    "tests/test_fortios_referenced_subnet.py": 6.6,
    "tests/test_fortios_scoped_actions.py": 11.4,
    "tests/test_fortios_sdwan.py": 101.9,
    "tests/test_fortios_service_shapes.py": 16.8,
    "tests/test_fortios_snmp_community.py": 73.3,
    "tests/test_fortios_tables_registry.py": 47.1,
    "tests/test_fortios_write_scope.py": 61.4,
    "tests/test_gates.py": 16.7,
    "tests/test_ios.py": 25.0,
    "tests/test_ios_ios_access_control.py": 15.1,
    "tests/test_ios_ios_port_maintenance.py": 11.9,
    "tests/test_ios_ios_port_ownership.py": 14.8,
    "tests/test_ios_ios_static_routing.py": 13.9,
    "tests/test_ios_oneshot_endpoints.py": 12.0,
    "tests/test_ios_xe_access_control.py": 12.2,
    "tests/test_iosxe_snmp.py": 25.9,
    "tests/test_junos.py": 11.0,
    "tests/test_junos_aaa_maintenance.py": 24.9,
    "tests/test_junos_admin_profiles.py": 44.5,
    "tests/test_junos_junos_dhcp.py": 10.9,
    "tests/test_junos_junos_vlan_admin.py": 14.6,
    "tests/test_junos_ssh_connections.py": 19.7,
    "tests/test_limits_and_undo.py": 11.1,
    "tests/test_live_mcp_operations.py": 12.3,
    "tests/test_malformed_inputs.py": 177.9,
    "tests/test_mcp_undo_unblock.py": 12.3,
    "tests/test_nxos.py": 11.1,
    "tests/test_privacy_canaries.py": 17.7,
    "tests/test_ruckus_e23.py": 12.6,
    "tests/test_ruckus_new_profiles.py": 29.8,
    "tests/test_ruckus_wireless_dhcp.py": 26.1,
    "tests/test_ruckus_wireless_wlans.py": 20.2,
    "tests/test_webhook_safeguard.py": 18.1,
}


def admin_partitions(distribution):
    tests = distribution / "tests"
    paths = {path.relative_to(distribution).as_posix()
             for pattern in ("test_*.py", "*_test.py")
             for path in tests.rglob(pattern) if path.is_file()}
    weights = {path: ADMIN_WEIGHTS.get(path, ADMIN_DEFAULT_WEIGHT) for path in paths}
    # Admin 1 runs two pytest workers. Give it two shares of the module weight
    # before its collected cases are balanced between the workers.
    errors, partitions, _ = check(paths, ADMIN_SHARDS + 1, weights,
                                  serial=(), parallel=1)
    if errors:
        raise ShardError("; ".join(errors))
    partitions[0].extend(partitions.pop(1))
    return [sorted(partition) for partition in partitions]

class Results:
    def __init__(self):
        self.counts = Counter()
        self.skips = []

    def pytest_deselected(self, items):
        self.counts["deselected"] += len(items)

    def pytest_runtest_logreport(self, report):
        if report.failed:
            self.counts["failed" if report.when == "call" else "error"] += 1
        elif report.skipped:
            self.counts["skipped"] += 1
            self.skips.append({"nodeid": report.nodeid, "reason": str(report.longrepr)})
        elif report.when == "call" and report.passed:
            self.counts["passed"] += 1


def memory_summary():
    root = Path(os.environ.get("NETOPS_ENGINE_CGROUP_ROOT", "/sys/fs/cgroup"))

    def read(name):
        try:
            return (root / name).read_text(encoding="ascii").strip()
        except (OSError, UnicodeError):
            return ""

    events = dict(fields for line in read("memory.events").splitlines()
                  if len(fields := line.split()) == 2)
    values = {name: read(name) for name in ("memory.current", "memory.peak", "memory.max")}
    values.update((f"memory.events.{name}", events.get(name, "")) for name in ("oom", "oom_kill"))
    return " ".join(f"{name}={value if value.isdecimal() or value == 'max' else 'n/a'}"
                    for name, value in values.items())


class LaneDiagnostics:
    def __init__(self, directory, sizes):
        self.paths = {index: Path(directory) / f"lane-{index}.json"
                      for index in range(1, len(sizes) + 1)}
        self.sizes = sizes
        self.finished = set()

    def snapshot(self, index):
        try:
            return json.loads(self.paths[index].read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def describe(self, index, state, *, show_nodeid=False):
        nodeid, completed = state if state is not None else (None, 0)
        size = self.sizes[index - 1]
        total = str(size) if size is not None else "n/a"
        label = f"{index}: completed={completed}/{total}"
        return f"{label} nodeid={nodeid or 'n/a'}" if show_nodeid else label

    def failure(self, index, reason):
        lane = self.describe(index, self.snapshot(index), show_nodeid=True)
        print(f"\npytest partition {lane} ({reason}) | {memory_summary()}", flush=True)

    @contextmanager
    def monitor(self):
        stop = Event()
        # Pytest redirects stdout during serial tests. Keep the job's stream
        # before capture starts so progress and SIGTERM reach the live log.
        try:
            output = os.fdopen(os.dup(sys.stdout.fileno()), "w", encoding="utf-8", errors="backslashreplace")
        except (AttributeError, OSError, ValueError):
            output = sys.stdout

        def progress():
            while not stop.wait(PROGRESS_SECONDS):
                lanes = " | ".join(self.describe(index, self.snapshot(index)) for index in self.paths)
                print(f"\npytest progress | {lanes} | {memory_summary()}", file=output, flush=True)

        owner = os.getpid()

        def terminate(signum, _frame):
            if os.getpid() != owner:
                # A child forked by a test without exec inherits this handler.
                # It must die from the signal as before and not log a summary.
                signal.signal(signum, signal.SIG_DFL)
                os.kill(os.getpid(), signum)
                return
            lanes = []
            for index in self.paths:
                state = self.snapshot(index)
                if index not in self.finished and state is not None:
                    lanes.append(self.describe(index, state, show_nodeid=True))
            message = f"\npytest SIGTERM | {' | '.join(lanes) or 'no active partitions'} | {memory_summary()}"
            try:
                print(message, file=output, flush=True)
            except RuntimeError:
                # The signal can interrupt a write to the same buffered stream.
                os.write(output.fileno(), (message + "\n").encode("utf-8", errors="backslashreplace"))
            finally:
                # The engine is PID 1 in the container. Avoid waiting for a stuck
                # worker during executor shutdown when the job deadline expires.
                os._exit(128 + signum)

        previous = signal.signal(signal.SIGTERM, terminate)
        reporter = Thread(target=progress, daemon=True)
        reporter.start()
        try:
            yield
        finally:
            stop.set()
            reporter.join()
            signal.signal(signal.SIGTERM, previous)
            if output is not sys.stdout:
                output.close()


class Collection(Results):
    def __init__(self, selection=None, progress=None):
        super().__init__()
        self.selection = None if selection is None else frozenset(selection)
        self.tests = []
        self.progress = progress
        self.completed = 0

    def save_progress(self, nodeid):
        if self.progress is None:
            return
        # A killed worker can leave an incomplete temporary file. The parent
        # always reads the last complete snapshot.
        temporary = self.progress.with_suffix(".tmp")
        try:
            temporary.write_text(json.dumps((nodeid, self.completed)), encoding="utf-8")
            temporary.replace(self.progress)
        except OSError:
            pass

    def pytest_runtest_logstart(self, nodeid):
        self.save_progress(nodeid)

    def pytest_runtest_logfinish(self, nodeid):
        self.completed += 1
        self.save_progress(nodeid)

    def pytest_collection_modifyitems(self, items):
        if self.selection is not None:
            # The parent already assigned the full collection to these workers.
            # Deselects reported by pytest itself still fail the run.
            items[:] = [item for item in items if item.nodeid in self.selection]

    def pytest_collection_finish(self, session):
        self.tests = [item.nodeid for item in session.items]


def pytest_partition(tests, weights, ignored=()):
    minimum = 0.02
    known = set(tests) | {name.partition("::")[0] for name in tests} | set(ignored)
    for name in sorted(set(weights) - known):
        print(f"warning: PYTEST_SECONDS weight {name!r} matches no collected test or module", file=sys.stderr)
    remaining = Counter()
    measured = Counter()
    for name in tests:
        module = name.partition("::")[0]
        if name in weights:
            measured[module] += weights[name]
        else:
            remaining[module] += 1
    mean = {module: max(minimum, (weights.get(module, 0) - measured[module]) / count)
            for module, count in remaining.items()}
    estimates = {name: weights.get(name, mean.get(name.partition("::")[0], minimum)) for name in tests}
    return ordered_partitions(tests, 2, estimates)


def run_pytest(modules, basetemp, selection=None, isolate_tmp=False, progress=None):
    if progress is None:
        with tempfile.TemporaryDirectory(prefix="engine-progress-", dir=Path(basetemp).parent) as directory:
            diagnostics = LaneDiagnostics(directory, [None if selection is None else len(selection)])
            with diagnostics.monitor():
                try:
                    results, passed = run_pytest(modules, basetemp, selection, isolate_tmp, diagnostics.paths[1])
                except Exception:
                    diagnostics.failure(1, "serial run raised an exception")
                    raise
                if not passed:
                    diagnostics.failure(1, "failed")
                diagnostics.finished.add(1)
        return results, passed

    results = Collection(selection, progress)
    results.save_progress(None)
    if isolate_tmp:
        # The standalone target locks and other temporary files use TMPDIR.
        # Keep them independent for suites that reuse a synthetic target.
        temporary = Path("/tmp") / Path(basetemp).name
        temporary.mkdir(mode=0o700)
        os.environ["TMPDIR"] = str(temporary)
        tempfile.tempdir = None
    import pytest

    rc = pytest.main([*PYTEST_OPTIONS, f"--basetemp={basetemp}", *modules], plugins=[results])
    passed = complete_result(rc, results)
    if passed and selection is not None and Counter(results.tests) != Counter(selection):
        print("pytest collected a different set of tests than the partition selected", file=sys.stderr)
        passed = False
    return results, passed


def run_parallel_pytest(selection, weights, root_tmp_cases, basetemp_root=Path("/pytmp")):
    import pytest

    collection = Collection()
    rc = pytest.main([*PYTEST_OPTIONS, "--collect-only", "-qq", *selection], plugins=[collection])
    if rc or collection.counts or len(collection.tests) < 2:
        return collection, False
    regular = [name for name in collection.tests if name not in root_tmp_cases]
    root_tmp = [name for name in collection.tests if name in root_tmp_cases]
    lanes = [(lane, True) for lane in pytest_partition(regular, weights, root_tmp_cases)]
    if root_tmp:
        lanes.insert(0, (root_tmp, False))
    with tempfile.TemporaryDirectory(prefix="engine-progress-", dir=basetemp_root) as directory:
        diagnostics = LaneDiagnostics(directory, [len(lane) for lane, _ in lanes])
        outcomes = {}
        with diagnostics.monitor(), ProcessPoolExecutor(max_workers=2, mp_context=multiprocessing.get_context("spawn"),
                                                         max_tasks_per_child=1) as pool:
            tasks = {pool.submit(run_pytest, sorted({nodeid.partition("::")[0] for nodeid in lane}),
                                 basetemp_root / f"pytest-{index}", lane, isolate_tmp,
                                 diagnostics.paths[index]): index
                     for index, (lane, isolate_tmp) in enumerate(lanes, 1)}
            for task in as_completed(tasks):
                index = tasks[task]
                try:
                    lane, success = task.result()
                except BrokenProcessPool:
                    diagnostics.failure(index, "worker pool terminated abruptly")
                    lane, success = Results(), False
                    lane.counts["error"] = 1
                except Exception:
                    diagnostics.failure(index, "worker error")
                    raise
                else:
                    print(f"pytest partition {index}: {diagnostics.sizes[index - 1]} selected, {dict(lane.counts)}",
                          flush=True)
                    if not success:
                        diagnostics.failure(index, "failed")
                diagnostics.finished.add(index)
                outcomes[index] = lane, success
    results = Results()
    passed = True
    for lane, success in (outcomes[index] for index in sorted(outcomes)):
        results.counts.update(lane.counts)
        results.skips.extend(lane.skips)
        passed &= success
    return results, passed


def complete_result(exit_code, results):
    return (int(exit_code) == 0 and results.counts["passed"] > 0
            and not results.skips
            and not any(results.counts[name] for name in ("failed", "error", "skipped", "deselected")))

def engine_report(args, role, counts, skips, passed):
    return {
        "candidate_commit": args.candidate_commit, "candidate_image": args.candidate_image,
        "role": role, "counts": dict(counts), "conditional_skips": skips,
        "checks": [{
            "check": role + "-functional-regression",
            "status": "PASS" if passed else "FAIL",
            "detail": json.dumps(dict(counts), sort_keys=True) +
                      "; installed source and runtime data bytes verified; skipped or deselected tests block acceptance",
        }],
    }


def merge_admin_reports(args):
    distribution = Path(__file__).resolve().parents[1] / "components/netops-admin"
    partitions = admin_partitions(distribution)
    files = {path.name: path for path in args.merge_admin.iterdir()}
    expected = {f"admin-{number}.json" for number in range(1, ADMIN_SHARDS + 1)}
    if files.keys() != expected:
        raise ValueError(f"Admin report set differs: missing {sorted(expected - files.keys())}, "
                         f"unexpected {sorted(files.keys() - expected)}")
    total = 0
    for number, modules in enumerate(partitions, 1):
        shard = files[f"admin-{number}.json"]
        data = json.loads(shard.read_text())
        counts = data["counts"]
        passed = counts.get("passed")
        if type(passed) is not int or passed <= 0 or any(counts.get(key, 0) != 0 for key in
                                                        ("failed", "error", "skipped", "deselected")):
            raise ValueError(f"Admin shard {number} must pass every selected test")
        expected_report = engine_report(args, "admin", counts, [], True)
        if data != {**expected_report, "shard": number, "modules": modules}:
            raise ValueError(f"Admin shard {number} report does not match the expected run and modules")
        total += passed
    return engine_report(args, "admin", {"passed": total}, [], True)


def run(args):
    role, _, shard = args.role.partition("-")
    root = Path("/repo")
    distribution = root / "components" / ("netops-" + role)
    installed = Path(sysconfig.get_path("purelib", vars={"base": sys.base_prefix}))
    mismatches = []
    for path in (distribution / "src").rglob("*"):
        if not path.is_file() or "__pycache__" in path.parts or path.suffix == ".pyc":
            continue
        other = installed / path.relative_to(distribution / "src")
        if not other.is_file() or other.read_bytes() != path.read_bytes():
            mismatches.append(str(path.relative_to(root)))
    if mismatches:
        raise RuntimeError("Tests and installed application differ: " + ", ".join(mismatches))
    os.environ.pop("NETOPS_ASKPASS_PROGRAM", None)
    os.chdir(distribution)
    modules = admin_partitions(distribution)[int(shard) - 1] if shard else ["tests"]
    if args.role in PARALLEL_ROLES:
        plugin, passed = run_parallel_pytest(modules, PYTEST_SECONDS.get(args.role, {}),
                                             ROOT_TMP_CASES.get(args.role, ()))
    else:
        plugin, passed = run_pytest(modules, "/pytmp/pytest")
    report = engine_report(args, role, plugin.counts, plugin.skips, passed)
    if shard:
        report.update(shard=int(shard), modules=modules)
    return report, passed


def main():
    parser = argparse.ArgumentParser()
    command = parser.add_mutually_exclusive_group(required=True)
    command.add_argument("--role", choices=(*ROLES, *(f"admin-{n}" for n in range(1, ADMIN_SHARDS + 1))))
    command.add_argument("--merge-admin", type=Path, help="directory of numbered Admin shard reports")
    parser.add_argument("--candidate-commit", required=True)
    parser.add_argument("--candidate-image", required=True)
    parser.add_argument("--output", type=Path, default="/pytmp/engine-report.json")
    args = parser.parse_args()
    if args.merge_admin:
        try:
            report, passed = merge_admin_reports(args), True
        except (OSError, ValueError, TypeError, KeyError, AttributeError, ShardError) as error:
            parser.exit(1, f"Admin engine reports: {error}\n")
    else:
        report, passed = run(args)
    args.output.write_text(json.dumps(report, indent=2) + "\n")
    return 0 if passed else 1

if __name__ == "__main__":
    sys.exit(main())
