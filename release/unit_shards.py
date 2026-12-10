"""Deterministic split of the installed product unit tests into CI shards.

The image copies tests/v1 to /opt/netops/tests and CI used to run all of it
with ``python -m unittest discover``.  This tool lists the same test modules
(top-level ``test*.py``, the default discovery pattern) and assigns each
module to exactly one shard: modules are placed longest first on the least
loaded process slot of all shards (PARALLEL slots per shard; ties: lower
slot, then lower shard) using the measured WEIGHTS, so the same tree always
gives the same shards.

Time-sensitive modules (SERIAL_MODULES: a test with a wall-clock budget that
fails when other test containers compete for the CPU) stay in the shard the
split gives them, but the runner starts them only after the parallel part of
the shard has finished, one at a time, with no other test container running.

  --list                 print every test module, sorted (CI runs it on the
                         source and, from stdin, inside the product image and
                         compares both lists)
  --shards N --shard K   print the modules of shard K, one per line: the
                         parallel part longest first (the order the runner
                         starts them in), then the serial part
  --part parallel|serial with --shard: print only the modules the runner starts
                         in parallel, or only the SERIAL_MODULES of the shard
                         (run alone, one after another, after the parallel
                         part; may be empty)
  --check [--shards N]   prove the shards are disjoint, non-empty and together
                         contain every test module (default: eight shards,
                         UNIT_SHARDS of ci.yml and of the arm64 unit job of
                         candidate.yml);
                         estimates include the redaction corpus. With
                         GITHUB_EVENT_NAME=workflow_dispatch, run the whole
                         corpus as one module; otherwise, use partitions when
                         supported by the tested tree.
  --tests DIR            split the test modules of another tree (a manual CI
                         run tests a released tag with the tools of the
                         workflow revision)
  --ignore-stale-weights with --check: weights and serial modules that the tested
                         tree does not have are not an error (they cannot change
                         the split); coverage, disjointness and non-empty
                         shards are still proven

Standard library only; it never imports the product or the tests.
"""

import argparse
import os
from pathlib import Path
import sys

# run from a file on the host, or from stdin inside the product image (with --tests)
ROOT = Path(globals().get("__file__", "unit_shards.py")).resolve().parents[1]
TESTS = ROOT / "tests" / "v1"

# Seconds per module in the step "Run the installed product unit tests" of a CI unit job (4 vCPU
# runner, PARALLEL processes). Measured on a reference workstation on 2026-12-08 (product image of
# this tree, Python 3.15.2): one module per container with --cpus 1, six containers in parallel, whole
# seconds (at least 1), times 0.91, the CI/workstation ratio of a 1.0.18 release candidate: its longest
# unit test step took 426 s (a five-shard CI run) and the same split simulated with the module
# durations measured on the workstation gives 468 s for its longest shard.
# On 2026-12-10, the first redaction partition took 592.658 s with eight parts and 447.024 s
# with twelve on a pinned Ryzen 7 9800X3D core (installed image, Python 3.15.2). Every partition
# generates the whole corpus. Fit a fixed cost plus a cost divided by the partition count, then
# scale to 406 s at eight parts (the 461 s amd64 job median minus the historical 55 s overhead).
# The full corpus in a manual run is one partition, extrapolated by the same model. Apply the
# same scale to the measured redaction window boundaries (414.034 s) and candidate scan (65.530 s).
# The --check estimates cover the test step. Checkout, image preparation, selftest and upload
# take additional job time.
# A module without a weight gets DEFAULT_WEIGHT; --check refuses weights of modules that no longer exist.
REDACTION_FLOOR = "test_redaction_1_0_6_floor"
REDACTION_FLOOR_FIXED = 107.0
REDACTION_FLOOR_SPLIT = 2394.0
WEIGHTS = {
    "test_abandoned_large": 7.3,
    "test_admin_running_enrollment": 2.7,
    "test_admin_text_limits": 9.1,
    "test_admission_negatives": 7.3,
    "test_admission_uvicorn": 3.6,
    "test_argument_items_contract": 2.7,
    "test_argument_items_independent": 101.0,
    "test_audit_admission_owner_parent": 0.9,
    "test_audit_cancellation": 2.7,
    "test_audit_contract_negatives": 2.7,
    "test_audit_file_order": 11.8,
    "test_audit_pending_truth": 3.6,
    "test_audit_shutdown": 13.7,
    "test_auditor_admin_gate_compatibility": 1.8,
    "test_auditor_ctrl_c_message": 2.7,
    "test_auditor_inputs": 1.8,
    "test_auditor_running_collect": 13.7,
    "test_auditor_text_limits": 6.4,
    "test_body_receive_deadline": 4.5,
    "test_bootstrap_directories": 0.9,
    "test_ca_and_audit_recovery": 5.5,
    "test_catalog_paging_block": 8.2,
    "test_cli_operation_scope": 2.7,
    "test_collect_inventory_guidance": 2.7,
    "test_config_block": 22.8,
    "test_config_embedded_cli": 0.9,
    "test_config_embedded_operational": 1.8,
    "test_config_embedded_operational_actual802": 1.8,
    "test_config_embedded_operational_families": 1.8,
    "test_config_embedded_operational_get_aliases": 1.8,
    "test_config_embedded_operational_shell": 1.8,
    "test_config_export_integrity": 199.3,
    "test_config_export_integrity_pages": 66.4,
    "test_config_filter_block": 11.8,
    "test_config_fortiadc": 3.6,
    "test_config_fortios_visibility": 27.3,
    "test_config_framed_stream_block": 2.7,
    "test_config_full_engine": 83.7,
    "test_config_full_exceptions": 1.8,
    "test_config_full_filter": 15.5,
    "test_config_full_fortios": 1.8,
    "test_config_full_redaction": 0.9,
    "test_config_minimal_real_fortios": 46.4,
    "test_config_semantic_redaction": 2.7,
    "test_config_sibling_headers": 14.6,
    "test_config_unsupported_firmware": 7.3,
    "test_configuration_diagnostics": 3.6,
    "test_configure_exception_boundary": 2.7,
    "test_configure_failure_origin": 2.7,
    "test_configure_guidance_boundary": 3.6,
    "test_diagnostic_block": 7.3,
    "test_diagnostic_precision": 3.6,
    "test_f3_unreachable_ssh": 17.3,
    "test_fortiadc_audit_parity": 1.8,
    "test_fortiadc_f1_contract": 3.6,
    "test_fortiadc_live_export": 3.6,
    "test_fortiadc_profile_coverage": 1.8,
    "test_gateway_operator_inputs": 13.7,
    "test_health_live_tail": 1.8,
    "test_health_queue_bytes": 0.9,
    "test_healthz": 3.6,
    "test_helper_assigned_secrets": 30.0,
    "test_helper_pagination_null": 49.1,
    "test_helper_prompts": 2.7,
    "test_helper_redaction_contract": 29.1,
    "test_helper_redaction_formats": 3.6,
    "test_helper_status_version": 1.8,
    "test_helper_text_limits": 30.0,
    "test_history_bridge": 3.6,
    "test_import_read_only": 5.5,
    "test_init_audit_choice": 0.9,
    "test_init_server_name_placeholder": 1.8,
    "test_initialization_guidance": 1.8,
    "test_linear_time_parsers": 4.5,
    "test_mcp_argument_guidance": 7.3,
    "test_network_overview_bridge": 4.5,
    "test_nul_rejection_syslog": 0.9,
    "test_operator_failure_consistency": 3.6,
    "test_operator_faults": 2.7,
    "test_parser_watchdog": 4.5,
    "test_partial_body_ownership": 2.7,
    "test_pending_truth_contract": 0.9,
    "test_port_ranges": 2.7,
    "test_probe_vantage": 1.8,
    "test_progress_bridge": 0.9,
    "test_progress_delivery_failures": 2.7,
    "test_progress_stream": 7.3,
    "test_proxy_banner_classification": 1.8,
    "test_proxy_negotiation_diagnostics": 1.8,
    "test_pseudonym_root_backup": 1.8,
    "test_psk_occurrence_labels": 4.5,
    "test_read_admission_permissions": 0.9,
    REDACTION_FLOOR: REDACTION_FLOOR_FIXED + REDACTION_FLOOR_SPLIT,
    "test_redaction_adversarial": 12.7,
    "test_redaction_candidate_contract": 0.9,
    "test_redaction_candidate_scan": 45.0,
    "test_redaction_capability": 0.9,
    "test_redaction_fastpath_contract": 0.9,
    "test_redaction_json_accounts": 2.7,
    "test_redaction_private_keys": 0.9,
    "test_redaction_secret_class_values": 0.9,
    "test_redaction_short_string_contract": 1.8,
    "test_redaction_spans_serialization": 0.9,
    "test_redaction_window_boundaries": 284.0,
    "test_required_nul_rejection": 1.8,
    "test_response_send_deadline": 3.6,
    "test_response_snmp_context": 0.9,
    "test_results": 4.5,
    "test_runtime": 7.3,
    "test_scope_field_names": 1.8,
    "test_security_modes": 5.5,
    "test_selftest_manifest_contract": 5.5,
    "test_selftest_tools": 6.4,
    "test_snmp_config_credentials": 2.7,
    "test_snmpv3_auth": 0.9,
    "test_snmpv3_engine": 2.7,
    "test_start_role_config_admission": 2.7,
    "test_start_semantic_admission": 2.7,
    "test_startup_rpc": 2.7,
    "test_state_version": 2.7,
    "test_switch_managed_bridge": 3.6,
    "test_switch_read_audit_g2a": 1.8,
    "test_syslog_completed_bytes_preserved": 9.1,
    "test_syslog_parts": 40.0,
    "test_syslog_reassemble_cli": 20.9,
    "test_syslog_tls": 10.0,
    "test_tls_ca_guidance": 2.7,
    "test_triage_unreachable_bridge": 3.6,
    "test_upgrade_previous_release": 2.7,
    "test_webhook_safeguard_redaction": 1.8,
    "test_worker_configuration_guidance": 4.5,
    "test_worker_owned_transform": 0.9,
    "test_worker_snmp_get": 1.8,
}
DEFAULT_WEIGHT = 10.0
# Modules with a wall-clock budget inside the test: under four concurrent test
# containers test_admin_text_limits exceeded its 10 s parser budget on GitHub
# (runs 45022462276 and 45022466018) although it passes alone.  Each runs in its
# shard after the parallel part, alone; the budget itself is never changed and a
# failure is not retried.  The single list of such modules: --check proves that
# each of them is a test module and in the serial part of exactly one shard.
SERIAL_MODULES = (
    "test_admin_text_limits",
)
# Test processes per shard: the GitHub ubuntu-24.04 and ubuntu-24.04-arm runners have 4 vCPUs and the
# unit jobs run xargs -P "$(nproc)".
PARALLEL = 4
# UNIT_SHARDS of ci.yml (amd64) and of the unit-arm64 job of candidate.yml (tests check all three).
DEFAULT_SHARDS = 8


class ShardError(Exception):
    pass


def modules(tests=TESTS):
    tests = Path(tests)
    if not tests.is_dir():
        raise ShardError("test directory is missing: %s" % tests)
    packages = sorted(str(path.parent.relative_to(tests)) for path in tests.rglob("__init__.py"))
    if packages:
        # unittest discovery would descend into these packages; this tool only shards top-level modules
        raise ShardError("test packages are not supported by the shard split: " + ", ".join(packages))
    found = sorted(path.stem for path in tests.glob("test*.py") if path.is_file())
    if not found:
        raise ShardError("no test modules in %s" % tests)
    return found


def assign(names, shards, weights=None, parallel=None, serial=None):
    """Longest module first onto the least loaded of the shards x parallel process slots.

    Returns the modules of every shard and the estimated duration of every shard.
    The members of a shard are its parallel part longest first (the order the
    runner starts them in), then its serial modules longest first.  Serial
    modules are placed like the others (the split does not depend on the serial
    list), but the estimate of a shard is its busiest slot without them plus
    their sum (they run one at a time after the parallel part).
    """
    weights = WEIGHTS if weights is None else weights
    parallel = PARALLEL if parallel is None else parallel
    serial = set(SERIAL_MODULES if serial is None else serial)
    if shards < 1 or parallel < 1:
        raise ShardError("the number of shards and of parallel processes must be at least 1")
    if shards > len(names):
        raise ShardError("more shards (%d) than test modules (%d)" % (shards, len(names)))
    weight = lambda name: weights.get(name, DEFAULT_WEIGHT)
    plan = [[] for _ in range(shards)]
    slots = [[0.0] * parallel for _ in range(shards)]
    running = [[0.0] * parallel for _ in range(shards)]
    alone = [[] for _ in range(shards)]
    for name in sorted(names, key=lambda item: (-weight(item), item)):
        shard, slot = min(((shard, slot) for shard in range(shards) for slot in range(parallel)),
                          key=lambda place: (slots[place[0]][place[1]], place[1], place[0]))
        slots[shard][slot] += weight(name)
        if name in serial:
            alone[shard].append(name)
        else:
            plan[shard].append(name)
            running[shard][slot] += weight(name)
    loads = [max(loads) + sum(weight(name) for name in tail) for loads, tail in zip(running, alone)]
    return [members + tail for members, tail in zip(plan, alone)], loads


def parts(members, serial=None):
    """Split the members of a shard into the part run in parallel and the part run alone afterwards."""
    serial = set(SERIAL_MODULES if serial is None else serial)
    return [name for name in members if name not in serial], [name for name in members if name in serial]


def ordered_partitions(names, shards, weights):
    """Balance collected tests by weight, retaining collection order within each shard."""
    errors, partitions, _ = check(names, shards, weights, parallel=1, serial=())
    if errors:
        raise ShardError("; ".join(errors))
    order = {name: index for index, name in enumerate(names)}
    return [sorted(partition, key=order.__getitem__) for partition in partitions]


def check(names, shards, weights=None, ignore_stale=False, serial=None, parallel=None):
    weights = WEIGHTS if weights is None else weights
    serial = SERIAL_MODULES if serial is None else tuple(serial)
    errors = []
    stale = sorted(set(weights) - set(names))
    if stale and not ignore_stale:
        errors.append("weights name missing test modules: " + ", ".join(stale))
    repeated = sorted(name for name in set(serial) if serial.count(name) > 1)
    if repeated:
        errors.append("serial modules listed more than once: " + ", ".join(repeated))
    absent = sorted(set(serial) - set(names))
    if absent and not ignore_stale:
        errors.append("serial modules name missing test modules: " + ", ".join(absent))
    plan, loads = assign(names, shards, weights, parallel=parallel, serial=serial)
    seen = {}
    for number, members in enumerate(plan, 1):
        if not members:
            errors.append("shard %d is empty" % number)
        for name in members:
            if name in seen:
                errors.append("%s is in shards %d and %d" % (name, seen[name], number))
            seen[name] = number
    missing = sorted(set(names) - set(seen))
    if missing:
        errors.append("modules in no shard: " + ", ".join(missing))
    extra = sorted(set(seen) - set(names))
    if extra:
        errors.append("shards name unknown modules: " + ", ".join(extra))
    for name in sorted(set(serial) & set(names)):
        alone = [number for number, members in enumerate(plan, 1) if name in parts(members, serial)[1]]
        together = [number for number, members in enumerate(plan, 1) if name in parts(members, serial)[0]]
        if len(alone) != 1 or together:
            errors.append("serial module %s is in the serial part of %d shards and in the parallel part of %d"
                          % (name, len(alone), len(together)))
    return errors, plan, loads


def main(argv=None):
    parser = argparse.ArgumentParser(description="Split the installed product unit tests into CI shards.")
    parser.add_argument("--shards", type=int, help="number of shards")
    parser.add_argument("--shard", type=int, help="shard to print (1..N)")
    parser.add_argument("--part", choices=("parallel", "serial"),
                        help="with --shard: only the modules run in parallel, or only those run alone afterwards")
    parser.add_argument("--check", action="store_true", help="verify that the shards cover every test module once")
    parser.add_argument("--list", action="store_true", help="print every test module")
    parser.add_argument("--tests", default=str(TESTS), help="test directory (default: tests/v1)")
    parser.add_argument("--ignore-stale-weights", action="store_true",
                        help="with --check: do not refuse weights or serial modules missing from the test directory")
    args = parser.parse_args(argv)
    try:
        names = modules(args.tests)
        if args.list:
            print("\n".join(names))
            return 0
        if args.shards is None:
            if not args.check:
                parser.error("--shards is required with --shard")
            args.shards = DEFAULT_SHARDS
        if args.part and (args.check or args.shard is None):
            parser.error("--part needs --shard and cannot be combined with --check")
        weights = WEIGHTS
        parallel = PARALLEL
        partitioned = False
        if os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch" and REDACTION_FLOOR in names:
            floor_source = Path(args.tests, REDACTION_FLOOR + ".py").read_text(encoding="utf-8")
            partitioned = 'PART = "NETOPS_REDACTION_FUZZ_PART"' in floor_source.splitlines()
            if partitioned:
                # Branch CI starts one partition in each runner's first slot.
                # Balance the other modules across the remaining slots.
                weights = {**WEIGHTS, REDACTION_FLOOR: 0}
                parallel = PARALLEL - 1
        if args.check:
            errors, plan, loads = check(names, args.shards, weights,
                                       ignore_stale=args.ignore_stale_weights, parallel=parallel)
            if partitioned:
                print("branch CI: redaction corpus split into %d partitions" % args.shards)
            unweighted = sorted(set(names) - set(WEIGHTS))
            if unweighted:
                print("modules without a measured weight (%.0f s assumed): %s" % (DEFAULT_WEIGHT, ", ".join(unweighted)))
            for number, (members, load) in enumerate(zip(plan, loads), 1):
                alone = parts(members)[1]
                if partitioned:
                    floor_seconds = REDACTION_FLOOR_FIXED + REDACTION_FLOOR_SPLIT / args.shards
                    load = max(load, floor_seconds + sum(weights.get(name, DEFAULT_WEIGHT) for name in alone))
                print("shard %d/%d: %d modules (%d run alone afterwards%s), estimated %.0f s at the measured speed with %d processes"
                      % (number, args.shards, len(members), len(alone), (": " + ", ".join(alone)) if alone else "",
                         load, PARALLEL))
            print("%d test modules in %d shards" % (sum(len(members) for members in plan), args.shards))
            for error in errors:
                print("error: " + error, file=sys.stderr)
            return 1 if errors else 0
        if args.shard is None or not 1 <= args.shard <= args.shards:
            parser.error("--shard must be between 1 and --shards")
        plan, _ = assign(names, args.shards, weights, parallel=parallel)
        members = plan[args.shard - 1]
        if args.part:
            members = parts(members)[0 if args.part == "parallel" else 1]
        if members:
            print("\n".join(members))
        return 0
    except ShardError as error:
        print("error: %s" % error, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
