"""Deterministic split of the installed product unit tests into CI shards.

The test image (stage ``test`` of the Dockerfile, built on the tested product
image, which itself carries no tests) copies tests/v1 to /opt/netops/tests; CI
used to run all of it with ``python -m unittest discover``.  This tool lists the
same test modules (top-level ``test*.py``, the default discovery pattern) and assigns each
module to exactly one shard: modules are placed longest first on the least
loaded process slot of all shards (PARALLEL slots per shard; ties: lower
slot, then lower shard) using the estimated WEIGHTS, so the same tree always
gives the same shards.

Every CI run (push, pull request, candidate and a manual run) splits the
modules of SPLIT_MODULES, when the tested tree supports it (the module has the line
``PART = "NETOPS_TEST_PART"``), into disjoint parts ``<module>@<K>of<N>``: the
runner runs part K of N in its own container with NETOPS_TEST_PART=K and
NETOPS_TEST_PARTS=N, and the parts are placed like any other unit.  Together the
parts run every test and every corpus case of the module exactly once, so the
longest unit no longer sets the length of its shard.  A tested tree without
the line (for example a release tag tested by a manual run,
GITHUB_EVENT_NAME=workflow_dispatch) keeps the module whole.

Time-sensitive modules (SERIAL_MODULES: a test with a wall-clock budget that
fails when other test containers compete for the CPU) stay in the shard the
split gives them, but the runner starts them only after the parallel part of
the shard has finished, one at a time, with no other test container running.

  --list                 print every test module, sorted (CI runs it on the
                         source and, from stdin, inside the test image and
                         compares both lists)
  --shards N --shard K   print the units (modules or module parts) of shard K, one per line: the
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
                         estimates include the redaction corpus. The
                         SPLIT_MODULES are split into parts when supported by
                         the tested tree (also with
                         GITHUB_EVENT_NAME=workflow_dispatch); otherwise
                         every module is one unit.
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
from pathlib import Path
import sys

# run from a file on the host, or from stdin inside the test image (with --tests)
ROOT = Path(globals().get("__file__", "unit_shards.py")).resolve().parents[1]
TESTS = ROOT / "tests" / "v1"

# Estimated seconds per unit with four containers on a four-CPU runner. The original development
# timings were scaled to amd64 runs 48558188419 and 48628930418. Refresh whole modules from the
# four remeasured shards where the estimate differed by at least 3 s. The scale is 1.08 (median
# CI test step 242.5 s in runs 50603619512 and 50603619972, about 225 s locally).
# The two whole-module estimates still cover older trees without the split marker.
# --check includes the first shard's extra CI steps when scheduling the split corpus.
# Checkout, image preparation and upload are additional costs common to all shards.
# A module without a weight gets DEFAULT_WEIGHT; --check refuses weights of modules that no longer exist.
REDACTION_FLOOR = "test_redaction_1_0_6_floor"
REDACTION_WINDOWS = "test_redaction_window_boundaries"
WEIGHTS = {
    "test_abandoned_large": 9.7,
    "test_admin_running_enrollment": 2.8,
    "test_admin_text_limits": 13.9,
    "test_admission_negatives": 9.7,
    "test_admission_uvicorn": 4.2,
    "test_argument_items_contract": 2.8,
    "test_argument_items_independent": 44.3,
    "test_audit_admission_owner_parent": 1.4,
    "test_audit_cancellation": 4.2,
    "test_audit_contract_negatives": 4.2,
    "test_audit_file_order": 36.1,
    "test_audit_pending_truth": 9.7,
    "test_audit_retention": 42.4,
    "test_audit_shutdown": 20.8,
    "test_auditor_admin_gate_compatibility": 1.4,
    "test_auditor_ctrl_c_message": 2.8,
    "test_auditor_inputs": 2.8,
    "test_auditor_running_collect": 22.2,
    "test_auditor_text_limits": 8.3,
    "test_body_receive_deadline": 5.6,
    "test_bootstrap_directories": 1.4,
    "test_ca_and_audit_recovery": 12.5,
    "test_capture_help": 8.5,
    "test_capture_lock_processes": 21.6,
    "test_capture_operator": 1.0,
    "test_catalog_paging_block": 12.5,
    "test_cli_operation_scope": 2.8,
    "test_cli_scope_switches": 2.1,
    "test_collect_inventory_guidance": 4.2,
    "test_config_block": 30.0,
    "test_config_embedded_cli": 1.4,
    "test_config_embedded_operational": 1.4,
    "test_config_embedded_operational_actual802": 1.4,
    "test_config_embedded_operational_families": 5.4,
    "test_config_embedded_operational_get_aliases": 1.4,
    "test_config_embedded_operational_shell": 5.4,
    "test_config_export_integrity": 61.6,
    "test_config_export_integrity_pages": 97.9,
    "test_config_filter_block": 16.7,
    "test_config_fortiadc": 5.6,
    "test_config_fortios_bom": 1.4,
    "test_config_fortios_visibility": 24.9,
    "test_config_framed_stream_block": 4.2,
    "test_config_full_engine": 47.5,
    "test_config_full_exceptions": 1.4,
    "test_config_full_filter": 10.5,
    "test_config_full_fortios": 5.4,
    "test_config_full_redaction": 1.4,
    "test_config_minimal_real_fortios": 32.6,
    "test_config_semantic_redaction": 4.2,
    "test_config_sibling_headers": 29.2,
    "test_config_unsupported_firmware": 11.1,
    "test_configuration_diagnostics": 5.6,
    "test_configure_exception_boundary": 2.8,
    "test_configure_failure_origin": 7.6,
    "test_configure_guidance_boundary": 5.6,
    "test_container_probe": 7.0,
    "test_diagnostic_block": 11.1,
    "test_diagnostic_precision": 5.6,
    "test_embedded_operational_discovery": 1.4,
    "test_f3_unreachable_ssh": 26.4,
    "test_fortiadc_audit_parity": 1.4,
    "test_fortiadc_f1_contract": 4.2,
    "test_fortiadc_live_export": 4.2,
    "test_fortiadc_profile_coverage": 2.8,
    "test_gateway_operator_inputs": 34.8,
    "test_gateway_resilience": 15.0,
    "test_gateway_token_change_delivery": 2.8,
    "test_health_live_tail": 1.4,
    "test_health_queue_bytes": 1.4,
    "test_healthz": 5.6,
    "test_helper_assigned_secrets": 48.6,
    "test_helper_pagination_null": 83.4,
    "test_helper_prompts": 2.8,
    "test_helper_redaction_contract": 50.0,
    "test_helper_redaction_formats": 5.6,
    "test_helper_status_version": 1.4,
    "test_helper_text_limits": 52.8,
    "test_history_bridge": 4.2,
    "test_import_read_only": 9.7,
    "test_init_audit_choice": 2.8,
    "test_init_server_name_placeholder": 1.4,
    "test_initialization_guidance": 2.8,
    "test_linear_time_parsers": 8.3,
    "test_mcp_argument_guidance": 11.1,
    "test_network_overview_bridge": 6.9,
    "test_nul_rejection_syslog": 1.4,
    "test_operator_failure_consistency": 7.6,
    "test_operator_faults": 2.8,
    "test_parser_watchdog": 5.6,
    "test_partial_body_ownership": 2.8,
    "test_pending_truth_contract": 1.4,
    "test_port_ranges": 4.2,
    "test_probe_vantage": 2.8,
    "test_progress_bridge": 6.5,
    "test_progress_delivery_failures": 2.8,
    "test_progress_stream": 11.1,
    "test_proxy_banner_classification": 1.4,
    "test_proxy_negotiation_diagnostics": 1.4,
    "test_pseudonym_root_backup": 11.1,
    "test_psk_occurrence_labels": 5.6,
    "test_read_admission_permissions": 1.4,
    REDACTION_FLOOR: 3500.0,
    "test_redaction_adversarial": 30.6,
    "test_redaction_candidate_contract": 1.4,
    "test_redaction_candidate_scan": 59.8,
    "test_redaction_capability": 1.4,
    "test_redaction_common_secret_forms": 1.0,
    "test_redaction_fastpath_contract": 1.4,
    "test_redaction_json_accounts": 4.2,
    "test_redaction_private_keys": 1.4,
    "test_redaction_secret_class_values": 1.4,
    "test_redaction_short_string_contract": 2.8,
    "test_redaction_spans_serialization": 1.4,
    REDACTION_WINDOWS: 320.0,
    "test_required_nul_rejection": 1.4,
    "test_response_send_deadline": 6.9,
    "test_response_snmp_context": 1.4,
    "test_results": 5.6,
    "test_runtime": 12.5,
    "test_scope_field_names": 2.8,
    "test_security_modes": 13.9,
    "test_selftest_manifest_contract": 8.3,
    "test_selftest_tools": 9.7,
    "test_snmp_config_credentials": 4.2,
    "test_snmpv3_auth": 1.4,
    "test_snmpv3_engine": 2.8,
    "test_standard_disclosure_log_forms": 5.0,
    "test_start_role_config_admission": 2.8,
    "test_start_semantic_admission": 2.8,
    "test_startup_reason": 9.7,
    "test_startup_rpc": 2.8,
    "test_state_at_rest": 9.0,
    "test_state_version": 2.8,
    "test_switch_managed_bridge": 8.6,
    "test_switch_read_audit_g2a": 2.8,
    "test_syslog_completed_bytes_preserved": 18.5,
    "test_syslog_parts": 2.8,
    "test_syslog_reassemble_cli": 41.7,
    "test_syslog_tls": 19.5,
    "test_tls_ca_guidance": 2.8,
    "test_triage_unreachable_bridge": 5.6,
    "test_vendor_inputs": 2.1,
    "test_webhook_safeguard_redaction": 1.4,
    "test_worker_configuration_guidance": 5.6,
    "test_worker_owned_transform": 1.4,
    "test_worker_queue_deadline": 34.6,
    "test_worker_snmp_get": 2.8,
}
DEFAULT_WEIGHT = 10.0
# Modules that CI (also a manual run) splits into disjoint parts: module -> (number of parts, seconds of all parts
# together without SPLIT_OVERHEAD, seconds that only part 0 adds: the tests that are not split run
# there), planning estimates like WEIGHTS. 48 parts of the floor corpus
# (six per shard of eight) fill the process slots evenly. `release/unit_shards.py --check` prints estimates for the
# configured split. release/tests/test_unit_shards.py checks that they fit the workflow timeouts, which use separate
# timing budgets. The window boundaries are split by label and known-secret shift. The module reads its part
# from PART_ENV and the number of parts from PARTS_ENV; without both it runs whole.
SPLIT_MODULES = {
    # Six ordinary parts took 50-63 s after sharing the response chain (median 56.5 s);
    # allow 62 s including startup and another 10 s for the checks unique to part zero.
    REDACTION_FLOOR: (48, 2688.0, 10.0),
    # 104 s for a regular part, scaled like the whole modules.
    REDACTION_WINDOWS: (4, 425.2, 18.2),
}
# Cost of every part beyond its share: container start, module import, regenerating a seeded corpus.
SPLIT_OVERHEAD = 6.0
PART_ENV = "NETOPS_TEST_PART"
PARTS_ENV = "NETOPS_TEST_PARTS"
# A split module declares the support with this line (a tree without it keeps the module whole).
SPLIT_MARKER = 'PART = "%s"' % PART_ENV
# Modules with a wall-clock budget inside the test that fails when other test containers compete for the CPU.
# Each runs in its shard after the parallel part, alone; the budget itself is never changed and a failure is not
# retried.  --check proves that each of them is a test module and in the serial part of exactly one shard.  Empty:
# test_admin_text_limits ran here because of its 10 s wall-clock parser budget (exceeded under four containers on
# GitHub, runs 45022462276 and 45022466018); since 1.0.14 its hard stop is 120 s of CPU time (ITIMER_PROF), which
# competing containers do not consume, so running it alone only added its whole duration to its shard.
SERIAL_MODULES = ()
# Test processes per shard: the GitHub ubuntu-24.04 and ubuntu-24.04-arm runners have 4 vCPUs and the
# unit jobs run xargs -P "$(nproc)".
PARALLEL = 4
# UNIT_SHARDS of ci.yml (amd64) and of the unit-arm64 job of candidate.yml (tests check all three).
DEFAULT_SHARDS = 8
# Only the first CI job runs the image selftest and replay before starting its four
# containers (30 and 34 s combined in the two runs). Keep the same plan on arm64.
FIRST_SHARD_SETUP = 32.0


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


def unit(module, part, parts):
    return "%s@%dof%d" % (module, part, parts)


def split_unit(name):
    """(module, part, parts) of a unit; part and parts are None for a whole module."""
    module, separator, rest = name.partition("@")
    if not separator:
        return name, None, None
    part, of, parts = rest.partition("of")
    if not (of and part.isdigit() and parts.isdigit() and 0 <= int(part) < int(parts)):
        raise ShardError("not a test unit: %s" % name)
    return module, int(part), int(parts)


def splittable(tests, names, event=None):
    """The SPLIT_MODULES that the tested tree can split, in every CI event.

    A manual run (workflow_dispatch) splits too: the whole floor corpus in one process (~3500 s on
    GitHub) would exceed the manual timeout of its shard.  A tree without SPLIT_MARKER (an older
    release) keeps the module whole as before.  ``event`` is kept for callers and tests.
    """
    found = {}
    for module, split in SPLIT_MODULES.items():
        if module in names:
            source = Path(tests, module + ".py").read_text(encoding="utf-8")
            if SPLIT_MARKER in source.splitlines():
                found[module] = split
    return found


def units(names, weights, split):
    """Replace every module of ``split`` by its parts; weights of other names (also stale ones) stay."""
    result, unit_weights = [], dict(weights)
    for name in names:
        if name not in split:
            result.append(name)
            continue
        parts, seconds, first = split[name]
        unit_weights.pop(name, None)
        share = seconds / parts
        for part in range(parts):
            result.append(unit(name, part, parts))
            unit_weights[result[-1]] = share + SPLIT_OVERHEAD + (first if part == 0 else 0.0)
    return result, unit_weights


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
    # Reserve time on every slot of the first job. Leave older unsplit trees
    # (whose longest module must land on shard one) and unrelated partitions alone.
    if (shards == DEFAULT_SHARDS and parallel == PARALLEL
            and unit(REDACTION_FLOOR, 0, SPLIT_MODULES[REDACTION_FLOOR][0]) in names):
        slots[0] = [FIRST_SHARD_SETUP] * parallel
    running = [row.copy() for row in slots]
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
    # The names are collected test ids, not units: an "@" in a parameter id does not name a module part.
    errors, partitions, _ = check(names, shards, weights, parallel=1, serial=(), units=False)
    if errors:
        raise ShardError("; ".join(errors))
    order = {name: index for index, name in enumerate(names)}
    return [sorted(partition, key=order.__getitem__) for partition in partitions]


def check(names, shards, weights=None, ignore_stale=False, serial=None, parallel=None, units=True):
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
    split = {}
    for name in names if units else ():
        module, part, count = split_unit(name)
        if part is not None:
            split.setdefault(module, []).append((part, count))
    for module, found in sorted(split.items()):
        counts = {count for _, count in found}
        if module in names or len(counts) != 1 or sorted(part for part, _ in found) != list(range(counts.pop())):
            errors.append("parts of %s do not cover it exactly once" % module)
        if module in serial:
            errors.append("serial module %s is split" % module)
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
        split = splittable(args.tests, names)
        unweighted = sorted(set(names) - set(WEIGHTS))
        names, weights = units(names, WEIGHTS, split)
        if args.check:
            errors, plan, loads = check(names, args.shards, weights, ignore_stale=args.ignore_stale_weights)
            for module, (count, _, _) in sorted(split.items()):
                print("CI: %s split into %d parts" % (module, count))
            if args.shards == DEFAULT_SHARDS and REDACTION_FLOOR in split:
                print("CI: shard 1 estimate includes %.0f s for selftest and replay" % FIRST_SHARD_SETUP)
            if unweighted:
                print("modules without a weight (%.0f s assumed): %s" % (DEFAULT_WEIGHT, ", ".join(unweighted)))
            for number, (members, load) in enumerate(zip(plan, loads), 1):
                alone = parts(members)[1]
                print("shard %d/%d: %d units (%d run alone afterwards%s), estimated %.0f s from the planning weights with %d processes"
                      % (number, args.shards, len(members), len(alone), (": " + ", ".join(alone)) if alone else "",
                         load, PARALLEL))
            print("%d test units of %d test modules in %d shards"
                  % (sum(len(members) for members in plan), len(modules(args.tests)), args.shards))
            for error in errors:
                print("error: " + error, file=sys.stderr)
            return 1 if errors else 0
        if args.shard is None or not 1 <= args.shard <= args.shards:
            parser.error("--shard must be between 1 and --shards")
        plan, _ = assign(names, args.shards, weights)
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
