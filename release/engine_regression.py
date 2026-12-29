import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor, as_completed
from concurrent.futures.process import BrokenProcessPool
from contextlib import contextmanager
import importlib.util
import json
import multiprocessing
from multiprocessing.connection import wait
import os
from pathlib import Path
import platform
import signal
import sys
import sysconfig
import tempfile

from unit_shards import ShardError, check, ordered_partitions

ROLES = ("core", "helper", "auditor", "admin")
ADMIN_SHARDS = 6
# Release architecture names of the machine names that the image platforms report.
ARCHITECTURES = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}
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
}
# Admin engine 1.0.18 JUnit seconds summed per test module with a 2 CPU limit.
# Times from an x86-64 VM and an AMD Ryzen 7 9800X3D were scaled to an Intel Core i7-9700F.
# For 1.0.29, sum JUnit case times for new modules and the Linux tests, including the split modules.
# Convert to the same scale using ten unchanged modules (350.7 reference seconds / 85.647 measured).
# Unlisted modules use the mean for modules under 10 s.
ADMIN_DEFAULT_WEIGHT = 2.5
ADMIN_WEIGHTS = {
    "tests/test_29_cil.py": 10.3,
    "tests/test_29_lx_address_read.py": 516.3,
    "tests/test_29_lx_gateway.py": 3929.5,
    "tests/test_29_lx_identity.py": 27.1,
    "tests/test_29_lx_ntp_case.py": 626.2,
    "tests/test_29_lx_sourcedir.py": 175.9,
    "tests/test_29_lx_syslog_port.py": 117.5,
    "tests/test_29_switch.py": 11.9,
    "tests/test_29_vyjimky.py": 18.0,
    "tests/test_30_operace_hostitele.py": 128.5,
    "tests/test_admin_approval.py": 39.0,
    "tests/test_admin_gate.py": 130.8,
    "tests/test_admin_gate_live_builds.py": 49.2,
    "tests/test_admin_wait_and_recovery_regressions.py": 23.5,
    "tests/test_af34_r2.py": 205.9,
    "tests/test_af34_r3.py": 143.3,
    "tests/test_af34_r4.py": 164.9,
    "tests/test_af34_secrets.py": 376.1,
    "tests/test_af5_r2.py": 101.3,
    "tests/test_af7b_guards.py": 152.4,
    "tests/test_af7b_ports.py": 198.3,
    "tests/test_af7b_r2b.py": 92.3,
    "tests/test_approval_listing.py": 148.2,
    "tests/test_approval_listing_linux.py": 106.6,
    "tests/test_audit_completeness.py": 21.7,
    "tests/test_changeset.py": 449.7,
    "tests/test_changeset_m1.py": 164.0,
    "tests/test_changeset_m2.py": 459.0,
    "tests/test_cisco_context_profiles.py": 57.0,
    "tests/test_cisco_forwarding_profiles.py": 30.5,
    "tests/test_cisco_identity.py": 199.7,
    "tests/test_cisco_maintenance_profiles.py": 13.9,
    "tests/test_cisco_port_settings.py": 44.6,
    "tests/test_cisco_routing_profiles.py": 70.7,
    "tests/test_cisco_snmp_user_save.py": 64.3,
    "tests/test_collision_oracle.py": 25.5,
    "tests/test_command_start.py": 13.4,
    "tests/test_concurrent_admission.py": 13.8,
    "tests/test_doctor_rights.py": 10.8,
    "tests/test_downstream_switch_execution.py": 48.2,
    "tests/test_e15_fortios_snmp.py": 48.5,
    "tests/test_e15_fortios_users.py": 91.4,
    "tests/test_e15_fortios_webfilter.py": 77.6,
    "tests/test_engine_plan_families.py": 73.6,
    "tests/test_enrollment.py": 12.9,
    "tests/test_eos.py": 48.1,
    "tests/test_eos_e21_guards.py": 18.0,
    "tests/test_eos_e21_profiles.py": 45.6,
    "tests/test_eos_eos_access_control.py": 45.6,
    "tests/test_eos_eos_dhcp.py": 15.4,
    "tests/test_eos_eos_dynamic_routing.py": 44.5,
    "tests/test_eos_eos_mlag_admin.py": 48.7,
    "tests/test_eos_eos_port_maintenance.py": 28.0,
    "tests/test_eos_eos_port_maintenance_r2.py": 36.6,
    "tests/test_eos_eos_port_ownership.py": 26.1,
    "tests/test_eos_eos_static_routing.py": 45.8,
    "tests/test_eos_eos_switchport_admin.py": 21.1,
    "tests/test_eos_eos_switchport_admin_r2.py": 14.7,
    "tests/test_eos_eos_system_services.py": 34.5,
    "tests/test_eos_eos_targeted_clear.py": 32.9,
    "tests/test_eos_management_identity.py": 56.3,
    "tests/test_eos_mlag_peer_local_subnet.py": 12.2,
    "tests/test_eos_port_guard.py": 24.7,
    "tests/test_execute.py": 39.1,
    "tests/test_execute_exos.py": 21.7,
    "tests/test_execute_notify_and_budget.py": 89.9,
    "tests/test_execution_parity.py": 18.7,
    "tests/test_exos_aaa.py": 91.6,
    "tests/test_exos_acl.py": 40.2,
    "tests/test_exos_live_defects_1018.py": 72.4,
    "tests/test_exos_live_fixes_1018.py": 179.1,
    "tests/test_exos_membership_port_checks.py": 20.8,
    "tests/test_exos_oneshot_endpoints.py": 56.6,
    "tests/test_exos_port_admin_poe.py": 50.1,
    "tests/test_exos_port_guard.py": 47.0,
    "tests/test_exos_stpd_vlan_port.py": 20.2,
    "tests/test_exos_switch_access_control.py": 17.7,
    "tests/test_exos_switch_aggregation.py": 60.8,
    "tests/test_exos_switch_dhcp.py": 31.8,
    "tests/test_exos_switch_dynamic_routing.py": 36.6,
    "tests/test_exos_switch_engine.py": 26.5,
    "tests/test_exos_switch_ip_routing.py": 57.3,
    "tests/test_exos_switch_port_controls.py": 56.7,
    "tests/test_exos_switch_rest.py": 24.0,
    "tests/test_exos_switch_vlan_admin.py": 41.7,
    "tests/test_exos_whole_dump.py": 37.2,
    "tests/test_export_readiness.py": 66.8,
    "tests/test_fabric_engine_backup.py": 72.8,
    "tests/test_fabric_engine_mcp_workflows.py": 16.4,
    "tests/test_fabric_engine_rollback_evidence.py": 25.0,
    "tests/test_family_plan_cteni.py": 12.2,
    "tests/test_firewall_policy.py": 50.1,
    "tests/test_firewall_service_custom.py": 32.8,
    "tests/test_firmware_support.py": 79.4,
    "tests/test_foreign_change_before_confirmation.py": 25.7,
    "tests/test_fortiadc_adc_ha_state.py": 17.6,
    "tests/test_fortiadc_adc_pool_members.py": 27.0,
    "tests/test_fortiadc_adc_pool_members_r2.py": 38.1,
    "tests/test_fortiadc_admin_runtime.py": 52.8,
    "tests/test_fortiadc_admin_session_scope.py": 33.0,
    "tests/test_fortiadc_audit_gate.py": 22.0,
    "tests/test_fortiadc_audit_read.py": 69.5,
    "tests/test_fortiadc_e17_profiles.py": 30.3,
    "tests/test_fortiadc_e18_actions.py": 16.0,
    "tests/test_fortiadc_snmp_lifecycle.py": 37.3,
    "tests/test_fortiadc_vs_rollout.py": 11.1,
    "tests/test_fortinet_read_counts.py": 98.4,
    "tests/test_fortinet_ssh_operation.py": 46.6,
    "tests/test_fortios_1_0_13_plan_hash.py": 30.9,
    "tests/test_fortios_a1_services.py": 212.0,
    "tests/test_fortios_a2_policy.py": 207.5,
    "tests/test_fortios_a3_ipv6.py": 669.0,
    "tests/test_fortios_address_rename.py": 15.5,
    "tests/test_fortios_admin_trusthost.py": 123.5,
    "tests/test_fortios_ap.py": 31.0,
    "tests/test_fortios_audit_snapshot.py": 18.8,
    "tests/test_fortios_cfg_save.py": 494.4,
    "tests/test_fortios_dhcp_dns.py": 33.5,
    "tests/test_fortios_firewall_addresses.py": 61.3,
    "tests/test_fortios_firewall_commit.py": 124.1,
    "tests/test_fortios_firewall_policies.py": 28.8,
    "tests/test_fortios_firewall_services.py": 43.4,
    "tests/test_fortios_ipsec_update.py": 874.7,
    "tests/test_fortios_lab_measurement.py": 62.4,
    "tests/test_fortios_management_tables.py": 203.5,
    "tests/test_fortios_network.py": 154.2,
    "tests/test_fortios_ntp.py": 136.0,
    "tests/test_fortios_oneshot.py": 116.9,
    "tests/test_fortios_oneshot_rest_scope.py": 33.0,
    "tests/test_fortios_plan_parity.py": 443.9,
    "tests/test_fortios_port_guard.py": 169.4,
    "tests/test_fortios_referenced_subnet.py": 10.0,
    "tests/test_fortios_restore.py": 11.1,
    "tests/test_fortios_return_at_once.py": 58.8,
    "tests/test_fortios_scoped_actions.py": 17.4,
    "tests/test_fortios_sdwan.py": 145.6,
    "tests/test_fortios_service_shapes.py": 35.5,
    "tests/test_fortios_snmp_community.py": 99.5,
    "tests/test_fortios_switch_ports.py": 31.4,
    "tests/test_fortios_switch_vlans.py": 15.7,
    "tests/test_fortios_tables_registry.py": 83.6,
    "tests/test_fortios_version_boundaries.py": 26.8,
    "tests/test_fortios_write_scope.py": 81.6,
    "tests/test_gates.py": 61.6,
    "tests/test_gates_5_6.py": 23.9,
    "tests/test_ios.py": 104.2,
    "tests/test_ios_ios_access_control.py": 59.5,
    "tests/test_ios_ios_dhcp.py": 19.5,
    "tests/test_ios_ios_etherchannel.py": 39.0,
    "tests/test_ios_ios_port_maintenance.py": 47.1,
    "tests/test_ios_ios_port_ownership.py": 52.4,
    "tests/test_ios_ios_static_routing.py": 53.6,
    "tests/test_ios_ios_switchports.py": 11.6,
    "tests/test_ios_ios_system_services.py": 51.7,
    "tests/test_ios_oneshot_endpoints.py": 48.2,
    "tests/test_ios_operation_speed.py": 32.6,
    "tests/test_ios_port_guard.py": 26.4,
    "tests/test_ios_restart_header.py": 25.0,
    "tests/test_ios_xe_access_control.py": 49.2,
    "tests/test_ios_xe_dhcp.py": 21.1,
    "tests/test_ios_xe_etherchannel.py": 31.0,
    "tests/test_ios_xe_port_maintenance.py": 17.5,
    "tests/test_ios_xe_port_ownership.py": 30.4,
    "tests/test_ios_xe_static_routing.py": 66.7,
    "tests/test_ios_xe_system_services.py": 25.1,
    "tests/test_iosxe_snmp.py": 36.8,
    "tests/test_issue5_admin.py": 21.0,
    "tests/test_junos.py": 44.3,
    "tests/test_junos_aaa_maintenance.py": 40.9,
    "tests/test_junos_admin_profiles.py": 75.7,
    "tests/test_junos_junos_dhcp.py": 42.5,
    "tests/test_junos_junos_dynamic_routing.py": 24.6,
    "tests/test_junos_junos_firewall_filters.py": 24.6,
    "tests/test_junos_junos_interface_recovery.py": 32.8,
    "tests/test_junos_junos_port_maintenance.py": 14.6,
    "tests/test_junos_junos_port_maintenance_r2.py": 22.1,
    "tests/test_junos_junos_port_ownership.py": 27.6,
    "tests/test_junos_junos_srx_security.py": 37.4,
    "tests/test_junos_junos_static_routing.py": 30.6,
    "tests/test_junos_junos_system_services.py": 33.4,
    "tests/test_junos_junos_targeted_clear.py": 11.9,
    "tests/test_junos_junos_vlan_admin.py": 112.6,
    "tests/test_junos_port_guard.py": 21.1,
    "tests/test_junos_ssh_connections.py": 36.3,
    "tests/test_limits_and_undo.py": 44.8,
    "tests/test_linux_access_guard.py": 4494.2,
    "tests/test_linux_account_helper.py": 15.3,
    "tests/test_linux_accounts.py": 2529.7,
    "tests/test_linux_admin.py": 1981.8,
    "tests/test_linux_firewall.py": 248.0,
    "tests/test_linux_firewall_systems.py": 828.2,
    "tests/test_linux_native_network.py": 1098.5,
    "tests/test_linux_network_rpi.py": 2503.7,
    "tests/test_linux_network_systems.py": 5883.7,
    "tests/test_linux_networkmanager.py": 959.0,
    "tests/test_linux_ntp.py": 171.6,
    "tests/test_linux_ntp_chrony.py": 1532.9,
    "tests/test_linux_rollback_evidence.py": 208.0,
    "tests/test_linux_support.py": 967.9,
    "tests/test_linux_syslog.py": 235.8,
    "tests/test_linux_syslog_systems.py": 968.7,
    "tests/test_live_mcp_operations.py": 32.3,
    "tests/test_lldp_restore_after_interruption.py": 16.6,
    "tests/test_lldp_return_freshness.py": 10.7,
    "tests/test_malformed_inputs.py": 543.5,
    "tests/test_mcp_server.py": 12.7,
    "tests/test_mcp_undo_unblock.py": 45.6,
    "tests/test_module_references.py": 33.9,
    "tests/test_notify.py": 15.0,
    "tests/test_nxos.py": 42.8,
    "tests/test_nxos_interface_defaults.py": 24.7,
    "tests/test_nxos_nxos_access_control.py": 36.0,
    "tests/test_nxos_nxos_channel_admin.py": 38.2,
    "tests/test_nxos_nxos_interface_ownership.py": 34.2,
    "tests/test_nxos_nxos_routing_admin.py": 25.9,
    "tests/test_nxos_nxos_services_admin.py": 26.5,
    "tests/test_nxos_nxos_switchport_admin.py": 31.1,
    "tests/test_nxos_oneshot_endpoints.py": 17.8,
    "tests/test_nxos_port_guard.py": 10.5,
    "tests/test_nxos_targeted_clear.py": 12.7,
    "tests/test_operations_020.py": 30.5,
    "tests/test_plan_required_every_table.py": 13.0,
    "tests/test_plugin_host_configuration.py": 27.4,
    "tests/test_port_guard.py": 22.8,
    "tests/test_port_inventory.py": 35.4,
    "tests/test_postcheck_reasons.py": 13.3,
    "tests/test_privacy_canaries.py": 46.9,
    "tests/test_profile_rollback_text.py": 40.3,
    "tests/test_profiles_cache_fixture.py": 49.1,
    "tests/test_recover_after_confirmation.py": 11.6,
    "tests/test_recover_at_once.py": 16.2,
    "tests/test_refusal_integration.py": 13.5,
    "tests/test_review_025.py": 30.0,
    "tests/test_ruckus_e23.py": 19.2,
    "tests/test_ruckus_new_profiles.py": 47.2,
    "tests/test_ruckus_sessions.py": 389.5,
    "tests/test_ruckus_wireless_dhcp.py": 101.8,
    "tests/test_ruckus_wireless_dhcp_review.py": 30.1,
    "tests/test_ruckus_wireless_wlans.py": 82.3,
    "tests/test_safeguard_lifecycle.py": 10.2,
    "tests/test_shared_refusal_codes.py": 10.6,
    "tests/test_snapshot_values.py": 11.4,
    "tests/test_unsaved_configuration_code.py": 16.6,
    "tests/test_vault_reference_responses.py": 31.0,
    "tests/test_webhook_safeguard.py": 62.5,
    "tests/test_zoneflex_admin.py": 202.3,
    "tests/test_zoneflex_families.py": 86.2,
    "tests/test_zoneflex_management.py": 1059.8,
}


def engine_test_modules(distribution):
    """Component-relative pytest paths for both engine sharding and coverage."""
    tests = distribution / "tests"
    return sorted({path.relative_to(distribution).as_posix()
                   for pattern in ("test_*.py", "*_test.py")
                   for path in tests.rglob(pattern) if path.is_file()})


def admin_partitions(distribution):
    paths = engine_test_modules(distribution)
    defaults = sorted(set(paths) - ADMIN_WEIGHTS.keys())
    if defaults:
        print(f"Admin modules using the default weight ({ADMIN_DEFAULT_WEIGHT} s): {', '.join(defaults)}",
              file=sys.stderr)
    # Keep stale entries so check() can reject and name them before any shard runs.
    weights = ADMIN_WEIGHTS | dict.fromkeys(defaults, ADMIN_DEFAULT_WEIGHT)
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
        self.expected_failures = []
        # Reports of the setup, call and teardown phase per test id. Every planned test must report each exactly once.
        self.started = Counter()
        self.called = Counter()
        self.finished = Counter()

    def pytest_deselected(self, items):
        self.counts["deselected"] += len(items)

    def pytest_collectreport(self, report):
        # A module that skips itself while it is collected (module-level importorskip or skip) yields no test
        # and no runtest report: record the module and the reason, otherwise its tests vanish from the run.
        if getattr(report, "skipped", False):
            self.counts["skipped"] += 1
            self.skips.append({"nodeid": str(getattr(report, "nodeid", "") or "n/a"),
                               "reason": skip_reason(getattr(report, "longrepr", None))})

    def pytest_runtest_logreport(self, report):
        if getattr(report, "context", None) is not None and type(report).__name__ == "SubtestReport":
            # pytest 9 reports each subTest (and subtests fixture section) as one more "call" report of its parent
            # test id. The parent keeps exactly one setup, call and teardown of its own; a failed or skipped
            # subtest still blocks.
            if report.failed:
                self.counts["failed"] += 1
            elif report.skipped:
                self.counts["skipped"] += 1
                self.skips.append({"nodeid": report.nodeid, "reason": str(report.longrepr)})
            return
        when = getattr(report, "when", None)
        if when == "setup":
            self.started[getattr(report, "nodeid", None)] += 1
        elif when == "call":
            self.called[getattr(report, "nodeid", None)] += 1
        elif when == "teardown":
            self.finished[getattr(report, "nodeid", None)] += 1
        if report.failed:
            self.counts["failed" if report.when == "call" else "error"] += 1
        elif report.skipped and hasattr(report, "wasxfail"):
            # pytest reports an expected failure (xfail, also strict=True) as skipped with wasxfail. It is a known
            # gap, not a skip: counted as xfailed and blocking, so that it cannot reach a signed acceptance unnoticed.
            # A strict XPASS is reported as failed and blocks as such.
            self.counts["xfailed"] += 1
            self.expected_failures.append({"nodeid": report.nodeid, "reason": str(report.wasxfail)})
        elif getattr(report, "passed", False) and hasattr(report, "wasxfail"):
            # A non-strict XPASS (passed with wasxfail): the xfail mark of a known gap is still in place, so it blocks
            # as an expected failure does instead of counting as passed.
            self.counts["xfailed"] += 1
            self.expected_failures.append({"nodeid": report.nodeid,
                                           "reason": "XPASS(non-strict) " + str(report.wasxfail)})
        elif report.skipped:
            self.counts["skipped"] += 1
            self.skips.append({"nodeid": report.nodeid, "reason": str(report.longrepr)})
        elif report.when == "call" and report.passed:
            self.counts["passed"] += 1


def skip_reason(longrepr):
    # pytest reports a skip as (path, line, "Skipped: reason"); keep the text as a single line.
    text = longrepr[-1] if isinstance(longrepr, tuple) and longrepr else longrepr
    return " ".join(str(text).split()) if text else "no reason reported"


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

    def report_progress(self):
        parent = multiprocessing.parent_process()
        while not wait([parent.sentinel], timeout=PROGRESS_SECONDS):
            lanes = " | ".join(self.describe(index, self.snapshot(index)) for index in self.paths)
            print(f"\npytest progress | {lanes} | {memory_summary()}", flush=True)

    @contextmanager
    def monitor(self):
        # Pytest redirects stdout during serial tests. Keep the job's stream
        # before capture starts so progress and SIGTERM reach the live log.
        try:
            output = os.fdopen(os.dup(sys.stdout.fileno()), "w", encoding="utf-8", errors="backslashreplace")
        except (AttributeError, OSError, ValueError):
            output = sys.stdout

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
        # Serial lanes run pytest in this process and some cases need to fork
        # with just the main thread. The reporter reads the same snapshots and
        # inherits stdout before pytest starts capturing it.
        reporter = multiprocessing.get_context("spawn").Process(target=self.report_progress, daemon=True)
        try:
            reporter.start()
            try:
                yield
            finally:
                reporter.terminate()
                reporter.join()
        finally:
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


# Test modules that are selected but yield no test id on purpose: component-relative path -> reason.
# Every other selected module must yield at least one test id (#23 N3).
MODULES_WITHOUT_TEST_IDS = {}


def modules_without_test_ids(selection, tests, exceptions=MODULES_WITHOUT_TEST_IDS, root=None):
    """Selected test modules (files, or test_*.py and *_test.py under directories) of which no collected test id
    comes, unless they are listed as an explicit exception. Paths are relative to root (the working directory)."""
    root = Path.cwd() if root is None else Path(root)
    expected = set()
    for entry in selection:
        path = root / entry
        if path.is_dir():
            expected.update(module.relative_to(root).as_posix()
                            for pattern in ("test_*.py", "*_test.py") for module in path.rglob(pattern)
                            if module.is_file())
        else:
            expected.add(Path(entry).as_posix())
    collected = {name.partition("::")[0] for name in tests}
    return sorted(expected - collected - set(exceptions))


def report_modules_without_test_ids(selection, tests, scope="pytest"):
    """False (and the modules named on stderr) when a selected module yields no test id."""
    missing = modules_without_test_ids(selection, tests)
    if missing:
        print(f"{scope}: selected modules yield no test id: {', '.join(missing)}", file=sys.stderr, flush=True)
    return not missing


def pytest_root():
    """Test ids relative to the working directory, the root of the selected paths and of the lane modules.
    Without it a project file above the working directory (TMPDIR inside a working copy) becomes the root of the
    ids, and the lanes would look for their modules below the working directory once more (#23 N4)."""
    return (f"--rootdir={Path.cwd()}",)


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
        # NETOPS_ENGINE_LANE_TMP names another root, so that a test of the engine leaves the global /tmp alone.
        temporary = Path(os.environ.get("NETOPS_ENGINE_LANE_TMP", "/tmp")) / Path(basetemp).name
        temporary.mkdir(mode=0o700)
        os.environ["TMPDIR"] = str(temporary)
        tempfile.tempdir = None
    import pytest

    rc = pytest.main([*PYTEST_OPTIONS, *pytest_root(), f"--basetemp={basetemp}", *modules], plugins=[results])
    passed = complete_result(rc, results)
    if passed and selection is not None and Counter(results.tests) != Counter(selection):
        print("pytest collected a different set of tests than the partition selected", file=sys.stderr)
        passed = False
    # The plan is the partition, or the collection of a run without one. A test that was set up, called or torn
    # down twice or not at all, or a result of a test outside the plan, does not complete the plan.
    if passed and not plan_complete(selection if selection is not None else results.tests, results):
        passed = False
    # A run without a partition plans its own collection: a module that stops yielding test ids must not vanish.
    if passed and selection is None and not report_modules_without_test_ids(modules, results.tests):
        passed = False
    return results, passed


def plan_complete(plan, results, scope="pytest"):
    """True when the planned test ids and the ids set up, called and torn down have the same multiplicities."""
    phases = (("set up", results.started), ("called", results.called), ("torn down", results.finished))
    return ids_complete(plan, phases, scope)


def ids_complete(plan, phases, scope):
    """Compare each observed ID counter with the planned multiplicities."""
    expected = Counter(plan)
    complete = True
    for phase, seen in phases:
        differences = sorted(name for name in expected.keys() | seen.keys() if expected[name] != seen[name])
        if differences:
            complete = False
            shown = ", ".join(f"{name} planned {expected[name]}x, {phase} {seen[name]}x" for name in differences[:5])
            more = f" and {len(differences) - 5} more" if len(differences) > 5 else ""
            print(f"{scope}: the tests {phase} differ from the plan: {shown}{more}", file=sys.stderr, flush=True)
    return complete


def run_parallel_pytest(selection, weights, root_tmp_cases, basetemp_root=Path("/pytmp")):
    import pytest

    collection = Collection()
    rc = pytest.main([*PYTEST_OPTIONS, *pytest_root(), "--collect-only", "-qq", *selection], plugins=[collection])
    if rc or collection.counts or len(collection.tests) < 2:
        return collection, False
    # Before the work is partitioned: every selected module must yield test ids, except the listed ones.
    if not report_modules_without_test_ids(selection, collection.tests, "pytest collection"):
        return collection, False
    regular = [name for name in collection.tests if name not in root_tmp_cases]
    root_tmp = [name for name in collection.tests if name in root_tmp_cases]
    lanes = [(lane, True) for lane in pytest_partition(regular, weights, root_tmp_cases)]
    if root_tmp:
        lanes.insert(0, (root_tmp, False))
    with tempfile.TemporaryDirectory(prefix="engine-progress-", dir=basetemp_root) as directory:
        diagnostics = LaneDiagnostics(directory, [len(lane) for lane, _ in lanes])
        outcomes = {}
        with (diagnostics.monitor(),
              ProcessPoolExecutor(max_workers=2, mp_context=multiprocessing.get_context("spawn"),
                                  max_tasks_per_child=1) as pool,
              ThreadPoolExecutor(max_workers=1) as shutdown_executor):
            tasks = {pool.submit(run_pytest, sorted({nodeid.partition("::")[0] for nodeid in lane}),
                                 basetemp_root / f"pytest-{index}", lane, isolate_tmp,
                                 diagnostics.paths[index]): index
                     for index, (lane, isolate_tmp) in enumerate(lanes, 1)}
            # submit() can wake the manager before adding the last worker's
            # sentinel. Shut down once submissions are closed so it refreshes
            # the sentinels. Wait in a thread to keep reporting live results.
            closing = shutdown_executor.submit(pool.shutdown)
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
            closing.result()
    results = Results()
    passed = True
    for lane, success in (outcomes[index] for index in sorted(outcomes)):
        results.counts.update(lane.counts)
        results.skips.extend(lane.skips)
        results.expected_failures.extend(lane.expected_failures)
        results.started.update(lane.started)
        results.called.update(lane.called)
        results.finished.update(lane.finished)
        passed &= success
    # The plan of all partitions: the lanes together must complete exactly the collected tests.
    if passed and not plan_complete(collection.tests, results, "pytest partitions"):
        passed = False
    return results, passed


BLOCKING_COUNTS = ("failed", "error", "skipped", "deselected", "xfailed")
EXPECTED_FAILURE = "expected failure present"


def complete_result(exit_code, results):
    return (int(exit_code) == 0 and results.counts["passed"] > 0
            and not results.skips and not results.expected_failures
            and not any(results.counts[name] for name in BLOCKING_COUNTS))


def report_expected_failures(results):
    """Name every expected failure (nodeid and reason) on stderr: the report carries only their count."""
    for item in results.expected_failures:
        print(f"{EXPECTED_FAILURE}: {item['nodeid']} ({item['reason']})", file=sys.stderr, flush=True)

def machine_architecture():
    """Release architecture of the machine that runs the tests; an unknown machine keeps its own name."""
    machine = platform.machine()
    return ARCHITECTURES.get(machine.lower(), machine)


def engine_report(args, role, counts, skips, passed, architecture):
    # The report names the candidate commit, the image index digest and the architecture that ran the tests:
    # the signed acceptance row engine-<architecture>-<role> accepts only a report of its own candidate and platform.
    detail = (json.dumps(dict(counts), sort_keys=True) +
              "; installed source and runtime data bytes verified; skipped or deselected tests block acceptance")
    if counts.get("xfailed"):
        # Only the count: test node ids read as host names to the privacy check of the report gate.
        detail += f"; {EXPECTED_FAILURE}: {counts['xfailed']} xfail (known gap) blocks acceptance"
    return {
        "candidate_commit": args.candidate_commit, "candidate_image": args.candidate_image,
        "architecture": architecture, "role": role, "counts": dict(counts), "conditional_skips": skips,
        "checks": [{
            "check": role + "-functional-regression",
            "status": "PASS" if passed else "FAIL",
            "detail": detail,
        }],
    }


# Files that the image build generates into the installed packages and that no source file holds
# (the SSH client path of Core, written by the Dockerfile).
GENERATED_INSTALLED_FILES = frozenset({Path("netops_core/_image.py")})


def _installed_file(path):
    """A file of an installed package that counts for the comparison: compiled caches and the metadata that the
    installation generates (*.dist-info, *.egg-info) do not."""
    parts = path.parts
    return (path.is_file() and "__pycache__" not in parts and path.suffix != ".pyc"
            and not any(part.endswith((".dist-info", ".egg-info")) for part in parts))


def _package_files(tree, base):
    """Use the same recursive inventory for source and installation, including nested plugin data."""
    paths = [tree] if tree.is_file() else tree.rglob("*")
    return {path.relative_to(base) for path in paths if _installed_file(path)}


def installed_file_mismatches(source, installed, root):
    """Report changed, missing or extra installed files and imports outside the installation.

    An empty source is an error.
    """
    expected = _package_files(source, source)
    if not expected:
        raise RuntimeError("No source files of the role under " + str(source))
    mismatches = []
    for relative in sorted(expected):
        other = installed / relative
        if not other.is_file() or other.read_bytes() != (source / relative).read_bytes():
            mismatches.append(str(source.relative_to(root) / relative))
    names = sorted({relative.parts[0] for relative in expected})
    for name in names:
        found = _package_files(installed / name, installed)
        extras = found - expected - GENERATED_INSTALLED_FILES
        mismatches.extend("extra installed file " + str(path) for path in sorted(extras))
        module = Path(name).stem if name.endswith(".py") else name
        spec = importlib.util.find_spec(module)
        origin = None if spec is None or spec.origin is None else Path(spec.origin).resolve()
        if origin is None or not origin.is_relative_to(installed.resolve()):
            mismatches.append("import of %s from %s, not from the installation" % (module, origin))
    return mismatches


def installed_mismatches(source, installed, root):
    """Check installed files and imports, then probe runtime gates for a matching Core installation."""
    mismatches = installed_file_mismatches(source, installed, root)
    if not mismatches and (source / "netops_core").is_dir():
        # Probe the exact installation only after verifying its files in both directions.
        path = Path(__file__).resolve().parents[1] / "components/netops-core/tests/support/check_gates.py"
        spec = importlib.util.spec_from_file_location("core_check_gates", path)
        gates = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gates)
        mismatches.extend(gates.gate_runtime(source.parent, installed))
    return mismatches


def run(args):
    role, _, shard = args.role.partition("-")
    root = Path("/repo")
    distribution = root / "components" / ("netops-" + role)
    installed = Path(sysconfig.get_path("purelib", vars={"base": sys.base_prefix}))
    mismatches = installed_mismatches(distribution / "src", installed, root)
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
    report_expected_failures(plugin)
    # The report of a direct run of the whole Admin role (--role admin) has no admin_shards: the signed row
    # engine-amd64-admin takes only the merge of the six shards (merge_admin_reports.py), which carries them.
    report = engine_report(args, role, plugin.counts, plugin.skips, passed, machine_architecture())
    if shard:
        report.update(shard=int(shard), modules=modules)
    return report, passed


def main():
    parser = argparse.ArgumentParser(description="Engine functional regression of one role on the exact candidate image")
    command = parser.add_mutually_exclusive_group(required=True)
    command.add_argument("--role", choices=(*ROLES, *(f"admin-{n}" for n in range(1, ADMIN_SHARDS + 1))))
    command.add_argument("--merge-admin", type=Path,
                         help="HOST ONLY (release/merge_admin_reports.py is not part of the engine image): directory of "
                              "numbered Admin shard reports; the same checks as release/merge_admin_reports.py, "
                              "which writes the signed engine-amd64-admin report; an existing --output is never replaced")
    parser.add_argument("--candidate-commit", required=True)
    parser.add_argument("--candidate-image", required=True)
    parser.add_argument("--output", type=Path, default="/pytmp/engine-report.json")
    args = parser.parse_args()
    if args.merge_admin:
        # The merge itself lives in merge_admin_reports.py; this option keeps the Actions Admin job of NetOps 1.0.17.
        try:
            from merge_admin_reports import merge
        except ModuleNotFoundError as error:
            if error.name != "merge_admin_reports":
                raise
            parser.exit(1, "--merge-admin runs on the host only: merge_admin_reports.py is not part of the engine image\n")
        try:
            report, passed = merge(args.merge_admin, args.candidate_commit, args.candidate_image), True
        except (OSError, ValueError, TypeError, KeyError, AttributeError, ShardError) as error:
            parser.exit(1, f"Admin engine reports: {error}\n")
    else:
        report, passed = run(args)
    text = json.dumps(report, indent=2) + "\n"
    if args.merge_admin:
        # Like merge_admin_reports.py: a merged report is a new collection, never the update of an existing file.
        try:
            with args.output.open("x", encoding="utf-8") as stream:
                stream.write(text)
        except FileExistsError:
            parser.exit(1, f"Admin engine reports: {args.output} exists and is not replaced\n")
    else:
        args.output.write_text(text)
    return 0 if passed else 1

if __name__ == "__main__":
    sys.exit(main())
