from netops_core.plugins.ft.read.bindings import _schema_reader
from netops_helper import plugin_host
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from netops_admin import access as admin_access
from netops_admin import plugin_host as admin_plugin_host
from netops_admin.errors import Rejected
from netops_core import platforms, schema
from netops_helper import engine, read_policy

# admin_access.schema_runtime is the plugin module seen through a ConvertingObject (it looks every member up on each
# call); a stand-in is set on the plugin module itself.
SCHEMA_RUNTIME = admin_plugin_host.native("admin.schema_runtime")


ADC_STATUS = "Version: FortiADC-KVM v7.6.7,build0676,260522 (GA.M)\n"
FORTIOS_STATUS = "Version: FortiGate-VM64-KVM v7.6.7,build3704,release\n"
FORTIOS_IDENTITY = ("FortiGate-VM64-KVM", "7.6.7", "3704")
# A real no-VDOM FortiOS status also names its VDOM mode (fixtures/real/fortios/fg60f_7.6.8_ipv6_20261114/
# 01-version.txt lines 29-32); without it a per-VDOM query is refused as vdom_unverified, so the wire
# tests that expect the requested query to be sent use the identity plus these lines.
FORTIOS_NO_VDOM_STATUS = (FORTIOS_STATUS + "Current virtual domain: root\nMax number of virtual domains: 10\n"
                          "Virtual domains status: 1 in NAT mode, 0 in TP mode\nVirtual domain configuration: disable\n")


def malformed_or_duplicate(valid):
    return (
        valid + "Version: malformed\n",
        "Version: malformed\n" + valid,
        valid + "Version:\n",
        "Version:malformed\n" + valid,
        valid + "Version:\tmalformed\n",
        valid + valid,
    )


class FortiAdcF1Contract(unittest.TestCase):
    def require_adc_platform(self):
        try:
            actual = platforms.normalize("fortiadc")
        except platforms.PlatformError as exc:
            self.fail("F1-MISSING-ADC-PLATFORM: %s" % exc)
        self.assertEqual(actual, "fortiadc", "F1-ADC-PLATFORM-MUST-BE-DISTINCT")

    def require_identity_check(self):
        check = getattr(platforms, "require_identity", None)
        self.assertTrue(callable(check), "F1-MISSING-PRODUCT-IDENTITY-CHECK")
        return check

    def require_adc_helper(self):
        try:
            actual = read_policy.normalize_platform("fortiadc")
        except ValueError as exc:
            self.fail("F1-MISSING-ADC-HELPER: %s" % exc)
        self.assertEqual(actual, "fortiadc", "F1-ADC-HELPER-MUST-BE-DISTINCT")
        self.assertIn("fortiadc", read_policy.READ_QUERIES, "F1-MISSING-ADC-QUERY-CATALOG")

    def test_f1_adc_platform_and_existing_alias_are_distinct(self):
        self.require_adc_platform()
        self.assertEqual(platforms.normalize("fortios"), "fortios")
        self.assertEqual(platforms.normalize("fortinet"), "fortios")
        self.assertNotEqual(platforms.normalize("fortiadc"), platforms.normalize("fortinet"))

    def test_f1_fortinet_alias_still_means_fortios(self):
        self.assertEqual(platforms.normalize("fortinet"), "fortios")
        self.assertEqual(read_policy.normalize_platform("fortinet"),
                         read_policy.normalize_platform("fortios"))

    def test_f1_identity_accepts_the_matching_product(self):
        check = self.require_identity_check()
        for selected, status, expected in (
            ("fortiadc", ADC_STATUS, "fortiadc"),
            ("fortios", FORTIOS_STATUS, "fortios"),
            ("fortinet", FORTIOS_STATUS, "fortios"),
            ("FortiADC", ADC_STATUS, "fortiadc"),
            (" FORTIOS ", FORTIOS_STATUS, "fortios"),
            ("fortios", "Version: FortiWiFi-60F v7.6.7,build3704,release\n", "fortios"),
            ("fortios", "Version: FortiGate-VM64-KVM v7.6.7,build3704\n", "fortios"),
            ("fortios", "Firmware Version: FortiADC-KVM\n" + FORTIOS_STATUS, "fortios"),
            ("fortios", " " + ADC_STATUS + FORTIOS_STATUS, "fortios"),
            ("fortios", "\t" + ADC_STATUS + FORTIOS_STATUS, "fortios"),
            ("fortios", "Version: FortiGate-VM64-KVM v7.6.7,build3704\r\n", "fortios"),
            ("fortiadc", "Version: FortiADC-KVM v7.6.7,build0676\r\n", "fortiadc"),
            ("fortiadc", ADC_STATUS.replace("\n", "\r\n"), "fortiadc"),
        ):
            with self.subTest(selected=selected):
                self.assertEqual(check(selected, status), expected)

    def test_f1_identity_rejects_adc_as_fortios_and_fortios_as_adc(self):
        check = self.require_identity_check()
        for selected, status in (
            ("fortios", ADC_STATUS),
            ("fortinet", ADC_STATUS),
            ("fortios", "Hostname: FortiGate-x\n" + ADC_STATUS),
            ("fortiadc", FORTIOS_STATUS),
            ("fortiadc", "Hostname: FortiADC-x\n" + FORTIOS_STATUS),
        ):
            with self.subTest(selected=selected):
                with self.assertRaises(platforms.PlatformError):
                    check(selected, status)

    def test_f1_identity_rejects_missing_or_ambiguous_product(self):
        check = self.require_identity_check()
        for selected in ("fortios", "fortiadc"):
            for status in (
                "", "Hostname: example\n", ADC_STATUS + FORTIOS_STATUS,
                "Hostname: FortiADC-example\n",
                "Version: FortiADCXYZ v7.6.7,build0676,release\n",
            ):
                with self.subTest(selected=selected, status=status):
                    with self.assertRaises(platforms.PlatformError):
                        check(selected, status)

    def test_f1_identity_rejects_malformed_or_duplicate_version_records(self):
        check = self.require_identity_check()
        for selected, valid in (("fortios", FORTIOS_STATUS), ("fortiadc", ADC_STATUS)):
            for status in malformed_or_duplicate(valid):
                with self.subTest(selected=selected, status=status):
                    with self.assertRaises(platforms.PlatformError):
                        check(selected, status)

    def test_f1_identity_rejects_version_records_outside_the_existing_grammar(self):
        check = self.require_identity_check()
        for status in (
            "Version: FortiGate-VM64-KVM v7.6.7,build370,release\n",
            "Version: FortiGate-VM64-KVM v7.6.7,build3704000,release\n",
            "Version: FortiGate-VM64-KVM v7.6,build3704,release\n",
            "Version: FortiGate-VM64-KVM 7.6.7,build3704,release\n",
            "Version: FortiGate-VM64-KVM v7.6.7,build3704x,release\n",
            "Version:\nFortiGate-VM64-KVM v7.6.7,build3704,release\n",
        ):
            with self.subTest(status=status):
                with self.assertRaises(platforms.PlatformError):
                    check("fortios", status)

    def test_f1_identity_matches_the_record_from_the_start_of_its_own_line(self):
        check = self.require_identity_check()
        for selected, status in (
            ("fortios", "Version: malformed " + FORTIOS_STATUS),
            ("fortiadc", "Version: malformed " + ADC_STATUS),
            ("fortios", " " + FORTIOS_STATUS),
            ("fortios", "\t" + FORTIOS_STATUS),
            ("fortiadc", " " + ADC_STATUS),
            ("fortiadc", "\t" + ADC_STATUS),
        ):
            with self.subTest(selected=selected, status=status):
                with self.assertRaises(platforms.PlatformError):
                    check(selected, status)

    def test_f1_identity_lines_end_only_at_line_feed(self):
        check = self.require_identity_check()
        for separator in ("\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", " ", " "):
            for selected, valid in (("fortiadc", ADC_STATUS), ("fortios", FORTIOS_STATUS)):
                status = "Hostname: example" + separator + valid
                with self.subTest(selected=selected, separator=hex(ord(separator))):
                    with self.assertRaises(platforms.PlatformError):
                        check(selected, status)
                    with self.assertRaises(platforms.VersionRecordError):
                        platforms.version_record(status)

    def test_f1_identity_rejects_hardware_outside_the_f1_prefixes(self):
        check = self.require_identity_check()
        for selected, status in (
            ("fortios", "Version: FortiGatefoo v7.6.7,build3704,release\n"),
            ("fortios", "Version: FortiWiFifoo v7.6.7,build3704,release\n"),
            ("fortios", "Version: fortigate-VM64-KVM v7.6.7,build3704,release\n"),
            ("fortios", "Version: FORTIWIFI-60F v7.6.7,build3704,release\n"),
            ("fortiadc", "Version: fortiadc-KVM v7.6.7,build0676,260522 (GA.M)\n"),
            ("fortios", "Version: XFortiGate-VM64-KVM v7.6.7,build3704,release\n"),
            ("fortios", "Version: XFortiWiFi-60F v7.6.7,build3704,release\n"),
            ("fortiadc", "Version: XFortiADC-KVM v7.6.7,build0676,260522 (GA.M)\n"),
            ("fortios", "Version: FortiGateRugged-60F v7.6.7,build3704,release\n"),
            ("fortios", "Version: FortiFirewall-4200F v7.6.7,build3704,release\n"),
        ):
            with self.subTest(selected=selected, status=status):
                with self.assertRaises(platforms.PlatformError):
                    check(selected, status)

    def test_f1_schema_read_rejects_malformed_or_duplicate_version_records(self):
        class AcceptMeasuredIdentity:
            def require_identity(self, *_identity):
                return None

        for status in malformed_or_duplicate(FORTIOS_STATUS):
            with self.subTest(status=status):
                with self.assertRaises(schema.SchemaError, msg="F1-TIGHTEN-SCHEMA-READ-VERSION-RECORD"):
                    _schema_reader(plugin_host.host())["reader"].verify_status(
                        AcceptMeasuredIdentity(),
                        status + "Current virtual domain: root\n",
                    )

    def test_f1_schema_read_still_accepts_one_exact_version_record(self):
        identities = []

        class RecordIdentity:
            def require_identity(self, *identity):
                identities.append(identity)

        self.assertEqual(
            _schema_reader(plugin_host.host())["reader"].verify_status(RecordIdentity(), FORTIOS_STATUS + "Current virtual domain: root\n"),
            "root",
        )
        self.assertEqual(identities, [FORTIOS_IDENTITY])

    def test_f1_admin_schema_access_rejects_malformed_or_duplicate_version_records(self):
        for status in malformed_or_duplicate(FORTIOS_STATUS):
            with self.subTest(status=status):
                calls = []
                base = SimpleNamespace(
                    credential=object(),
                    check_credential=object(),
                    query=lambda command: calls.append(command) or status + "Hostname: test-f1-device\n",
                )
                library = SimpleNamespace(require_identity=lambda *_identity: None)
                with patch.object(SCHEMA_RUNTIME, "policy", return_value=(library, None)), \
                     patch.object(SCHEMA_RUNTIME.exec_fortios, "prompt_spec", return_value=object()):
                    with self.assertRaises(Rejected, msg="F1-TIGHTEN-ADMIN-VERSION-RECORD"):
                        admin_access.SchemaAccess(base, SimpleNamespace())
                self.assertEqual(calls, ["get system status"])

    def test_f1_admin_schema_access_still_accepts_one_exact_version_record(self):
        calls = []
        identities = []
        base = SimpleNamespace(
            credential=object(),
            check_credential=object(),
            query=lambda command: calls.append(command) or FORTIOS_STATUS + "Hostname: test-f1-device\n",
        )
        library = SimpleNamespace(require_identity=lambda *identity: identities.append(identity))
        with patch.object(SCHEMA_RUNTIME, "policy", return_value=(library, None)), \
             patch.object(SCHEMA_RUNTIME.exec_fortios, "prompt_spec", return_value=object()):
            access = admin_access.SchemaAccess(base, SimpleNamespace())
        self.assertEqual(access.hostname, "test-f1-device")
        self.assertEqual(identities, [FORTIOS_IDENTITY])
        self.assertEqual(calls, ["get system status"])

    def test_f1_identity_rejects_unknown_and_unrelated_platforms(self):
        check = self.require_identity_check()
        for selected in ("", "fortiadcx", "exos", "linux"):
            with self.subTest(selected=selected):
                with self.assertRaises(platforms.PlatformError):
                    check(selected, ADC_STATUS)

    def test_f1_helper_exposes_only_the_reviewed_fixed_queries(self):
        self.require_adc_helper()
        queries = read_policy.READ_QUERIES["fortiadc"]
        self.assertEqual(set(queries), {
            "system_status", "system_performance", "vm_license", "interface_state",
            "interface_list", "interface_state_all", "nic_detail_all", "interface_summary",
            "interface_counters", "routing_table", "arp_table", "ipv6_neighbors", "firewall_timeouts", "slb_load",
            "cpu_info", "nic_detail", "slb_vs_stat", "slb_vs_overview", "slb_rs_stat", "waf_signature_status",
            "log_list_attack", "waf_block_ip", "slb_sessions", "log_list_traffic",
            "persistence_sessions", "autoupdate_contract", "tls_handshake_stats", "tls_session_reuse",
            "dos_access_limit", "dos_conn_limit", "dos_req_limit",
            "system_date", "log_files", "lldp_neighbors", "bgp_summary", "bgp_neighbors",
            "ospf_neighbors", "ha_status", "ha_standby_status", "traffic_group_status", "llb_policy",
            "certificate_inventory", "traffic_group_detail",
        }, "F1-ADC-REVIEWED-QUERY-SET")
        self.assertEqual(dict(queries["system_status"].slots), {}, "F1-ADC-NO-COMMAND-PARAMETERS")
        self.assertEqual(
            read_policy.render_read_query("fortiadc", "system_status", {}, {}),
            ("fortiadc", "get system status"),
            "F1-ADC-EXACT-STATUS-COMMAND",
        )
        self.assertEqual(dict(queries["ipv6_neighbors"].slots), {}, "F1-ADC-NO-COMMAND-PARAMETERS")
        self.assertEqual(
            read_policy.render_read_query("fortiadc", "ipv6_neighbors", {}, {}),
            ("fortiadc", "diagnose netlink neighbor6 list"),
            "F1-ADC-EXACT-NEIGHBOR-COMMAND",
        )

    def test_f1_helper_rejects_arbitrary_command_selectors(self):
        self.require_adc_helper()
        for selector in (
            "get system status", "get system performance", "show full-configuration",
            "execute reboot", "system_status; execute reboot", "system_status\nexecute reboot",
        ):
            with self.subTest(selector=selector):
                with self.assertRaises(ValueError):
                    read_policy.render_read_query("fortiadc", selector, {}, {})

    def test_f1_helper_rejects_command_expanding_parameters(self):
        self.require_adc_helper()
        for parameters in (
            {"command": "execute reboot"}, {"suffix": "; execute reboot"},
            {"filter": "| grep Version"}, {"system_status": "show full-configuration"},
        ):
            with self.subTest(parameters=parameters):
                with self.assertRaises(ValueError):
                    read_policy.render_read_query("fortiadc", "system_status", parameters, {})


class FortiAdcF1Wire(unittest.TestCase):
    ERROR = "The live device did not identify itself as the selected product (%s); no query output was returned"
    FORTIOS_REFUSAL_ERROR = (
        "The live device refused the identity command `get system status` (fortios); the account "
        "may lack the permission to run it (FortiOS admin profile `cli-get enable`). "
        "No query output was returned"
    )
    LEAK = "Hostname: f1-wire-leak-marker\n"

    def setUp(self):
        self.reads = []
        self.cache = {}
        self.enterContext(patch.object(engine, "_SSH_PAGE_CACHE", self.cache))
        # read_inventory: TargetAuth always carries it (auth.py, default {}); 168e2a5 reads it for the VDOM scope.
        self.auth = SimpleNamespace(alias="f1-wire", secrets=(),output_secrets=(),redaction_secrets=(), legacy_ssh=None, ssh_platform="fortiadc",
                                    account_role="read-only", read_inventory={})

    def read(self, platform, command, responses, offset=0, snapshot=None, full=False, events=None):
        def device(auth, selected, issued):
            self.reads.append((selected, issued))
            if issued not in responses:
                raise AssertionError("F1-MISSING-WIRE-UNEXPECTED-COMMAND: %s" % issued)
            answer = responses[issued]
            if isinstance(answer, Exception):
                raise answer
            return answer

        state = (platform, command, ("f1-wire", platform, command))
        function = engine.ssh_read if full else engine.ssh_read.__wrapped__
        with patch.object(engine, "_ssh_read_state", return_value=state), \
             patch.object(engine, "read_from_device", side_effect=device), \
             patch.object(engine, "record", side_effect=lambda event, **fields: (events if events is not None else []).append(fields["status"])):
            return function(self.auth, platform, "f1_query", None, offset, 1000, snapshot)

    def assert_identity_refused(self, result, expected_error, expected_reason=None):
        self.assertFalse(result["ok"], "F1-MISSING-WIRE-FAIL")
        self.assertEqual(result["error_code"], "product_identity", "F1-MISSING-WIRE-FAIL")
        self.assertEqual(result["error"], expected_error)
        self.assertEqual(result.get("reason"), expected_reason)
        fields = {"ok", "target", "platform", "query", "transport", "rc", "error_code", "error"}
        if expected_reason is not None:
            fields.add("reason")
        self.assertEqual(set(result), fields)
        self.assertNotIn("f1-wire-leak-marker", json.dumps(result))
        self.assertEqual(self.cache, {})

    def test_f1_wire_probe_precedes_the_requested_query_and_it_is_sent_once(self):
        command = "diagnose netlink interface list port3"
        result = self.read("fortinet", command, {
            "get system status": (0, FORTIOS_NO_VDOM_STATUS),
            command: (0, "device answer\n"),
        })
        self.assertEqual(self.reads, [("fortinet", "get system status"), ("fortinet", command)],
                         "F1-MISSING-WIRE-ORDER")
        self.assertTrue(result["ok"])
        self.assertEqual(result["untrusted_device_output"], "device answer\n")

    def test_f1_wire_status_query_is_probe_and_query_in_one_read(self):
        for platform, status in (("fortiadc", ADC_STATUS), ("fortinet", FORTIOS_STATUS)):
            with self.subTest(platform=platform):
                self.reads.clear()
                result = self.read(platform, "get system status", {"get system status": (0, status)})
                self.assertEqual(self.reads, [(platform, "get system status")], "F1-WIRE-SINGLE")
                self.assertTrue(result["ok"])
                self.assertEqual(result["untrusted_device_output"], status)

    def test_f1_wire_wrong_product_is_refused_before_the_requested_query(self):
        command = "diagnose netlink interface list port3"
        shown = {"fortinet": "fortios", "fortiadc": "fortiadc"}
        for platform, wrong in (("fortinet", ADC_STATUS), ("fortiadc", FORTIOS_STATUS)):
            variants = (wrong, "", "Hostname: x\n") + malformed_or_duplicate(
                FORTIOS_STATUS if platform == "fortinet" else ADC_STATUS)
            for status in variants:
                for requested in ("get system status", command):
                    with self.subTest(platform=platform, status=status, requested=requested):
                        self.reads.clear()
                        result = self.read(platform, requested, {"get system status": (0, self.LEAK + status)})
                        self.assertEqual(self.reads, [(platform, "get system status")],
                                         "F1-MISSING-WIRE-ORDER")
                        self.assert_identity_refused(result, self.ERROR % shown[platform])

    def test_f1_wire_refused_or_failed_probe_does_not_establish_identity(self):
        command = "diagnose netlink interface list port3"
        refused = FORTIOS_STATUS + "Command fail. Return code -61\n"
        for platform, status, rc, expected_error, expected_reason in (
            ("fortinet", FORTIOS_STATUS, 1, self.ERROR % "fortios", None),
            ("fortiadc", ADC_STATUS, 255, self.ERROR % "fortiadc", None),
            ("fortinet", refused, 0, self.FORTIOS_REFUSAL_ERROR, "identity_refused"),
        ):
            for requested in ("get system status", command):
                with self.subTest(platform=platform, rc=rc, requested=requested):
                    self.reads.clear()
                    result = self.read(platform, requested, {"get system status": (rc, self.LEAK + status)})
                    self.assertEqual(self.reads, [(platform, "get system status")], "F1-MISSING-WIRE-FAIL")
                    self.assert_identity_refused(result, expected_error, expected_reason)
                    self.assertEqual(result["rc"], rc)

    def test_f1_wire_a_failing_probe_read_sends_no_query(self):
        command = "diagnose netlink interface list port3"
        result = self.read("fortinet", command, {"get system status": RuntimeError("probe transport failed")})
        self.assertEqual(self.reads, [("fortinet", "get system status")], "F1-MISSING-WIRE-TRANSPORT")
        self.assertFalse(result["ok"])
        self.assertTrue(result["error"].startswith("RuntimeError"))
        self.assertEqual(result["error_code"], "ssh_unavailable")

    def test_f1_wire_a_continuation_makes_no_probe_and_no_read(self):
        command = "diagnose netlink interface list port3"
        body = "x" * 1500
        first = self.read("fortinet", command, {
            "get system status": (0, FORTIOS_NO_VDOM_STATUS),
            command: (0, body),
        })
        self.assertEqual(len(self.reads), 2, "F1-MISSING-WIRE-ORDER")
        self.assertTrue(first["ok"])
        second = self.read("fortinet", command, {}, offset=first["next_offset"], snapshot=first["content_sha256"])
        self.assertEqual(len(self.reads), 2, "F1-WIRE-CONTINUATION")
        self.assertEqual(second["pagination_source"], "cached")

    def test_f1_wire_other_platforms_are_not_probed(self):
        result = self.read("linux", "hostname", {
            "uname -a": (0, "Linux host 6.8.0-generic #1 SMP x86_64 GNU/Linux\n"),
            "hostname": (0, "host\n"),
        })
        self.assertEqual(self.reads, [("linux", "uname -a"), ("linux", "hostname")])
        self.assertTrue(result["ok"])

    def test_f1_wire_refusal_is_audited_failed_and_never_cached(self):
        events = []
        result = self.read("fortiadc", "get system status", {"get system status": (0, FORTIOS_STATUS)},
                           full=True, events=events)
        self.assert_identity_refused(result, self.ERROR % "fortiadc")
        self.assertEqual(events, ["started", "failed"], "F1-MISSING-WIRE-FAIL")

    def test_f1_refusal_fortiadc_parser_error_is_failed_without_caching(self):
        samples = (
            ("get system performance", "diagnostic preamble\n" * 100 +
             "Command fail. Return code is -284 (CLI parsing error.)\n"),
            ("get router info routing-table all",
             "get vty failed\nCommand fail. Return code is -1 ((null))\n\n"),
        )
        for command, body in samples:
            with self.subTest(command=command):
                self.reads.clear()
                self.cache.clear()
                events = []
                result = self.read("fortiadc", command, {
                    "get system status": (0, ADC_STATUS),
                    command: (0, body),
                }, full=True, events=events)
                self.assertEqual(self.reads, [("fortiadc", "get system status"), ("fortiadc", command)])
                self.assertFalse(result["ok"])
                self.assertEqual(result["error_code"], "device_cli_error")
                self.assertEqual(result["rc"], 0)
                self.assertEqual(events, ["started", "failed"])
                self.assertEqual(self.cache, {})
        self.assertTrue(engine._cli_refused(
            "fortiadc", "Command fail. Return code is +1 (Synthetic refusal.)\n"))

    def test_f1_wire_only_flagged_adc_queries_are_read_on_a_terminal(self):
        refused = "get vty failed\nCommand fail. Return code is -1 ((null))\n"
        for query, command, prompt in (
            ("routing_table", "get router info routing-table all", True),
            ("slb_load", "diagnose server-load-balance slb_load", True),
            ("tls_handshake_stats", "execute ssl-handshake-n-record-statistics show virtual-server LAB_VS_HTTPS", True),
            ("tls_session_reuse", "execute ssl-client-side-session-statistics show virtual-server LAB_VS_HTTPS", True),
            ("dos_access_limit", "execute dos get dos-access-limit VS_APP_HTTP", True),
            ("dos_conn_limit", "execute dos get dos-conn-limit VS_APP_HTTP", True),
            ("dos_req_limit", "execute dos get dos-req-limit VS_APP_HTTP", True),
            ("slb_vs_stat", "diagnose server-load-balance vs_stat vdom root vs VS_APP_HTTP", True),
            ("lldp_neighbors", "diagnose lldprx neighbor summary", True),
            ("traffic_group_status", "get system traffic-group-status brief", True),
            ("traffic_group_detail", "get system traffic-group-status detail", True),
            ("llb_policy", "diagnose llb policy list", True),
            ("arp_table", "diagnose netlink neighbor list", False),
            ("system_performance", "get system performance", False),
        ):
            for body in ("device answer\n", refused):
                with self.subTest(query=query, body=body):
                    calls = []

                    def device(auth, selected, issued, **options):
                        calls.append((issued, options))
                        return (0, ADC_STATUS) if issued == "get system status" else (None, body)

                    with patch.object(engine, "_ssh_read_state", return_value=("fortiadc", command, ("f1", query))), \
                         patch.object(engine, "read_from_device", side_effect=device):
                        result = engine.ssh_read.__wrapped__(self.auth, "fortiadc", query, None, 0, 1000, None)
                    self.assertEqual(calls, [("get system status", {}), (command, {"prompt": True} if prompt else {})])
                    self.assertEqual(result["transport"], "pty" if prompt else "exec")
                    self.assertEqual(result["ok"], body != refused)
                    if body == refused:
                        self.assertEqual(result["error_code"], "device_cli_error")

    def test_f1_refusal_fortiadc_diagnostic_text_and_fortios_literal_are_read(self):
        status = (ADC_STATUS +
                  "Last error: Command fail. Return code is -284 (CLI parsing error.)\n" +
                  "Command fail. Return code -61\n")
        result = self.read("fortiadc", "get system status", {"get system status": (0, status)})
        self.assertEqual(self.reads, [("fortiadc", "get system status")], "F1-WIRE-SINGLE")
        self.assertTrue(result["ok"], "F1-REFUSAL-NONE")
        self.assertEqual(result["untrusted_device_output"], status)



if __name__ == "__main__":
    unittest.main()
