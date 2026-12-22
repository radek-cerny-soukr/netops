"""Offline Gateway transcripts derived from the contracts cited in live-1.0.24."""
import hashlib
import io
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ACCEPTANCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ACCEPTANCE))
import device_read

# The candidate tree: live_scenario refuses output inside it.
REPOSITORY = ACCEPTANCE.parents[1]

OLD, RC = "1.0.23", "1.0.24"
SINGLE, PAIR = "example-standalone", "example-pair"
SERIALS = ["FXE11F0000000001", "FXE11F0000000002"]
TOKEN = "fixture-only-" + "x" * 36
COMMIT = "a" * 40
DIGEST = "sha256:" + "b" * 64
PLAN = "c" * 64
UNDO = "d" * 64
# Selected lines from fg80f-ha-8.0.3/bad/ro-sa/001-get_system_status.txt.
PAIR_STATUS = """Virus-DB: 93.08409(2026-12-05 09:24)
Extended DB: 93.08409(2026-12-05 09:23)
OCR DB: 1.00005(2026-04-16 12:36)
AV AI/ML Model: 4.05419(2026-12-05 09:21)
IPS-DB: 6.00741(2015-12-01 02:30)
IPS-ETDB: 38.00353(2026-12-03 00:11)
IPS-MLDB: 2611.00300(2026-11-28 02:00)
APP-DB: 38.00353(2026-12-03 00:15)
Telemetry-DB: 1.00012(2026-12-05 18:17)
AIAP-DB: 38.00353(2026-12-03 00:13)
Proxy-IPS-DB: 6.00741(2015-12-01 02:30)
Proxy-IPS-ETDB: 38.00353(2026-12-03 00:11)
Proxy-APP-DB: 38.00353(2026-12-03 00:15)
Proxy-AIAP-DB: 38.00353(2026-12-03 00:13)
FMWP-DB: 0.00000(2001-01-01 00:00)
IMCL version: 0.00000(2001-01-01 00:00)
IPS Malicious URL Database: 5.00866(2026-12-04 05:12)
IoT-Detect: 38.00353(2026-12-02 10:29)
OT-Detect-DB: 38.00352(2026-12-01 14:32)
OT-Patch-DB: 38.00353(2026-12-02 14:32)
OT-Threat-DB: 38.00353(2026-12-03 00:07)
IPS-Engine: 8.00056(2026-11-04 20:57)
Cluster uptime: 1 days, 2 hours, 19 minutes, 54 seconds
Cluster state change time: 2026-12-04 16:40:42
Branch point: 0253
"""
HA = """HA Health Status: OK
Model: FortiGate-80F
Mode: HA A-P
Cluster Uptime: 1 days 2h:8m:24s
Configuration Status:
    node01(updated 2 seconds ago): in-sync
    node02(updated 3 seconds ago): in-sync
System Usage stats:
    sessions=62, average-cpu-user/nice/system/idle=0%/0%/0%/100%, memory=61%
HBDEV stats:
    internal5: physical/1000auto, up, rx-bytes/packets/dropped/errors=377/146/0/0, tx=753/165/0/0
number of member: 2
Primary: node01, HA operating index = 0
Secondary: node02, HA operating index = 1
"""


class Fixture:
    def __init__(self):
        self.calls = []
        self.previews = []
        self.both = lambda step, payload: None
        self.mutate = lambda step, result: None
        self.parser = "physical"
        self.candidate_status = PAIR_STATUS

    def image(self, cmd, **kwargs):
        self.assert_offline(cmd)
        version = RC if any(DIGEST in arg for arg in cmd) else OLD
        return subprocess.CompletedProcess(cmd, 0, json.dumps({
            "version": version, "parser": self.parser if version == RC else "physical", "support": "tested"}), "")

    @staticmethod
    def assert_offline(cmd):
        assert "--network=none" in cmd and "--pull=never" in cmd

    def post(self, url, body, token, **kwargs):
        version = OLD if "old" in url else RC
        if body["method"] == "notifications/initialized":
            return 202, {}, b""
        if body["method"] == "initialize":
            result = {"serverInfo": {"name": "NetOps", "version": version}}
        else:
            tool = body["params"]["name"]
            args = body["params"]["arguments"]
            assert token == (TOKEN + "-delegate" if tool == "audit_collect" else TOKEN)
            step = args.get("query", tool)
            target = args.get("target", args.get("device"))
            self.calls.append((version, step, target, args.get("parameters", {}).get("serial")))
            payload = self.response(version, step, target, args)
            self.both(step, payload)
            result = {"isError": False, "structuredContent": payload,
                      "content": [{"type": "text", "text": json.dumps(payload)}]}
            if version == RC:
                self.mutate(step, result)
        return 200, {"content-type": "application/json"}, json.dumps(
            {"jsonrpc": "2.0", "id": body["id"], "result": result}).encode()

    def response(self, version, step, target, args):
        value = int(version == RC)
        base = dict(ok=True, target=target)
        support = {"status": "tested"}
        if step == "switch_read":
            assert args["table"] == "interface"
            return dict(base, profile="fortinet", table="interface", status="ok", captured_at=str(value),
                        sources=[{"query": "physical_interfaces", "status": "ok"}], has_more=False,
                        records=[{"name": "wan1", "oper_status": "up", "speed": "1000M", "duplex": "full"}],
                        coverage={"complete": True, "parsed_records": 1}, unparsed=[])
        if step == "audit_collect":
            return dict(ok=True, device=SINGLE, run_id=4 + value, evaluation_complete=False,
                        coverage={"complete": False, "counts": {"evaluated": 8, "not_evaluated": 1},
                                  "actionable_gaps": [{"rule_id": "visibility", "reason": "admin-visibility-unproven"}]})
        if step.startswith("admin_"):
            undo = step.startswith("admin_undo")
            if undo:
                assert args["change_id"] == "1" * 32
            record = dict(device=SINGLE, table="firewall address", op="delete" if undo else "create",
                          key=self.previews[0]["key"] if undo else args["key"], firmware_support=support)
            if step.endswith("preview"):
                if not undo:
                    self.previews.append(args)
                    record["approval"] = dict(status="required", preview_id=str(value) * 32,
                                              approve_command="docker compose exec netops netops admin approve " + str(value) * 32)
                return dict(record, platform="fortios", firmware="7.6.9 build3752",
                            result="ready", plan_sha256=UNDO if undo else PLAN)
            assert args["expected_plan_sha256"] == (UNDO if undo else PLAN)
            if not undo:
                assert {k: v for k, v in args.items() if k != "expected_plan_sha256"} == self.previews[0]
            return dict(record, result="confirmed", change_id=("2" if undo else "1") * 32,
                        request_id="undo-" + args["change_id"] if undo else args["request_id"],
                        status="finished", differences=[], differences_total=0)
        if step == "config_read":
            key = self.previews[0]["key"]
            assert args["contains"] == key and args["section"] == "firewall address"
            if any(call[1] == "admin_undo" for call in self.calls):
                return dict(base, platform="fortios", section=args["section"], capture_complete=True,
                            matched_lines=0, next_offset=None, redaction="full", untrusted_device_output="")
            return dict(base, platform="fortios", section=args["section"], capture_complete=True,
                        matched_lines=1, next_offset=None, redaction="full",
                        untrusted_device_output=f'edit "{key}"\n    set subnet 192.0.2.248 255.255.255.252\nnext\n')
        assert args["platform"] == "fortinet"
        page = dict(base, platform="fortinet", query=step, complete=True, rc=0,
                    next_offset=None, untrusted_device_output="")
        if step == "system_status":
            identity, mode = (("80F v8.0.3,build0253", "a-p, primary") if target == PAIR else
                              ("60F v7.6.9,build3752", "standalone"))
            extra = ""
            if target == PAIR:
                extra = self.candidate_status if version == RC else PAIR_STATUS
                value = 0  # Isolate each status change. The standalone clock still advances.
            text = (f"Version: FortiGate-{identity},261124 (GA.M)\nSerial-Number: node01\n"
                    f"{extra}Current HA mode: {mode}\nSystem time: Sat Dec 5 18:29:2{value} 2026\n")
            return dict(page, untrusted_device_output=text, content_sha256=hashlib.sha256(text.encode()).hexdigest())
        if step == "ha_status":
            return dict(page, untrusted_device_output=HA.replace("377/", f"{value}/").replace("62,", f"{value},"))
        if step == "extender_list":
            return dict(page, status="ok", firmware_support=support, fortiextender_serials=SERIALS[::-1])
        assert step == "extender_firmware"
        serial = args["parameters"]["serial"]
        return dict(page, status="ok", firmware_support=support, fortiextender_firmware={
            "serial": serial, "model_code": "E11F", "identity_check": "model-matched", "image": "FXTE11F-v8.0.1-build058",
            "version": "8.0.1", "build": 58, "hardware_version": "example", "modem_firmware": "example",
            "fields": {"cpu_usage": str(value), "mem_usage": "40", "temperature": str(35 + value)}})


class ReleaseProbe(unittest.TestCase):
    def test_probe_with_1023_api(self):
        # Interface snapshot from dbb0bece6: platforms has no device_identity
        # and fortigate_tables.register puts physical directly in QUERY_PARSERS.
        def physical(table, text):
            raise AssertionError("the probe must only resolve the parser")

        def device_firmware(platform, version, model):
            self.assertEqual((platform, version, model), ("fortios", "8.0.3 build0253", "FortiGate-80F"))
            return {"status": "tested"}

        tables = SimpleNamespace(QUERY_PARSERS={("fortinet", "interface", "physical_interfaces"): physical})
        modules = {
            "netops": SimpleNamespace(__version__=OLD),
            "netops_core": SimpleNamespace(platforms=SimpleNamespace(),
                                           tested=SimpleNamespace(device_firmware=device_firmware)),
            "netops_helper": SimpleNamespace(tables=tables),
        }
        scenario = runpy.run_path(str(ACCEPTANCE / "live-1.0.24" / "scenario.py"))
        probe = compile(scenario["PROBE"], "<PROBE>", "exec")
        output = io.StringIO()
        with patch.dict(sys.modules, modules), patch.object(sys, "stdout", output), \
                patch.object(sys, "argv", ["-c", *scenario["SYSTEMS"]["pair"][:3]]):
            exec(probe, {})
        self.assertEqual(json.loads(output.getvalue()), {"version": OLD, "parser": "physical", "support": "tested"})


def private_home(case):
    """Temporary directory outside the candidate tree, checked by its real path before the scenario runs: the
    output guard of live_scenario refuses the candidate tree, also when TMPDIR points into it (#23 N4)."""
    for base in (tempfile.gettempdir(), "/tmp", "/var/tmp"):
        real = Path(base).resolve()
        if real.is_dir() and not real.is_relative_to(REPOSITORY):
            tmp = tempfile.TemporaryDirectory(dir=real)
            case.addCleanup(tmp.cleanup)
            return Path(tmp.name)
    case.fail("no temporary directory outside the candidate tree")


class LiveScenario(unittest.TestCase):
    def setUp(self):
        self.transport = Fixture()
        home = private_home(self)
        self.output = home / "results"
        token, delegate = home / "instance", home / "delegate"
        token.write_text(TOKEN)
        delegate.write_text(TOKEN + "-delegate")
        config = {"standalone": SINGLE, "pair": PAIR, "serials": SERIALS, "candidate_commit": COMMIT}
        for version, name, digest in [(OLD, "old", "sha256:" + "e" * 64), (RC, "rc", DIGEST)]:
            config[version] = dict(url=f"https://{name}.invalid/mcp", token_file=str(token),
                                   auditor_token_file=str(delegate), image="example.invalid/netops@" + digest)
        self.config = home / "config.json"
        self.config.write_text(json.dumps(config))

    def scenario(self, ok=False, approvals=("approved", "undo")):
        log = io.StringIO()
        with patch.object(device_read.blackbox, "post", self.transport.post), \
                patch.object(subprocess, "run", self.transport.image), patch("time.sleep"), \
                patch("builtins.input", side_effect=approvals), patch("sys.stdout", log), patch("sys.stderr", log):
            rc = device_read.live_scenario(["--config", str(self.config), "--output", str(self.output)])
        self.assertEqual(rc, 0 if ok else 1)
        private = self.output / "protocol.json"
        public = self.output / "acceptance-live-scenario.json"
        self.assertEqual(private.stat().st_mode & 0o777, 0o600)
        for marker in (TOKEN, SINGLE, PAIR, *SERIALS, "node01", "synthetic-leak"):
            self.assertNotIn(marker, private.read_text() + log.getvalue())
        protocol = json.loads(private.read_text())
        self.assertEqual(protocol["status"], "PASS" if ok else "FAIL")
        if ok:
            self.assertEqual(json.loads(public.read_text()), {
                "candidate_commit": COMMIT, "candidate_image": DIGEST,
                "protocol_sha256": hashlib.sha256(private.read_bytes()).hexdigest(),
                "checks": [{"check": "live-scenario", "status": "PASS"}]})
        else:
            self.assertFalse(public.exists())
        return protocol

    def test_serial_pass(self):
        protocol = self.scenario(ok=True)
        self.assertEqual([s["evaluation"] for s in protocol["steps"] if s["step"] == "standalone.collect"],
                         ["partial", "partial"])
        expected = []
        for v in (OLD, RC):
            expected.extend([(v, "system_status", SINGLE, None), (v, "switch_read", SINGLE, None),
                             (v, "system_status", PAIR, None), (v, "switch_read", PAIR, None),
                             (v, "ha_status", PAIR, None)])
            if v == RC:
                expected.append((v, "extender_list", PAIR, None))
            expected.extend((v, "extender_firmware", PAIR, s) for s in SERIALS)
            expected.extend([(v, "audit_collect", SINGLE, None), (v, "admin_preview", SINGLE, None)])
        expected.extend([(RC, "admin_apply", SINGLE, None), (RC, "config_read", SINGLE, None),
                         (RC, "admin_undo_preview", None, None), (RC, "admin_undo", None, None),
                         (RC, "config_read", SINGLE, None)])
        self.assertEqual(protocol["restoration"], "readback_confirmed")
        self.assertEqual(self.transport.calls, expected)
        self.assertEqual(protocol["differences"], [])
        self.assertEqual(self.transport.previews[0], self.transport.previews[1])

    def change(self, name, mutate):
        def update(step, result):
            if step == name:
                mutate(result["structuredContent"])
                result["content"][0]["text"] = json.dumps(result["structuredContent"])
        self.transport.mutate = update

    def change_both(self, name, mutate):
        self.transport.both = lambda step, data: mutate(data) if step == name else None

    def reject_both(self, name, expected, cases):
        for index, mutate in enumerate(cases):
            with self.subTest(case=index):
                self.output = self.config.parent / f"case-{index}"
                self.transport = Fixture()
                self.change_both(name, mutate)
                self.assertEqual(self.scenario()["failed"], [OLD + "/" + expected])

    def test_conflicting_subnets(self):
        other = "set subnet 192.0.2.0 255.255.255.0"
        for first in (True, False):
            with self.subTest(first=first):
                self.output = self.config.parent / f"case-{first}"
                self.transport = Fixture()

                def conflict(data):
                    lines = data["untrusted_device_output"].splitlines()
                    if lines:
                        lines.insert(1 if first else 2, other)
                        data["untrusted_device_output"] = "\n".join(lines)
                self.change("config_read", conflict)
                protocol = self.scenario()
                self.assertEqual(protocol["failed"], [RC + "/readback"])
                self.assertEqual(protocol["restoration"], "readback_confirmed")

    def test_ha_captured_cluster_and_operating_indexes(self):
        capture = (REPOSITORY / "components/netops-auditor/tests/fixtures/fortiswitch"
                   / "fg80f-ha-8.0.3/good/ro/002-get_system_ha_status.txt").read_text()
        # The sanitized capture omits the role labels on the cluster rows.
        for text in (capture, capture.replace("SSS00SSS00000001, SSS", "Primary : SSS00SSS00000001, SSS")
                             .replace("SSS00SSS00000002, SSS", "Secondary : SSS00SSS00000002, SSS")):
            with self.subTest(cluster_labels="Primary :" in text):
                self.output = self.config.parent / ("labels" if "Primary :" in text else "original")
                self.transport = Fixture()
                self.change_both("ha_status", lambda p: p.update(untrusted_device_output=text))
                self.scenario(ok=True)

    def test_ha_invalid_members_and_headers(self):
        invalid = [
            HA.replace("Secondary: node02", "Secondary: node01"),
            HA.replace("Secondary: node02", "Secondary: node03"),
            HA.replace("Secondary:", "Primary: node01, HA operating index = 0\nSecondary:"),
            HA + "Mode: Standalone\n",
            HA + "number of member: 3\n",
            HA + "HA Health Status: ERROR\n",
            HA + "node03(updated 3 seconds ago): out-of-sync\n",
            HA + "node01(updated 3 seconds ago): error\n",
        ]
        self.reject_both("ha_status", "pair.ha",
                         [lambda p, text=text: p.update(untrusted_device_output=text) for text in invalid])

    def test_multiple_current_modes(self):
        self.reject_both("system_status", "standalone.status", [
            lambda p: p.update(untrusted_device_output=p["untrusted_device_output"] + "Current HA mode: a-p, primary\n")
        ])

    def test_ha_repeated_statistics(self):
        self.change_both("ha_status", lambda p: p.update(
            untrusted_device_output=HA + "node01(updated 1 second ago):\nnode02(updated 2 seconds ago):\n"))
        self.scenario(ok=True)

    def test_invalid_coverage(self):
        def complete(p):
            p.update(evaluation_complete=True, coverage=dict(
                complete=True, counts=dict(evaluated=8, not_evaluated=0), actionable_gaps=[]))

        def invalid(change):
            def update(p):
                complete(p)
                change(p["coverage"])
            return update

        self.reject_both("audit_collect", "standalone.collect", [
            lambda p: p.update(evaluation_complete=True),
            invalid(lambda c: c.update(actionable_gaps=[{"rule_id": "visibility"}])),
            invalid(lambda c: c.update(inherent_gaps=[{"rule_id": "visibility"}])),
            invalid(lambda c: c["counts"].update(not_evaluated=1)),
            invalid(lambda c: c.update(rule_outcomes={"visibility": "not_evaluated"})),
            invalid(lambda c: c.update(outcomes={"not_evaluated": 1})),
            invalid(lambda c: c.update(complete=1)),
            *[invalid(lambda c, v=v: c["counts"].update(evaluated=v)) for v in (-1, True, 1.5, "1")],
        ])

    def test_coverage_labels(self):
        self.change_both("audit_collect", lambda p: p.update(evaluation_complete=True, coverage=dict(
            complete=True, counts=dict(evaluated=8, not_evaluated=0), actionable_gaps=[], inherent_gaps=[])))
        steps = self.scenario(ok=True)["steps"]
        self.assertEqual([s["evaluation"] for s in steps if s["step"] == "standalone.collect"],
                         ["complete", "complete"])

    def test_invalid_interfaces(self):
        def duplicate(p):
            p["records"].append(dict(p["records"][0], name=" wan1 "))
            p["coverage"]["parsed_records"] = 2
        self.reject_both("switch_read", "standalone.interfaces", [
            duplicate, lambda p: p["records"][0].update(name="  "),
            lambda p: p["coverage"].update(parsed_records=True),
            lambda p: p["coverage"].update(parsed_records=1.0),
        ])

    def test_distinct_interfaces_per_device(self):
        def add(p):
            p["records"].append(dict(p["records"][0], name="wan2"))
            p["coverage"]["parsed_records"] = 2
        self.change_both("switch_read", add)
        self.scenario(ok=True)

    def test_conflicting_text(self):
        for index, text in enumerate(('{"ok": false}', 'error', 'extra', 'serial')):
            with self.subTest(text=text):
                self.output = self.config.parent / f"case-{index}"
                self.transport = Fixture()

                def conflict(step, result):
                    if step == "extender_list":
                        if text == "extra":
                            result["content"].append(dict(type="text", text="error"))
                        elif text == "serial":
                            result["content"][0]["text"] = json.dumps(dict(
                                result["structuredContent"], fortiextender_serials=[]))
                        else:
                            result["content"][0]["text"] = text
                self.transport.mutate = conflict
                self.assertEqual(self.scenario()["failed"], [RC + "/pair.list"])

    def test_equivalent_text(self):
        def format_text(step, result):
            result["content"][0]["text"] = json.dumps(result["structuredContent"], sort_keys=True, indent=2)
        self.transport.mutate = format_text
        self.scenario(ok=True)

    def test_cluster_uptime_only(self):
        self.transport.candidate_status = PAIR_STATUS.replace("54 seconds", "58 seconds")
        self.scenario(ok=True)

    def test_cluster_change_time(self):
        self.transport.candidate_status = PAIR_STATUS.replace("16:40:42", "16:41:12")
        self.scenario(ok=True)

    def test_fortiguard_update(self):
        self.transport.candidate_status = PAIR_STATUS.replace("93.08409", "93.08410").replace("09:21)", "11:21)")
        self.scenario(ok=True)

    def test_missing_database(self):
        self.transport.candidate_status = PAIR_STATUS.split("\n", 1)[1]
        self.assertEqual(self.scenario()["differences"], ["pair.status"])

    def test_branch_point_difference(self):
        self.transport.candidate_status = PAIR_STATUS.replace("Branch point: 0253", "Branch point: 0254")
        self.assertEqual(self.scenario()["differences"], ["pair.status"])

    def test_interface_difference(self):
        self.change("switch_read", lambda p: p["records"][0].update(oper_status="down"))
        self.assertTrue(self.scenario()["differences"])
        self.assertNotIn("admin_apply", [c[1] for c in self.transport.calls])

    def test_parser_difference(self):
        self.transport.parser = "other"
        self.scenario()

    def test_auditor_difference(self):
        self.change("audit_collect", lambda p: p["coverage"]["counts"].update(evaluated=7))
        self.scenario()

    def test_approval_command_prefix(self):
        normalize = runpy.run_path(str(ACCEPTANCE / "live-1.0.24/scenario.py"))["normalized"]
        prefix = "docker compose exec netops netops admin approve "
        preview = "a" * 32
        approval = dict(preview_id=preview, approve_command=prefix + preview)
        self.assertEqual(json.loads(normalize("standalone.plan", dict(approval=approval))),
                         {"approval": {"approve_command": prefix}})
        approval["approve_command"] = "wrong " + prefix + preview
        with self.assertRaises(ValueError):
            normalize("standalone.plan", dict(approval=approval))

    def test_invalid_apply_id_never_reaches_undo(self):
        self.change("admin_apply", lambda p: p.update(change_id="   "))
        self.assertEqual(self.scenario()["restoration"], "unverified")
        self.assertEqual(self.transport.calls[-1][1], "admin_apply")

    def test_blank_undo_id_is_not_confirmation(self):
        self.change("admin_undo", lambda p: p.update(change_id="   "))
        self.assertEqual(self.scenario()["restoration"], "unverified")

    def test_unrelated_undo_is_not_confirmation(self):
        self.change("admin_undo", lambda p: p.update(request_id="undo-" + "3" * 32))
        self.assertEqual(self.scenario()["restoration"], "unverified")

    def test_incomplete_restoration_read_keeps_service_confirmation(self):
        def incomplete(data):
            if data["matched_lines"] == 0:
                data["capture_complete"] = False
        self.change("config_read", incomplete)
        self.assertEqual(self.scenario()["restoration"], "service_confirmed")

    def test_address_still_present_after_undo(self):
        self.change("config_read", lambda p: p.update(matched_lines=1))
        self.assertEqual(self.scenario()["restoration"], "service_confirmed")

    def test_approval_digest_mismatch(self):
        self.change("admin_preview", lambda p: p.update(plan_sha256="7" * 64))
        self.scenario()
        self.assertEqual(self.transport.calls[-1][1], "admin_preview")

    def test_unapproved(self):
        self.scenario(approvals=("no",))
        self.assertEqual(self.transport.calls[-1][1], "admin_preview")

    def test_leak_in_text_only(self):
        def leak(step, result):
            if step == "extender_list":
                result["content"][0]["text"] += "set login-password ENC synthetic-leak"
        self.transport.mutate = leak
        self.scenario()

    def test_leak_in_structured_only(self):
        self.change("extender_list", lambda p: p.update(note=TOKEN))
        self.scenario()

    def test_missing_step(self):
        def remove(step, result):
            if step == "audit_collect":
                result.clear()
        self.transport.mutate = remove
        self.scenario()

    def test_duplicate_serial(self):
        self.change("extender_list", lambda p: p.update(fortiextender_serials=[SERIALS[0]] * 2))
        self.scenario()

    def test_incomplete(self):
        self.change("system_status", lambda p: p.update(complete=False))
        self.scenario()

    def test_support(self):
        self.change("extender_firmware", lambda p: p["firmware_support"].update(status="untested"))
        self.scenario()

    def test_readback_failure_still_undoes(self):
        self.change("config_read", lambda p: p.update(untrusted_device_output=""))
        self.scenario()
        self.assertEqual(self.transport.calls[-2][1], "admin_undo")

    def test_readback_with_context(self):
        def surrounding(data):
            if not data["matched_lines"]:
                return
            data["untrusted_device_output"] = ('    edit "previous"\n    set subnet 192.0.2.0 255.255.255.0\n    next\n' +
                                               data["untrusted_device_output"] + '    edit "following"\n')
        self.change("config_read", surrounding)
        self.scenario(ok=True)

    def test_subnet_only_on_next_address(self):
        def misplaced(data):
            data["untrusted_device_output"] = data["untrusted_device_output"].replace(
                "set subnet", 'next\nedit "following"\nset subnet')
        self.change("config_read", misplaced)
        self.scenario()
        self.assertEqual(self.transport.calls[-2][1], "admin_undo")

    def test_confirmed_with_differences_marks_apply_failed_and_undoes(self):
        self.change("admin_apply", lambda p: p.update(differences_total=1))
        protocol = self.scenario()
        self.assertEqual(self.transport.calls[-2][1], "admin_undo")
        self.assertIn("apply", [s["step"] for s in protocol["steps"] if s["status"] == "FAIL"])

    def test_unexpected_secret_field(self):
        self.change("extender_list", lambda p: p.update(password="synthetic-leak"))
        self.scenario()

    def test_wrong_identity(self):
        def wrong_build(data):
            data["untrusted_device_output"] = data["untrusted_device_output"].replace("build0253", "build0254")
        self.change("system_status", wrong_build)
        self.scenario()
        self.assertEqual(self.transport.calls[-1][1:3], ("system_status", PAIR))

    def test_ha_errors_are_not_volatile(self):
        self.change("ha_status", lambda p: p.update(untrusted_device_output=HA.replace("146/0/0", "146/0/1")))
        self.assertEqual(self.scenario()["differences"], ["pair.ha"])

    def test_firmware_difference(self):
        self.change("extender_firmware", lambda p: p["fortiextender_firmware"].update(modem_firmware="different"))
        self.assertEqual(self.scenario()["differences"], ["pair.firmware.1"])

    def test_undo_must_confirm(self):
        self.change("admin_undo", lambda p: p.update(result="reverted"))
        self.scenario()

    def test_temporary_directory_inside_the_candidate(self):
        """#23 N4: TMPDIR inside the candidate tree does not change the result of the scenario tests."""
        with patch.object(tempfile, "tempdir", str(REPOSITORY)):
            self.setUp()
        self.assertFalse(self.output.resolve().is_relative_to(REPOSITORY))
        self.scenario(ok=True)

    def test_output_inside_the_candidate_is_refused(self):
        output = REPOSITORY / "scenario-output-must-not-exist"
        log = io.StringIO()
        with patch("sys.stdout", log), patch("sys.stderr", log):
            rc = device_read.live_scenario(["--config", str(self.config), "--output", str(output)])
        self.assertEqual(rc, 1)
        self.assertFalse(output.exists())
        self.assertIn("Invalid scenario output path.", log.getvalue())
        self.assertEqual(self.transport.calls, [])


if __name__ == "__main__":
    unittest.main()
