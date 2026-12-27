"""Offline replay of the 1.0.25 live scenario with captured device outputs from the fixtures.

Device text (identity, HA with its traffic counters, configuration sections, port state) is
read from the captured fixture files named in FIXTURES. The switch_read replies for the
interface and interface_errors tables are the pinned Helper parse results of captured device
output (PINS: records with counters, source digests, coverage). The tree holds no captured
Gateway replies of audit_collect, history_capture or Admin, so those replies, the Gateway
envelope and the extender fields are synthetic. No device, container or network is used.

The shapes that the V6 live runs (2026-12-21) and the product code fixed are kept exactly:
- config_read of a missing FortiADC object is the tool error -32602 with data.reason object-not-found
  (src/netops/worker.py _CONFIGURATION_FAILURES, measured through the Helper bridge); the whole table is
  refused (-32602, field section);
- config_read of a FortiOS section answers the whole section and, without the filter contains, no matched_lines
  (netops_core/read/config_read.py filtered_view); a subnet is printed as address and mask (firewall-address
  captures in ADDRESS_CAPTURES);
- the delegated audit_collect of a FortiGate answers only fortios.* rules; the fortiswitch.* rules come
  from the instance collection of an Auditor device of platform fortiswitch;
- Fabric Engine answers in the standard mode carry the read times in sources[*].started_at and
  finished_at, in the strict mode a switch_read table is opaque (no records, page.counts);
- admin_preview of Fabric Engine answers result, plan, plan_sha256 and approval at the top level with op
  and firmware_support in plan (execute.preview); the other families answer them at the top level;
- the Gateway adds the security data to every reply: into structuredContent and its text block, or as a second
  text block when a tool error has no structuredContent (gateway.with_security_modes, measured on FortiADC);
- an Admin refusal, an operation that is not confirmed and an unknown operation of admin_status are isError with
  structuredContent (netops_core.tools.tool_failed, measured on Fabric Engine);
- Fabric Engine refuses a change and an undo with fabric_engine_baseline_unverified while running and startup
  differ; the plan of a save holds changed_lines and diff (fabric_engine_save.preview, measured on the 5320);
- extender_firmware holds the load measurements of get extender sys-info; extender_modem_status and wifi_ap_status
  are opaque in the strict mode of the kit (query catalogue visibility, read_visibility._metadata);
- the VLAN tables of switch_read hold vlan_id and name (Switch Engine show vlan, Fabric Engine show vlan
  basic), the records here are derived from the captured outputs named in VLANS.
"""
from copy import deepcopy
import hashlib
import io
import json
import linecache
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
import traceback
import unittest
import unittest.mock
from contextlib import redirect_stderr, redirect_stdout

ACCEPTANCE = Path(__file__).resolve().parents[1]
ROOT = ACCEPTANCE.parents[1]
SCENARIO = ACCEPTANCE / "live-1.0.25" / "scenario.py"
OLD, RC = "1.0.24", "1.0.25"

FIXTURES = {
    "firewall": "components/netops-auditor/tests/fixtures/fortiswitch/fg60f-7.6.9/good/ro/001-get_system_status.txt",
    "kit-ha": "components/netops-auditor/tests/fixtures/fortiswitch/fg80f-ha-8.0.3/good/ro/001-get_system_status.txt",
    "ha": "components/netops-auditor/tests/fixtures/fortiswitch/fg80f-ha-8.0.3/good/ro/002-get_system_ha_status.txt",
    "adc": "components/netops-admin/tests/fixtures/fortiadc_767_0676/get_system_status.txt",
    "switch-engine": "components/netops-helper/tests/fixtures/real/exos/dom_33.7.1.6_20261114/sample_a-version.txt",
    "fabric-engine": "components/netops-core/tests/fixtures/fabric-engine-9.3.3.0/sys-info.txt",
    "fabric-4220": "components/netops-core/tests/fixtures/fabric-engine-9.3.3.0/sys-info-4220.txt",
    "fabric-engine-vm": "components/netops-core/tests/fixtures/fabric-engine-9.3.1.0/sys-info.txt",
    "port": "components/netops-admin/tests/fixtures/fortios_oneshot/fg60-port.txt",
    # configuration sections read before, during and after the reversible operations
    # (firewall: the config_read text of the product for a FortiOS 7.6.8 capture, names unquoted, no indentation)
    "firewall.config": "components/netops-core/tests/fixtures/disclosure-strict/forti/fortios-7.6.8-clean.config.1.0.17.txt",
    "adc.config": "components/netops-admin/tests/fixtures/fortiadc_767_0676/show_load-balance_real-server.txt",
    "switch-engine.config": "components/netops-admin/tests/fixtures/exos_live_1018/x440g2-33.7.1.6__vlan-l3-dual-stack-edge.txt",
    "fabric-engine.config": "components/netops-auditor/tests/fixtures/fabric-engine/running-verbose-4220-fe9330.conf",
}
# Captured device text of created firewall address objects (FortiOS 7.6.8) and the product text of such a section.
ADDRESS_CAPTURES = (
    ("components/netops-admin/tests/fixtures/fortios_7_6_8_firewall_addresses/mask-created.txt",
     "netops-firewall-addresses-mask", {"subnet": "192.0.2.80/32"}),
    ("components/netops-admin/tests/fixtures/fortios_7_6_8_firewall_commit/address-created.txt",
     "NETOPS-FIREWALL-COMMIT-HOST", {"subnet": "192.0.2.124/32", "comment": "FIREWALL-COMMIT host"}),
    ("components/netops-core/tests/fixtures/disclosure-strict/forti/fortios-7.6.8-synthetic.config.1.0.17.txt",
     "e6-server", {"subnet": "192.0.2.78 255.255.255.255", "comment": "file server"}),
    ("components/netops-core/tests/fixtures/disclosure-strict/forti/fortios-7.6.8-clean.config.1.0.17.txt",
     "lan-net", {"subnet": "198.51.100.0/24"}),
)
# Pinned 1.0.23 Helper parse results of captured device output, the switch_read structuredContent without
# the Gateway envelope: an interface table and an interface_errors table with counters.
PINS = "components/netops-helper/tests/fixtures/k_parity/tables_parse.json"
PINNED = {"interface": "4432", "interface_errors": "792"}
CAPTURED_AT = {OLD: "2026-12-19T10:00:00Z", RC: "2026-12-19T10:40:00Z"}
TOKEN = "fixture-only-" + "y" * 36
SW108, SW224 = "S108ENTQ00000001", "S224EPTF00000002"
# The Auditor device of the 108E (platform fortiswitch, FortiLink controller firewall) and its audit_intent policy.
AUDIT_108E = "fsw-108e"
AUDIT_POLICY = "/var/lib/netops/auditor/inputs/fsw-108e.policy.json"
PORT_ROLE = ("dhcp.trusted-access-port", "l2.access-default-vlan", "l2.storm-control-off",
             "lldp.auto-isl-on-access", "stp.access-port-stp-off", "stp.edge-without-bpdu-guard")
# The refusal of a missing named FortiADC object (Helper bridge, worker._CONFIGURATION_FAILURES).
OBJECT_NOT_FOUND = {"code": -32602, "message": "The requested configuration object was not found",
                    "data": {"category": "object-not-found", "reason": "object-not-found",
                             "guidance": "Check the object name and configuration section."}}
ROLE_FAILED = {"code": -32603, "message": "Role operation failed"}
# VLAN tables before the operation: Switch Engine (show vlan of the X440 configuration capture) and Fabric Engine
# (show vlan basic, components/netops-helper/tests/fixtures/fabric_engine/vm-9.3.1.json).
VLANS = {"switch-engine": [{"vlan_id": 1, "name": "Default"}, {"vlan_id": 4095, "name": "Mgmt"}],
         "fabric-engine": [{"vlan_id": 1, "name": "Default", "type": "byPort", "backbone": False, "mstp_instance": 0,
                            "protocol": "none", "vrf_id": 0, "origin": "CONFIG"},
                           {"vlan_id": 4048, "name": "onboarding-vlan", "type": "private", "backbone": False,
                            "mstp_instance": 0, "protocol": "none", "vrf_id": 0, "origin": "CONFIG"}]}
# The security data of the Gateway in every reply (gateway.PROJECTION_DEFAULTS and security_modes).
SECURITY = {"strict_layer": None, "strict_coverage": "none", "disclosure_summary": None,
            "security_modes": {"disclosure": "strict", "admin_gate": "enforce"}}
ADMIN_FAILED = ("rejected", "unknown", "reverted", "revert-failed", "unknown-operation")
BASELINE = "fabric_engine_baseline_unverified"
SYS_INFO = "components/netops-helper/tests/fixtures/real/fortios/fortiextender_101f_8.0.1_fortios_8.0.3/sys-info-unit%d.out"
FABRIC = ("fabric-engine", "fabric-4220", "fabric-engine-vm")
# The Helper reads every port of a managed switch: 108E port1-port10, 224E port1-port28.
SWITCH_PORTS = {SW108: 10, SW224: 28}
SERIALS = ["FXE11F0000000001", "FXE11F0000000002"]
# Synthetic aliases (example.net); the real aliases, serials and addresses live in the private input only.
TARGETS = {role: role + ".example.net" for role in (
    "firewall", "kit-ha", "adc", "switch-engine", "fabric-engine", "fabric-4220", "fabric-engine-vm")}
READBACK = {"firewall": dict(platform="fortios", section="firewall address", redaction="full"),
            "adc": dict(platform="fortiadc", section="load-balance real-server", redaction="full"),
            "switch-engine": dict(table="vlan"),
            "fabric-engine": dict(table="vlan")}
REQUESTS = {
    "firewall": dict(table="firewall address", op="create", key="accept-0001", changes={"subnet": "192.0.2.248/30"}),
    "adc": dict(table="load-balance real-server", op="create", key="accept-rs", changes={"ip": "192.0.2.10"}),
    "switch-engine": dict(table="vlan", op="create", key="accept-vlan", changes={"tag": 3990}),
    "fabric-engine": dict(table="vlan", op="create", key="3991", changes={"name": "accept-isolated"}),
    "fabric-4220": dict(table="vlan", op="create", key="3992", changes={"name": "accept-plan"}),
    "fortiswitch": dict(table="port-bounce", op="update", key=SW108 + ":port2", changes={"status": "down"}),
    "kit-fortiswitch": dict(table="poe-cycle", op="update", key=SW224 + ":port3", changes={"poe-status": "disable"}),
}


def text(name):
    capture = (ROOT / FIXTURES[name]).read_text(encoding="utf-8")
    if name == "adc":
        # Derived identity for both runs. The original capture remains evidence of 7.6.7 only.
        return capture.replace("v7.6.7,build0676", "v7.6.8,build0711")
    return capture


def pinned(table, version):
    """The pinned parse result as one live read of version: its own capture time and source digest."""
    pins = json.loads((ROOT / PINS).read_text(encoding="utf-8"))
    # variant 0: exit status 0 without options, the plain read
    assert pins["variants"][0] == [0, {}]
    kind, value = pins["samples"][PINNED[table]][0]
    assert kind == "value" and value["table"] == table and value["status"] == "ok" and value["records"]
    value = deepcopy(value)
    value["captured_at"] = CAPTURED_AT[version]
    for source in value["sources"]:
        source["content_sha256"] = hashlib.sha256((source["content_sha256"] + version).encode()).hexdigest()
    return value


def later(text, errors=0):
    """The captured HA status read again later: traffic counters, usage, uptime and update age moved on."""
    text = re.sub(r"(rx-bytes/packets/dropped/errors=)(\d+)/(\d+)/(\d+)/(\d+), tx=(\d+)/(\d+)/",
                  lambda m: (f"{m[1]}{int(m[2]) + 9100}/{int(m[3]) + 70}/{m[4]}/{int(m[5]) + errors}, "
                             f"tx={int(m[6]) + 8800}/{int(m[7]) + 65}/"), text)
    text = re.sub(r"\bsessions=(\d+)", lambda m: f"sessions={int(m[1]) + 2}", text)
    text = re.sub(r"(?m)^(Cluster Uptime: )[^\r\n]+", r"\g<1>1 days 2h:9m:31s", text)
    return re.sub(r"\(updated (\d+) seconds ago\)", lambda m: f"(updated {int(m[1]) + 1} seconds ago)", text)


def coverage(rules, gaps=()):
    """The coverage of a report as the product counts it (netops_core/rules.py coverage), measured on both versions:
    a rule that the audit intent does not request (policy-not-configured) or that does not apply is counted in
    counts.not_evaluated also when the evaluation is complete; only a required rule is a gap."""
    outcomes = {name: list(rules.values()).count(name) for name in ("pass", "fail", "not_evaluated", "not_applicable")}
    evaluated = outcomes["pass"] + outcomes["fail"]
    return {"complete": not gaps, "inherent_gaps": [],
            "actionable_gaps": [{"rule_id": rule, "reason": "port-role-unproven"} for rule in gaps],
            "counts": {"evaluated": evaluated, "not_evaluated": len(rules) - evaluated, "unsupported": 0},
            "rule_outcomes": dict(rules), "outcomes": outcomes,
            "not_applicable_reasons": {k: "not-applicable" for k, v in rules.items() if v == "not_applicable"}}


def rule_status(outcomes):
    """CLI states for a complete evaluation, including rules outside the requested policy."""
    reasons = {"not_evaluated": "policy-not-configured", "not_applicable": "not-applicable"}
    return {rule: dict(status="not-evaluated" if result in reasons else "evaluated",
                       required=result not in reasons, reason=reasons.get(result, ""))
            for rule, result in outcomes.items()}


def fortinet_table(query, records, version):
    """switch_read interface of a FortiGate or a managed switch. The product never answers coverage.complete true
    here: the commands print no trunk and no VLAN (measured with captured output on 1.0.25)."""
    return dict(profile="fortinet", table="interface", status="ok", captured_at=CAPTURED_AT[version], records=records,
                unparsed=[], has_more=False, warnings=["fields_absent_in_catalogue_output"],
                # The managed switch prints counters, so its text differs in every read; the physical interfaces do not.
                sources=[{"query": query, "status": "ok", "content_sha256": hashlib.sha256(
                    (query + (version if query != "physical_interfaces" else "")).encode()).hexdigest()}],
                coverage={"complete": False, "parsed_records": len(records), "unparsed_lines": 0,
                          "missing_fields": ["trunk", "vlan_id"], "returned": len(records)})


def private_home(case):
    """Temporary directory outside the candidate tree, checked by its real path before the scenario runs: the
    output guard of the scenario refuses the candidate tree, also when TMPDIR points into it (#23 N4)."""
    for base in (tempfile.gettempdir(), "/tmp", "/var/tmp"):
        real = Path(base).resolve()
        if real.is_dir() and not real.is_relative_to(ROOT):
            tmp = tempfile.TemporaryDirectory(dir=real)
            case.addCleanup(tmp.cleanup)
            return tmp
    case.fail("no temporary directory outside the candidate tree")


def port_state(port):
    # The captured header line of fg60-port.txt (port3 of the 108E), renamed to the scenario port.
    line = next(l for l in text("port").splitlines() if l.startswith("Port("))
    match = re.fullmatch(r"Port\((\w+)\) is HW Admin (\w+), SW Admin (\w+), line protocol is (\w+)", line)
    return {"name": port, "admin_status": match[3], "oper_status": match[4]}


class Fake:
    """Gateway transport: one callable per version and route, answers from captured text.

    The callable raises like device_read.LiveGateway on a tool error; its result attribute returns the
    tools/call result also for a tool error (isError true and the JSON-RPC error object as text)."""

    def __init__(self, config):
        self.config = config
        self.roles = {device["target"]: role for role, device in config["devices"].items() if "target" in device}
        self.calls = []
        self.change = {}
        self.requests = {}
        self.mutate = lambda version, tool, args, data: data
        self.after_undo = {}
        self.ha_errors = 0
        self.refuse = {}
        self.disclosure = {}
        self.vlans = deepcopy(VLANS)
        # firewall address objects besides the captured one: name -> the printed attributes
        self.addresses = {}
        # Fabric Engine: the lines in which running differs from startup, as a save preview prints them
        self.unsaved = []
        # finished Admin operations by request_id (admin_status)
        self.journal = {}
        # lost(tool, args) -> None, "applied" (the reply is lost) or "dropped" (the request never arrives)
        self.lost = lambda tool, args: None
        # the offline parser probes: (image, version argument of the stand-in, arguments) and an altered reply
        self.probes = []
        self.probed = lambda version, reply: reply

    def docker(self, argv, **options):
        """docker run of the parser probe: the answer of the image of the version."""
        self.probes.append(argv)
        version = OLD if "@sha256:" + "a" * 64 in argv[-6] else RC
        reply = self.probed(version, {"version": version, "parser": "physical", "support": "tested"})
        return subprocess.CompletedProcess(argv, 1 if reply is None else 0, json.dumps(reply), "")

    def __call__(self, version, endpoint):
        assert endpoint["image"].endswith(("a" if version == OLD else "b") * 64)

        def result(tool, args):
            self.calls.append((version, tool, json.dumps(args, sort_keys=True)))
            lost = self.lost(tool, args)
            if lost == "dropped":
                raise TimeoutError("timed out")
            data = self.mutate(version, tool, args, self.answer(version, tool, args))
            if lost:
                raise TimeoutError("The read operation timed out")
            if isinstance(data, Error):
                return {"isError": True, "content": [{"type": "text", "text": json.dumps(block)}
                                                     for block in (data.error, SECURITY)]}
            data = {**SECURITY, **data}
            return {"isError": tool.startswith("admin_") and data.get("result") in ADMIN_FAILED,
                    "structuredContent": data, "content": [{"type": "text", "text": json.dumps(data)}]}

        def gateway(tool, args):
            reply = result(tool, args)
            if reply["isError"]:
                raise ValueError("Gateway call failed")
            return reply
        gateway.result = result
        return gateway

    def collect(self, version, endpoint, device, policy=None):
        """netops auditor collect --json in the running instance of version: the report of the Auditor CLI."""
        assert endpoint["image"].endswith(("a" if version == OLD else "b") * 64)
        self.calls.append((version, "auditor collect", json.dumps({"device": device, "policy": policy})))
        if device == AUDIT_108E:
            # The fortiswitch catalogue of the 108E: 27 rules, the six port-role rules with a complete uplink list.
            assert policy == AUDIT_POLICY, policy
            platform, outcomes = "fortiswitch", {f"fortiswitch.{rule}": "pass" for rule in PORT_ROLE}
            outcomes["fortiswitch.services.firmware-below-minimum"] = "not_applicable"
            outcomes["fortiswitch.logging.severity"] = "not_evaluated"  # not requested by the policy
        else:
            assert policy is None, policy
            role = self.roles[device]
            platform = {"adc": "fortiadc", "switch-engine": "exos"}[role]
            outcomes = {platform + ".fixture": "pass"}
        report = dict(tool="netops-auditor", platform=platform, tenant="default", device=device,
                      snapshot_sha256=hashlib.sha256((device + version).encode()).hexdigest(),
                      rules_version=f"{platform}:27:" + ("f3eb" if version == OLD else "a48b") * 16,
                      summary={"total": 1}, findings=[{"rule_id": platform + ".fixture", "first_seen": version}],
                      evaluation_complete=True, coverage=coverage(outcomes), rule_status=rule_status(outcomes))
        return self.mutate(version, "auditor collect", {"device": device}, report)

    def role(self, args):
        if "change_id" in args:
            return next(role for role, change in self.change.items() if change == args["change_id"])
        target = args.get("target") or args.get("device") or args.get("targets", [None])[0]
        return self.roles[target]

    def sources(self, version, role, query):
        """The source records of one read; Fabric Engine names the read times (standard mode)."""
        source = {"query": query, "content_sha256": hashlib.sha256((role + query + version).encode()).hexdigest(),
                  "status": "ok"}
        if role in FABRIC:
            minute = "00" if version == OLD else "40"
            source.update(started_at=f"2026-12-21T20:{minute}:01.100Z", finished_at=f"2026-12-21T20:{minute}:02.900Z")
        return [source]

    def table(self, version, args, data):
        role = self.roles[args["target"]]
        if role in FABRIC:
            data["sources"] = [dict(source, **self.sources(version, role, source["query"])[0])
                               for source in data["sources"]]
            if args["table"] == "interface":
                # The records are pinned rows of another platform; Fabric Engine itself answers a complete coverage
                # without missing_fields (measured with captured show interfaces output on 1.0.25).
                del data["coverage"]["missing_fields"]
                data["coverage"]["complete"] = True
            if self.disclosure.get(role, "standard") == "strict":
                # Measured on the 5320 in strict: ok, no records, the full list counts in page.counts.
                counts = {"records": len(data["records"]), "unparsed": len(data.get("unparsed", []))}
                data = {k: v for k, v in data.items() if k not in ("records", "unparsed")}
                data.update(strict_coverage="opaque", page=dict(offset=0, limit=500, max_bytes=16000,
                                                                total=counts["records"], returned=0, counts=counts))
        return data

    def answer(self, version, tool, args):
        value = int(version == RC)
        if tool == "ssh_read":
            role, query = self.role(args), args["query"]
            # The Helper answers with its normalized catalogue name: Switch Engine is extreme_exos on 1.0.24
            # and exos on 1.0.25, whichever alias the request used (declared behavior ssh_read/platform).
            platform = PLATFORM[version].get(args["platform"], args["platform"])
            page = dict(ok=True, target=args["target"], platform=platform, query=query, complete=True,
                        rc=0, next_offset=None, status="ok", untrusted_device_output="")
            if query in ("system_status", "version"):
                page = dict(page, untrusted_device_output=text(role))
                if role in FABRIC:
                    page["normalized"] = {"profile": "fabric_engine", "sources": self.sources(version, role, query)}
                return page
            if query == "ha_status":
                return dict(page, untrusted_device_output=later(text("ha"), self.ha_errors) if value else text("ha"))
            if query == "extender_list":
                return dict(page, fortiextender_serials=SERIALS[::-1], firmware_support={"status": "tested"})
            if query == "extender_firmware":
                # Unit 1 on 1.0.24 and unit 2 on 1.0.25 of the capture differ in the load; the rest is one unit.
                old, new = (dict(map(str.strip, line.split(":", 1)) for line in
                                 (ROOT / (SYS_INFO % unit)).read_text().splitlines()) for unit in (1, 2))
                fields = dict(old, cpu_usage=new["cpu_usage"], temperature="41.500000") if value else old
                return dict(page, firmware_support={"status": "tested"}, fortiextender_firmware=dict(
                    serial=args["parameters"]["serial"], image=fields["sw_version"], model_code="E11F",
                    version="8.0.1", build=58, hardware_version=fields["hw_version"],
                    modem_firmware=fields["mdmfw_version"], mac=fields["ext_mac"], ip_address=fields["ip_address"],
                    fields=fields, identity_check="model-matched"))
            if query == "extender_modem_status":
                return dict(page, strict_coverage="opaque")
            if query == "dhcp_reservations":
                return dict(page, records=[{"interface": "lan", "ip": "192.0.2.20"}])
            return dict(page, untrusted_device_output="<UNVERIFIED:opaque-line>\n" * 108, strict_coverage="opaque")
        if tool == "switch_read":
            if "managed_switch" in args:
                rows = [port_state(f"port{n}") for n in range(1, SWITCH_PORTS[args["managed_switch"]] + 1)]
                return dict(fortinet_table("managed_switch_port_stats", rows, version), ok=True, target=args["target"])
            if args["table"] == "interface" and self.roles[args["target"]] in ("firewall", "kit-ha"):
                rows = [{"name": name, "oper_status": state, "speed": None} for name, state in (("a", "up"), ("b", "down"))]
                return dict(fortinet_table("physical_interfaces", rows, version), ok=True, target=args["target"])
            if args["table"] == "vlan":
                role = self.role(args)
                query = "vlan_summary"
                data = dict(ok=True, target=args["target"], table="vlan", status="ok", has_more=False,
                            profile="fabric_engine" if role in FABRIC else "exos", captured_at=CAPTURED_AT[version],
                            records=deepcopy(self.vlans[role]), unparsed=[], sources=self.sources(version, role, query),
                            coverage={"complete": True, "parsed_records": len(self.vlans[role]), "unparsed_lines": 0,
                                      "missing_fields": []})
                return self.table(version, args, data)
            data = dict(pinned(args["table"], version), target=args["target"], has_more=False)
            if args["table"] == "interface_errors" and version == RC:
                # N1: conflicting counter rows of one port are now an incomplete unknown value.
                data["records"][0]["rx_errors"] = None
                data["coverage"]["complete"] = False
                data["warnings"] = ["conflicting_counter_values: port Ethernet1 counter rx_errors"]
            return self.table(version, args, data)
        if tool == "history_capture":
            return dict(ok=True, status="complete", targets=args["targets"], stored={"interface": 2})
        if tool == "audit_collect":
            # Delegated collection exists only for FortiOS, Fabric Engine, Linux and Ruckus (Auditor collect.py); a
            # FortiGate answers its fortios catalogue only (live 60F: 43 rules, all fortios.*).
            assert self.role(args) not in INSTANCE_COLLECT, "delegated collection refused for " + self.role(args)
            catalogue = "fabric-engine" if self.role(args) in FABRIC else "fortios"
            rules = {f"{catalogue}.rule-{n}": "pass" for n in range(1, 4)}
            return dict(ok=True, device=args["device"], run_id=4 + value, evaluation_complete=True,
                        coverage=coverage(rules))
        if tool == "config_read":
            role = self.role(args)
            if role == "adc":
                return self.adc_object(args)
            if role == "firewall":
                return self.fortios_section(args)
            body = text(role + ".config")
            if role in self.change:
                body += "\n" + self.requests[role]["key"] + "\n"
            elif self.change.get("undone:" + role):
                body = self.after_undo.get(role, body)
            return dict(ok=True, target=args["target"], capture_complete=True, redaction=args["redaction"],
                        matched_lines=body.count("\n"), next_offset=None, untrusted_device_output=body)
        assert tool.startswith("admin_"), tool
        configuration = {"export_status_require_audit_file": False}
        if tool == "admin_status":
            record = self.journal.get(args["request_id"])
            if record is None:
                return {"result": "unknown-operation", "reasons": ["no operation matches"], "configuration": configuration}
            return dict(record, configuration=configuration)
        role = self.role(args)
        if role in ("firewall", "kit-ha") and args.get("table") in ("port-bounce", "poe-cycle"):
            role = "fortiswitch" if args["table"] == "port-bounce" else "kit-fortiswitch"
        if args.get("table") == "startup-config":
            return self.save(role, tool, args)
        undo = tool.startswith("admin_undo")
        request = self.requests.get(role, {}) if undo else args
        record = dict(device=request.get("device"), table=request.get("table"),
                      op="delete" if undo else args["op"], key=request.get("key"),
                      firmware_support={"status": "tested"})
        if tool.endswith("preview"):
            if self.refuse.get(role) == version:
                # Admin refusal before any write, e.g. a 1.0.25 instance without a renewed enrollment.
                return dict(record, result="rejected", reason_codes=["enrollment_required"],
                            reasons=["a successful enroll self-test is required for this device"])
            if role in FABRIC and self.unsaved:
                return dict(status="finished", result="rejected", reason_codes=[BASELINE], reason_details=[],
                            reasons=["Fabric Engine running, startup and the standby boot path must agree"],
                            notification="not-required")
            if not undo:
                self.requests[role] = args
            preview_id = ("1" if undo else "2") * 32
            plan = hashlib.sha256((role + tool).encode()).hexdigest()
            approval = dict(status="required", preview_id=preview_id,
                            approve_command="docker compose exec netops netops admin approve " + preview_id)
            if role in FABRIC:
                # execute.preview of Fabric Engine: the plan fields in plan, measured live on 9.3.3.0 (5320, 4220).
                fields = dict(platform="fabric_engine", firmware="9.3.3.0.GA", table=request.get("table"),
                              op=record["op"], key=record["key"], firmware_support=record["firmware_support"],
                              commands=[f'vlan create {record["key"]} name "x" type port-mstprstp 0'],
                              plan_sha256=plan)
                return dict(result="ready", plan=fields, plan_sha256=plan, approval=approval)
            data = dict(record, result="ready", plan_sha256=plan, approval=approval)
            if role == "firewall":
                data.update(platform="fortios", firmware="7.6.9 build3752")
            if role == "switch-engine":
                data["exos_save_mode"] = "running-configuration-only"
            return data
        change_id = hashlib.md5((role + tool).encode()).hexdigest()
        request_id = "undo-" + args["change_id"] if undo else args["request_id"]
        if role == "fabric-engine":
            self.unsaved.append(f"{'-' if undo else '+'} vlan create {request['key']} name \"{request['changes']['name']}\""
                                " type port-mstprstp 0")
        if undo:
            del self.change[role]
            self.change["undone:" + role] = True
        elif role not in ONE_SHOT:
            self.change[role] = change_id
        self.vlan_change(role, undo)
        if role == "firewall" and not (undo and role in self.after_undo):
            if undo:
                del self.addresses[request["key"]]
            else:
                self.addresses[request["key"]] = ["set uuid 00000000-0000-4000-8000-0000000000a1",
                                                  "set subnet 192.0.2.248 255.255.255.252"]
        done = dict(record, result="confirmed", status="finished", differences=[], differences_total=0,
                    change_id=change_id, request_id=request_id)
        self.journal[request_id] = done
        return done

    def save(self, role, tool, args):
        """The separate save of Fabric Engine: its plan shows the lines in which startup differs from running."""
        assert role == "fabric-engine" and (args["op"], args["key"], args["changes"]) == ("save", "startup-config", {})
        support = {"status": "tested"}
        plan = hashlib.sha256(json.dumps([args["request_id"], self.unsaved]).encode()).hexdigest()
        if tool == "admin_preview":
            preview_id = "3" * 32
            fields = dict(platform="fabric_engine", firmware="9.3.3.0.GA", table=args["table"], op="save",
                          key=args["key"], commands=["save config"], inverse=[], firmware_support=support,
                          changed_lines=len(self.unsaved), diff=list(self.unsaved), plan_sha256=plan)
            return dict(result="ready", plan=fields, plan_sha256=plan, approval=dict(
                status="required", preview_id=preview_id,
                approve_command="docker compose exec netops netops admin approve " + preview_id))
        assert tool == "admin_apply" and args["expected_plan_sha256"] == plan and args["request_id"] not in self.journal
        self.unsaved.clear()
        done = dict(device=args["device"], table=args["table"], op="save", key=args["key"], firmware_support=support,
                    result="confirmed", status="finished", transaction_phase="saved", differences=[],
                    differences_total=0, change_id=hashlib.md5(args["request_id"].encode()).hexdigest(),
                    request_id=args["request_id"])
        self.journal[args["request_id"]] = done
        return done

    def vlan_change(self, role, undo):
        if role not in self.vlans:
            return
        request = self.requests[role]
        if undo and role in self.after_undo:
            return
        if role == "fabric-engine":
            row = dict(self.vlans[role][0], vlan_id=int(request["key"]), name=request["changes"]["name"])
        else:
            row = {"vlan_id": request["changes"]["tag"], "name": request["key"]}
        rows = [r for r in self.vlans[role] if r["vlan_id"] != row["vlan_id"]]
        self.vlans[role] = sorted(rows if undo else rows + [row], key=lambda r: r["vlan_id"])

    def fortios_section(self, args):
        """config_read of a FortiOS section: the captured section and the added objects, as the product prints it."""
        lines = text("firewall.config").splitlines()
        start = lines.index("config " + args["section"])
        section = lines[start:lines.index("end", start)]
        if args["section"] == "firewall address":
            for name, values in self.addresses.items():
                section += [f"edit {name}", *["    " + value for value in values], "next"]
        return dict(ok=True, target=args["target"], platform="fortios", section=args["section"],
                    capture_complete=True, redaction=args["redaction"], next_offset=None,
                    untrusted_device_output="\n".join([*section, "end", ""]))

    def adc_object(self, args):
        """config_read of a named FortiADC object (config_read refuses the table alone: -32602, field section)."""
        table, _, key = args["section"].rpartition(" ")
        if table != "load-balance real-server":
            return Error({"code": -32602, "message": "Tool arguments do not match the exact input schema.",
                          "data": {"category": "invalid_params", "field": "section"}})
        present = "adc" in self.change or self.change.get("undone:adc") and self.after_undo.get("adc")
        if not present:
            return Error(OBJECT_NOT_FOUND)
        ip = self.requests["adc"]["changes"]["ip"]
        body = (f'config load-balance real-server\n  edit "{key}"\n    set ip {ip}\n  next\nend\n')
        return dict(ok=True, target=args["target"], platform="fortiadc", section=args["section"],
                    capture_complete=True, redaction=args["redaction"], next_offset=None, untrusted_device_output=body)


class Error:
    """A tool error of the Gateway: the JSON-RPC error object in the first text block of an isError result, the
    security data in the second."""

    def __init__(self, error):
        self.error = error


ONE_SHOT = ("fortiswitch", "kit-fortiswitch")
INSTANCE_COLLECT = ("adc", "switch-engine", "fortiswitch")
PLATFORM = {OLD: {"exos": "extreme_exos", "extreme_exos": "extreme_exos"},
            RC: {"exos": "exos", "extreme_exos": "exos"}}
# One task per OS (release plan 6.4): the roles of each group, required and optional.
GROUPS = {"fortios-60f": ("firewall", "fortiswitch"), "fortios-kit": ("kit-ha", "kit-fortiswitch"),
          "fortiadc": ("adc",), "switch-engine": ("switch-engine", "switch-engine-vm"),
          "fabric-engine": ("fabric-engine", "fabric-4220", "fabric-engine-vm", "fabric-engine-vm-b")}


def make_config(directory, group=None):
    token = Path(directory) / "token"
    token.write_text(TOKEN + "\n")
    devices = {role: {"target": target} for role, target in TARGETS.items()}
    devices["kit-ha"].update(extender_serials=SERIALS, route="vpn")
    devices["fortiswitch"] = {"serial": SW108, "audit": {"device": AUDIT_108E, "policy": AUDIT_POLICY}}
    devices["kit-fortiswitch"] = {"serial": SW224}
    for role, request in REQUESTS.items():
        device = TARGETS.get(role) or TARGETS["firewall" if role == "fortiswitch" else "kit-ha"]
        devices[role]["request"] = dict(request, device=device, request_id=role + "-0001", reason="Release acceptance",
                                        user_request="Acceptance object")
        if role in READBACK:
            devices[role]["readback"] = dict(READBACK[role])
    endpoint = lambda c: dict(image=f"registry.invalid/netops@sha256:{c * 64}", url="https://gw.invalid/mcp",
                              ca=str(Path(directory) / "ca.pem"), token_file=str(token), auditor_token_file=str(token),
                              routes={"vpn": {"url": "https://vpn.invalid/mcp"}},
                              compose={"project": "live-" + c, "directory": str(directory)})
    if group:
        devices = {role: device for role, device in devices.items() if role in GROUPS[group]}
    return {"candidate_commit": "c" * 40, "devices": devices, OLD: endpoint("a"), RC: endpoint("b")}


class Clock:
    def __init__(self):
        self.now = 0.0
        self.slept = []

    def __call__(self):
        return self.now

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.now += seconds


class Case(unittest.TestCase):
    def setUp(self):
        self.scenario = runpy.run_path(str(SCENARIO))
        self.tmp = private_home(self)
        self.config = make_config(self.tmp.name)
        self.fake = Fake(self.config)
        self.clock = Clock()

    def probe(self, image, version, role):
        return self.scenario["probe"](image, version, role, run=self.fake.docker)

    def prompt(self, question):
        return "approved" if "approved" in question else "undo"

    def run_scenario(self, **options):
        protocol = {}
        serial = self.scenario["Serial"](clock=self.clock, sleep=self.clock.sleep)
        options.setdefault("prompt", self.prompt)
        options.setdefault("collector", self.fake.collect)
        options.setdefault("prober", self.probe)
        with redirect_stdout(io.StringIO()):
            try:
                self.scenario["compare"](self.config, self.fake, protocol, serial=serial, **options)
            except ValueError as exc:
                return protocol, exc
        return protocol, None

    def admin_calls(self, role):
        target = TARGETS.get(role)
        return [c for c in self.fake.calls if c[1].startswith("admin_") and f'"device": "{target}"' in c[2]]


class Parity(Case):
    def test_extender_parameters_on_both_versions(self):
        self.config = make_config(self.tmp.name, "fortios-kit")
        self.fake = Fake(self.config)
        protocol, error = self.run_scenario(group="fortios-kit")
        self.assertIsNone(error, protocol)
        for version in (OLD, RC):
            calls = [json.loads(payload) for v, tool, payload in self.fake.calls if v == version and tool == "ssh_read"]
            for query, extra in (("extender_firmware", {}), ("extender_modem_status", {"modem": "1"})):
                self.assertEqual([a["parameters"] for a in calls if a["query"] == query],
                                 [dict(serial=serial, **extra) for serial in SERIALS], (version, query))

    def test_full_run_passes_and_names_the_declared_n1_difference(self):
        protocol, error = self.run_scenario()
        self.assertIsNone(error, protocol)
        doc = self.scenario["read_declaration"]()
        explained = {}
        for entry in protocol["declared_differences"]:
            explained[entry["step"]] = [(doc[s][int(i)]["operation"], doc[s][int(i)].get("point"))
                                        for s, i in (r.split("/") for r in entry["declarations"])]
        self.assertEqual(explained, {"switch-engine.identity": [("ssh_read", "platform")],
                                     "switch-engine.interface_errors": [("switch_read", "interface_errors")]})
        self.assertEqual(protocol["differences"], [])
        self.assertEqual(set(protocol["restoration"].values()), {"config_match"})
        self.assertEqual(set(protocol["restoration"]),
                         {"firewall", "adc", "switch-engine", "fabric-engine", "fortiswitch", "kit-fortiswitch"})
        steps = {(r["version"], r["step"]) for r in protocol["steps"]}
        self.assertTrue(all(r["status"] == "PASS" for r in protocol["steps"]))
        self.assertIn((OLD, "firewall.collect"), steps)
        self.assertIn((OLD, "fortiswitch.collect"), steps)
        self.assertIn((RC, "switch-engine.plan"), steps)
        self.assertNotIn((OLD, "firewall.apply"), steps)
        self.assertIn((OLD, "fabric-engine-vm.identity"), steps)
        record = next(r for r in protocol["steps"] if r["step"] == "fortiswitch.collect")
        self.assertEqual(len(record["port_role_rules"]), 6)
        self.assertNotIn("port_role_rules", next(r for r in protocol["steps"] if r["step"] == "firewall.collect"))
        self.assertEqual(next(r for r in protocol["steps"] if r["step"] == "switch-engine.plan")["exos_save_mode"],
                         "running-configuration-only")
        # 4220: only a plan, never a write
        self.assertEqual([c[1] for c in self.admin_calls("fabric-4220")], ["admin_preview"])

    def test_undeclared_difference_fails(self):
        def mutate(version, tool, args, data):
            if version == RC and args.get("query") == "dhcp_reservations":
                data["records"] = [{"interface": "lan", "ip": "192.0.2.21"}]
            return data
        self.fake.mutate = mutate
        protocol, error = self.run_scenario()
        self.assertEqual(str(error), "undeclared difference")
        self.assertEqual(protocol["differences"], ["firewall.dhcp_reservations"])
        self.assertFalse(any(c[1] == "admin_apply" for c in self.fake.calls))

    def test_differences_are_explained_only_by_the_release_declaration(self):
        source = self.scenario["read_declaration"]()
        source["behavior"] = [b for b in source["behavior"] if b.get("point") != "interface_errors"]
        path = Path(self.tmp.name) / "api-changes.json"
        path.write_text(json.dumps(source))
        protocol, error = self.run_scenario(declaration=path)
        self.assertEqual(str(error), "undeclared difference")
        self.assertEqual(protocol["differences"], ["switch-engine.interface_errors"])
        # The reader validates the declaration: an invalid file is not a source either.
        path.write_text(json.dumps(dict(source, extra=1)))
        with self.assertRaises(ValueError):
            self.scenario["read_declaration"](path)

    def test_volatile_values_of_captured_replies_are_normalized_and_the_rest_compared(self):
        # The replies of the full run differ between the versions only in volatile values: capture times and
        # source digests of the pinned tables, HA traffic counters, usage, uptime and update age.
        self.assertNotEqual(pinned("interface", OLD), pinned("interface", RC))
        self.assertNotEqual(text("ha"), later(text("ha")))
        normalized = self.scenario["normalized"]
        for table in PINNED:
            self.assertEqual(normalized(pinned(table, OLD)), normalized(pinned(table, RC)))
        ha = lambda body: normalized({"untrusted_device_output": body})
        self.assertEqual(ha(text("ha")), ha(later(text("ha"))))
        protocol, error = self.run_scenario()
        self.assertIsNone(error, protocol)
        self.assertEqual([d["step"] for d in protocol["declared_differences"]],
                         ["switch-engine.identity", "switch-engine.interface_errors"])
        # A link error counter is not volatile.
        self.assertNotEqual(ha(later(text("ha"))), ha(later(text("ha"), errors=1)))
        self.fake = Fake(self.config)
        self.fake.ha_errors = 1
        protocol, error = self.run_scenario()
        self.assertEqual(str(error), "undeclared difference")
        self.assertEqual(protocol["differences"], ["kit-ha.ha"])

    def test_changed_record_of_a_captured_table_is_an_undeclared_difference(self):
        def mutate(version, tool, args, data):
            if version == RC and tool == "switch_read" and args.get("table") == "interface" \
                    and args["target"] == TARGETS["fabric-engine"]:
                data["records"][1]["description"] = "uplink"
            return data
        self.fake.mutate = mutate
        protocol, error = self.run_scenario()
        self.assertEqual(str(error), "undeclared difference")
        self.assertEqual(protocol["differences"], ["fabric-engine.interfaces"])

    def test_text_that_contradicts_structured_content_fails(self):
        gateway = self.fake

        def factory(version, endpoint):
            inner = gateway(version, endpoint)

            def call(tool, args):
                result = inner(tool, args)
                if version == RC and tool == "audit_collect":
                    result["content"][0]["text"] = json.dumps(dict(result["structuredContent"], run_id=99))
                return result
            call.result = inner.result
            return call
        protocol = {}
        serial = self.scenario["Serial"](clock=self.clock, sleep=self.clock.sleep)
        with self.assertRaisesRegex(ValueError, "contradicts"):
            self.scenario["compare"](self.config, factory, protocol, serial=serial, prompt=self.prompt,
                                     collector=gateway.collect, prober=self.probe)

    def unproven_on(self, *versions):
        def mutate(version, tool, args, data):
            if version in versions and tool == "auditor collect" and args["device"] == AUDIT_108E:
                # The Auditor reports an unproven port role as not_evaluated (rules.coverage).
                rule = "fortiswitch.l2.storm-control-off"
                rules = dict(data["coverage"]["rule_outcomes"], **{rule: "not_evaluated"})
                data.update(evaluation_complete=False, coverage=coverage(rules, [rule]))
                data["rule_status"][rule].update(status="not-evaluated", reason="port-role-unproven")
            return data
        self.fake.mutate = mutate

    def port_role_declaration(self):
        """The release declaration plus one entry explaining the port-role outcomes of the 108E collect."""
        source = self.scenario["read_declaration"]()
        source["behavior"].append(dict(
            operation="auditor_collect", aspect="audit", point="port_role_rules", families=["fortiswitch"],
            before={"fortiswitch.l2.storm-control-off": "not_evaluated"},
            after={"fortiswitch.l2.storm-control-off": "pass"},
            reason="Test declaration: the 108E port-role rule is evaluated."))
        path = Path(self.tmp.name) / "api-changes-port-role.json"
        path.write_text(json.dumps(source))
        return path

    def test_unproven_port_role_rule_fails_on_the_candidate(self):
        self.unproven_on(RC)
        protocol, error = self.run_scenario()
        self.assertEqual(str(error), "port-role rule unproven")
        failed = [(r["version"], r["step"]) for r in protocol["steps"] if r["status"] == "FAIL"]
        self.assertEqual(failed, [(RC, "fortiswitch.collect")])
        self.assertFalse(any(c[1] == "admin_apply" for c in self.fake.calls))

    def test_unproven_port_role_rule_fails_on_the_candidate_also_when_1024_left_it_unproven(self):
        self.unproven_on(OLD, RC)
        protocol, error = self.run_scenario(declaration=self.port_role_declaration())
        self.assertEqual(str(error), "port-role rule unproven")
        failed = [(r["version"], r["step"]) for r in protocol["steps"] if r["status"] == "FAIL"]
        self.assertEqual(failed, [(RC, "fortiswitch.collect")])

    def test_1024_unproven_is_only_recorded_and_the_declared_proof_on_1025_passes(self):
        self.unproven_on(OLD)
        protocol, error = self.run_scenario(declaration=self.port_role_declaration())
        self.assertIsNone(error, protocol)
        old, new = (next(r for r in protocol["steps"] if r["step"] == "fortiswitch.collect" and r["version"] == v)
                    for v in (OLD, RC))
        self.assertEqual(old["status"], "PASS")
        self.assertEqual(old["port_role_rules"]["fortiswitch.l2.storm-control-off"], "not_evaluated")
        self.assertEqual(set(new["port_role_rules"].values()), {"pass"})
        entry = next(d for d in protocol["declared_differences"] if d["step"] == "fortiswitch.collect")
        doc = json.loads(self.port_role_declaration().read_text())
        self.assertEqual([doc["behavior"][int(r.split("/")[1])]["operation"] for r in entry["declarations"]],
                         ["auditor_collect"])
        self.assertEqual(protocol["differences"], [])

    def test_1024_unproven_without_a_declaration_is_an_undeclared_difference(self):
        self.unproven_on(OLD)
        protocol, error = self.run_scenario()
        self.assertEqual(str(error), "undeclared difference")
        self.assertEqual(protocol["differences"], ["fortiswitch.collect"])
        failed = [(r["version"], r["step"]) for r in protocol["steps"] if r["status"] == "FAIL"]
        self.assertEqual(failed, [(RC, "fortiswitch.collect")])


class FortiADCWarning(Case):
    def old_warning(self):
        # Recorded with 1.0.24 (2da7c92fb), firmware_result and observe_cli on text("adc").
        return json.loads(Path(__file__).with_name("fortiadc-warning-1.0.24.json").read_text())["warnings"]

    def compare_warning(self, build=None, changed=False):
        self.config = make_config(self.tmp.name, "fortiadc")
        self.fake = Fake(self.config)

        def mutate(version, tool, args, data):
            if tool == "ssh_read" and version == OLD:
                data["warnings"] = self.old_warning()
                if build:
                    data["warnings"][0]["device_version"] = build
                if changed:
                    data["untrusted_device_output"] += "additional line"
            return data

        self.fake.mutate = mutate
        return self.run_scenario(group="fortiadc")

    def test_only_the_declared_build_loses_its_connection_warning(self):
        protocol, error = self.compare_warning()
        self.assertIsNone(error, protocol)
        self.assertEqual([d["step"] for d in protocol["declared_differences"]], ["adc.identity", "adc.interfaces"])

    def test_explicit_operation_does_not_inherit_the_firmware_exception(self):
        scenario = self.scenario["Scenario"](self.config, self.fake, {},
                                             serial=self.scenario["Serial"](clock=self.clock, sleep=self.clock.sleep))
        scenario.preflight()
        args = dict(target=TARGETS["adc"], platform="fortiadc", query="system_status")
        scenario.version = OLD
        scenario.gateways = {"default": self.fake(OLD, self.config[OLD])}
        self.fake.mutate = lambda version, tool, args, data: dict(data, warnings=self.old_warning())
        scenario.read("adc", "identity", "ssh_read", args, operation="other")
        scenario.version = RC
        scenario.gateways = {"default": self.fake(RC, self.config[RC])}
        self.fake.mutate = lambda version, tool, args, data: data
        with self.assertRaisesRegex(ValueError, "undeclared difference"):
            scenario.read("adc", "identity", "ssh_read", args, operation="other")

    def test_other_build_or_changed_read_is_not_explained(self):
        for options in (dict(build="7.6.8 build0700"), dict(changed=True)):
            with self.subTest(options=options):
                protocol, error = self.compare_warning(**options)
                self.assertEqual(str(error), "undeclared difference")
                self.assertEqual(protocol["differences"], ["adc.identity"])


class SwitchEngineName(Case):
    """1.0.24 reports Switch Engine targets as extreme_exos, 1.0.25 as exos (api-changes ssh_read/platform)."""

    def test_identity_of_the_x440_differs_only_by_the_declared_platform_name(self):
        protocol, error = self.run_scenario()
        self.assertIsNone(error, protocol)
        old, new = (next(c for c in self.fake.calls if c[0] == v and c[1] == "ssh_read"
                         and TARGETS["switch-engine"] in c[2]) for v in (OLD, RC))
        # The scenario sends the canonical ID to both versions; 1.0.24 accepts exos as its own OS name.
        self.assertIn('"platform": "exos"', old[2])
        self.assertIn('"platform": "exos"', new[2])
        doc = self.scenario["read_declaration"]()
        (index,) = [i for i, b in enumerate(doc["behavior"])
                    if (b["operation"], b.get("point"), b.get("families")) == ("ssh_read", "platform", ["exos"])]
        self.assertIn({"step": "switch-engine.identity", "declarations": [f"behavior/{index}"]},
                      protocol["declared_differences"])

    def test_the_rename_does_not_explain_another_difference_of_the_same_read(self):
        def mutate(version, tool, args, data):
            if version == RC and args.get("query") == "version" and args["target"] == TARGETS["switch-engine"]:
                data["untrusted_device_output"] = data["untrusted_device_output"].replace("by release-manager",
                                                                                          "by other-manager")
            return data
        self.fake.mutate = mutate
        protocol, error = self.run_scenario()
        self.assertEqual(str(error), "undeclared difference")
        self.assertEqual(protocol["differences"], ["switch-engine.identity"])

    def test_a_platform_value_outside_the_declaration_is_not_explained(self):
        def mutate(version, tool, args, data):
            if version == RC and tool == "ssh_read" and args["target"] == TARGETS["switch-engine"]:
                data["platform"] = "switch_engine"
            return data
        self.fake.mutate = mutate
        protocol, error = self.run_scenario()
        self.assertEqual(str(error), "undeclared difference")
        self.assertEqual(protocol["differences"], ["switch-engine.identity"])

    def test_the_old_name_added_by_the_candidate_is_not_explained_by_the_rename(self):
        def mutate(version, tool, args, data):
            if version == RC and tool == "ssh_read" and args["target"] == TARGETS["switch-engine"]:
                data["normalized"] = {"profile": "extreme_exos"}
            return data
        self.fake.mutate = mutate
        protocol, error = self.run_scenario()
        self.assertEqual(str(error), "undeclared difference")
        self.assertEqual(protocol["differences"], ["switch-engine.identity"])

    def test_the_rename_removes_only_the_old_name_from_the_old_reply_and_the_new_name_from_the_new_reply(self):
        renamed = self.scenario["renamed"]
        item = {"before": {"result_platform": "extreme_exos"}, "after": {"result_platform": "exos"}}
        old = {"platform": "extreme_exos"}
        self.assertIs(renamed(item, old, {"platform": "exos", "normalized": {"profile": "extreme_exos"}}), False)
        self.assertIs(renamed(item, old, {"platform": "exos", "normalized": {"profile": "exos"}}), True)
        self.assertIs(renamed(item, {"platform": "extreme_exos", "normalized": {"profile": "extreme_exos"}},
                              {"platform": "exos", "normalized": {"profile": "exos"}}), True)
        self.assertIs(renamed(item, {"platform": "extreme_exos", "normalized": {"profile": "exos"}},
                              {"platform": "exos"}), False)


class Groups(Case):
    """One live task per OS: each run reads and changes only the devices of its group."""

    def test_each_group_runs_alone_with_its_own_devices(self):
        targets = {}
        for group, roles in GROUPS.items():
            self.config = make_config(self.tmp.name, group)
            self.fake = Fake(self.config)
            protocol, error = self.run_scenario(group=group)
            self.assertIsNone(error, (group, protocol))
            self.assertEqual(protocol["group"], group)
            stepped = {r["step"].partition(".")[0] for r in protocol["steps"]}
            self.assertLessEqual(stepped, set(roles), group)
            self.assertEqual({v for v, *_ in self.fake.calls}, {OLD, RC}, group)
            # Gateway targets; the instance collection of the 108E names its Auditor device (checked below).
            touched = {json.loads(c[2]).get("target") or json.loads(c[2]).get("device")
                       for c in self.fake.calls if "change_id" not in c[2] and json.loads(c[2]).get("device") != AUDIT_108E}
            if group == "fortios-60f":
                self.assertIn(("auditor collect", AUDIT_108E),
                              {(c[1], json.loads(c[2]).get("device")) for c in self.fake.calls})
            touched |= {t for c in self.fake.calls for t in json.loads(c[2]).get("targets", [])}
            targets[group] = touched - {None}
            self.assertTrue(all(r["status"] == "PASS" for r in protocol["steps"]), group)
            self.assertEqual(set(protocol["restoration"].values()) or {"config_match"}, {"config_match"}, group)
        # The groups together read every configured target, and no two groups share one.
        self.assertEqual(set().union(*targets.values()), set(TARGETS.values()))
        self.assertEqual(sum(map(len, targets.values())), len(TARGETS))
        self.assertEqual({r for r in self.scenario["GROUPS"]}, set(GROUPS))
        for group, roles in GROUPS.items():
            self.assertEqual(tuple(self.scenario["GROUPS"][group]), roles)

    def test_a_device_outside_the_group_is_refused_before_any_call(self):
        self.config = make_config(self.tmp.name, "fortiadc")
        self.config["devices"]["switch-engine"] = make_config(self.tmp.name)["devices"]["switch-engine"]
        self.fake = Fake(self.config)
        protocol, error = self.run_scenario(group="fortiadc")
        self.assertEqual(str(error), "device outside group switch-engine")
        self.assertEqual(self.fake.calls, [])

    def test_a_group_still_requires_its_own_devices(self):
        self.config = make_config(self.tmp.name, "fabric-engine")
        del self.config["devices"]["fabric-4220"]
        self.fake = Fake(self.config)
        protocol, error = self.run_scenario(group="fabric-engine")
        self.assertEqual(str(error), "required device missing")
        self.assertEqual(protocol["missing"], ["fabric-4220"])
        self.assertEqual(self.fake.calls, [])

    def test_unknown_group_is_refused(self):
        protocol, error = self.run_scenario(group="x670")
        self.assertEqual(str(error), "unknown group")
        self.assertEqual(self.fake.calls, [])

    def test_without_a_group_every_required_device_is_needed(self):
        self.config = make_config(self.tmp.name, "fortiadc")
        self.fake = Fake(self.config)
        protocol, error = self.run_scenario()
        self.assertEqual(str(error), "required device missing")
        self.assertNotIn("adc", protocol["missing"])


class Enrollment(Case):
    """1.0.25 refuses Admin plans until the device is enrolled again (changed exos-* fingerprints, import)."""

    def test_refused_plan_records_the_reason_code_and_writes_nothing(self):
        self.config = make_config(self.tmp.name, "switch-engine")
        self.fake = Fake(self.config)
        self.fake.refuse["switch-engine"] = RC
        protocol, error = self.run_scenario(group="switch-engine")
        self.assertEqual(str(error), "admin refused")
        failed = [r for r in protocol["steps"] if r["status"] == "FAIL"]
        self.assertEqual([(r["version"], r["step"], r.get("reason_codes")) for r in failed],
                         [(RC, "switch-engine.plan", ["enrollment_required"])])
        self.assertFalse(any(c[1] == "admin_apply" for c in self.fake.calls))
        hints = self.scenario["operator_hints"](protocol)
        self.assertTrue(any("admin enroll" in h for h in hints), hints)
        # Reason codes are fixed labels; free text never enters the protocol.
        self.assertNotIn("self-test", json.dumps(protocol))

    def test_unverified_restoration_asks_for_the_admin_journal(self):
        hints = self.scenario["operator_hints"]({"steps": [], "restoration": {"adc": "unverified"}})
        self.assertTrue(any("journal" in h for h in hints), hints)
        self.assertEqual(self.scenario["operator_hints"]({"steps": [], "restoration": {"adc": "config_match"}}), [])


class InstanceCollection(Case):
    """FortiADC and Switch Engine have no delegated audit_collect: the Auditor collects in the running instance."""

    def test_adc_and_switch_engine_collect_in_the_instance_and_compare_the_receipt(self):
        protocol, error = self.run_scenario()
        self.assertIsNone(error, protocol)
        collected = [(v, json.loads(a)["device"]) for v, t, a in self.fake.calls if t == "auditor collect"]
        self.assertEqual(collected, [(OLD, AUDIT_108E), (OLD, TARGETS["adc"]), (OLD, TARGETS["switch-engine"]),
                                     (RC, AUDIT_108E), (RC, TARGETS["adc"]), (RC, TARGETS["switch-engine"])])
        delegated = {json.loads(a)["device"] for v, t, a in self.fake.calls if t == "audit_collect"}
        self.assertEqual(delegated, {TARGETS[r] for r in ("firewall", "kit-ha", "fabric-engine")})
        for role in INSTANCE_COLLECT:
            records = [r for r in protocol["steps"] if r["step"] == role + ".collect"]
            self.assertEqual([r["status"] for r in records], ["PASS", "PASS"])
            self.assertEqual(records[0]["sha256"], records[1]["sha256"])
        # The changed exos catalogue digest in rules_version is outside the compared receipt.
        self.assertNotIn("switch-engine.collect", [d["step"] for d in protocol["declared_differences"]])

    def test_a_different_coverage_is_an_undeclared_difference(self):
        def mutate(version, tool, args, data):
            if version == RC and tool == "auditor collect" and args["device"] == TARGETS["adc"]:
                rule = next(iter(data["coverage"]["rule_outcomes"]))
                data["coverage"] = coverage({rule: "fail"})
            return data
        self.fake.mutate = mutate
        protocol, error = self.run_scenario()
        self.assertEqual(str(error), "undeclared difference")
        self.assertEqual(protocol["differences"], ["adc.collect"])

    def test_a_report_of_another_device_fails(self):
        def mutate(version, tool, args, data):
            if tool == "auditor collect" and args["device"] == TARGETS["switch-engine"]:
                data["device"] = "other"
            return data
        self.fake.mutate = mutate
        protocol, error = self.run_scenario()
        self.assertEqual(str(error), "collect")

    def test_compose_instance_of_each_version_is_required_for_these_groups(self):
        del self.config[RC]["compose"]
        protocol, error = self.run_scenario()
        self.assertEqual(str(error), "compose instance " + RC)
        self.assertEqual(self.fake.calls, [])
        # A group without instance collection does not need it; fortios-60f collects the 108E in the instance.
        self.config = make_config(self.tmp.name, "fortios-kit")
        del self.config[RC]["compose"]
        self.fake = Fake(self.config)
        protocol, error = self.run_scenario(group="fortios-kit")
        self.assertIsNone(error, protocol)
        self.config = make_config(self.tmp.name, "fortios-60f")
        del self.config[RC]["compose"]
        self.fake = Fake(self.config)
        protocol, error = self.run_scenario(group="fortios-60f")
        self.assertEqual(str(error), "compose instance " + RC)

    def test_default_collector_runs_the_auditor_cli_in_the_compose_instance(self):
        seen = []

        def run(argv, **options):
            seen.append((argv, options))
            report = dict(device="adc.example.net", evaluation_complete=True,
                          coverage=dict(complete=True, actionable_gaps=[]))
            return subprocess.CompletedProcess(argv, 0, json.dumps(report))
        endpoint = self.config[RC]
        report = self.scenario["instance_collect"](RC, endpoint, "adc.example.net", run=run)
        self.assertEqual(report["device"], "adc.example.net")
        ((argv, options),) = seen
        self.assertEqual(argv, ["docker", "compose", "-p", "live-b", "exec", "-T", "netops", "netops", "auditor",
                                "collect", "--device", "adc.example.net", "--json"])
        self.assertEqual(options["cwd"], endpoint["compose"]["directory"])
        seen.clear()
        self.scenario["instance_collect"](RC, endpoint, "adc.example.net", policy=AUDIT_POLICY, run=run)
        self.assertEqual(seen[0][0][-5:], ["--device", "adc.example.net", "--policy", AUDIT_POLICY, "--json"])
        for code, stdout in ((2, json.dumps(report)), (0, "not json"), (0, "[]"), (0, "{}"),
                             (0, '{"coverage": []}'), (0, '{"coverage": {}}'),
                             (3, '{"coverage": {"actionable_gaps": "unknown"}}')):
            failing = lambda argv, **o: subprocess.CompletedProcess(argv, code, stdout)
            with self.subTest(code=code, stdout=stdout), self.assertRaisesRegex(ValueError, "auditor collect"):
                self.scenario["instance_collect"](RC, endpoint, "adc.example.net", run=failing)

    def test_collection_exit_status_tracks_only_actionable_gaps(self):
        gap = dict(rule_id="fortiadc.tls.factory-certificate", reason="factory-provenance-unproven")
        for actionable, inherent in (([], []), ([], [gap]), ([dict(gap, reason="permission-denied")], [])):
            report = dict(coverage=dict(actionable_gaps=actionable, inherent_gaps=inherent),
                          findings=[dict(rule_id="fortiadc.tls.legacy-versions")])
            for rc in (0, 3):
                def collect():
                    return self.scenario["instance_collect"](
                        RC, self.config[RC], "adc.example.net",
                        run=lambda argv, **kw: subprocess.CompletedProcess(argv, rc, json.dumps(report)))
                with self.subTest(rc=rc, actionable=len(actionable), inherent=len(inherent)):
                    if rc == (3 if actionable else 0):
                        self.assertEqual(collect(), report)
                    else:
                        with self.assertRaisesRegex(ValueError, "auditor collect"):
                            collect()

    def test_compose_names_are_masked_in_the_report(self):
        values = self.scenario["private_values"](self.config)
        self.assertIn("live-a", values)
        self.assertIn(self.config[OLD]["compose"]["directory"], values)


class Restoration(Case):
    def test_configuration_that_differs_after_undo_fails(self):
        self.fake.after_undo["adc"] = True  # the named object is still there after the undo
        protocol, error = self.run_scenario()
        self.assertEqual(str(error), "configuration after undo differs")
        self.assertEqual(protocol["restoration"]["adc"], "mismatch")
        self.assertTrue(self.fake.change.get("undone:adc"))
        failed = [r["step"] for r in protocol["steps"] if r["status"] == "FAIL"]
        self.assertEqual(failed, ["adc.after"])

    def test_unconfirmed_undo_leaves_restoration_unverified(self):
        applied = {}

        def mutate(version, tool, args, data):
            if tool == "admin_apply" and args["device"] == TARGETS["switch-engine"]:
                applied["change"] = data["change_id"]
            if tool == "admin_undo" and args["change_id"] == applied.get("change"):
                return dict(data, result="unknown")
            return data
        self.fake.mutate = mutate
        protocol, error = self.run_scenario()
        self.assertEqual(str(error), "apply")
        self.assertEqual(protocol["restoration"]["switch-engine"], "unverified")

    def test_port_state_after_the_bounce_must_match(self):
        calls = {"n": 0}

        def mutate(version, tool, args, data):
            if version == RC and tool == "switch_read" and args.get("managed_switch") == SW108:
                calls["n"] += 1
                if calls["n"] >= 3:  # every read after the bounce
                    data["records"] = [dict(row, admin_status="down") if row["name"] == "port2" else row
                                       for row in data["records"]]
            return data
        self.fake.mutate = mutate
        protocol, error = self.run_scenario()
        self.assertEqual(str(error), "port state after the action differs")
        self.assertEqual(protocol["restoration"]["fortiswitch"], "mismatch")


class OneShotPort(Case):
    """devices.<role>.port of the private input: the 224E PoE cycle on port11 instead of the default port3."""

    def use_port(self, role, port):
        device = self.config["devices"][role]
        device["port"] = port
        device["request"]["key"] = device["serial"] + ":" + port

    def port_reads(self, serial):
        return [c for c in self.fake.calls if c[1] == "switch_read" and json.loads(c[2]).get("managed_switch") == serial]

    def test_configured_port_is_the_request_key_and_the_read_row(self):
        self.use_port("kit-fortiswitch", "port11")
        self.assertEqual(port_state("port11")["oper_status"], "down")  # captured: line protocol is down
        rows, cycles = [], []

        def mutate(version, tool, args, data):
            if tool == "admin_apply" and args["table"] == "poe-cycle":
                cycles.append(self.clock())
            if tool == "switch_read" and args.get("managed_switch") == SW224:
                rows.append((version, self.clock()))
                if len(rows) >= 4:  # after the cycle only port11 differs; a read of port3 would pass
                    data["records"] = [dict(row, oper_status="up") if row["name"] == "port11" else row
                                       for row in data["records"]]
            return data
        self.fake.mutate = mutate
        protocol, error = self.run_scenario()
        self.assertEqual(str(error), "port state after the action differs")
        self.assertEqual(protocol["restoration"]["kit-fortiswitch"], "mismatch")
        self.assertEqual([v for v, _ in rows[:3]], [OLD, RC, RC])
        self.assertEqual(len(cycles), 1)
        # Serial also spaces the first read two seconds after apply.
        self.assertEqual([t - cycles[0] for _, t in rows[3:]], list(range(2, 301, 10)))
        self.assertEqual(self.fake.requests["kit-fortiswitch"]["key"], SW224 + ":port11")

    def test_configured_port_passes_and_the_admin_request_names_it(self):
        self.use_port("kit-fortiswitch", "port11")
        protocol, error = self.run_scenario()
        self.assertIsNone(error)
        self.assertEqual(protocol["restoration"]["kit-fortiswitch"], "config_match")
        previews = [json.loads(c[2]) for c in self.fake.calls if c[1] == "admin_preview"
                    and json.loads(c[2]).get("table") == "poe-cycle"]
        self.assertEqual([p["key"] for p in previews], [SW224 + ":port11"])
        self.assertEqual(len(self.port_reads(SW224)), 4)

    def test_configured_port_that_the_switch_does_not_report_fails_the_read(self):
        self.use_port("fortiswitch", "port11")  # the 108E has port1-port10
        protocol, error = self.run_scenario()
        self.assertEqual(str(error), "port row")
        self.assertEqual([r["step"] for r in protocol["steps"] if r["status"] == "FAIL"], ["fortiswitch.fortilink"])

    def test_request_key_of_another_port_is_refused_before_any_call(self):
        self.config["devices"]["kit-fortiswitch"]["port"] = "port11"  # the request still names port3
        protocol, error = self.run_scenario()
        self.assertEqual(str(error), "action port")
        self.assertEqual(self.fake.calls, [])
        self.config["devices"]["kit-fortiswitch"]["port"] = "port3; reboot"
        self.config["devices"]["kit-fortiswitch"]["request"]["key"] = SW224 + ":port3; reboot"
        protocol, error = self.run_scenario()
        self.assertEqual(str(error), "action port")
        self.assertEqual(self.fake.calls, [])

    def test_protected_port_is_refused_before_any_call(self):
        self.scenario["PROTECTED_PORTS"]["kit-fortiswitch"] = ("port11",)
        self.use_port("kit-fortiswitch", "port11")
        protocol, error = self.run_scenario()
        self.assertIsInstance(error, self.scenario["Refused"])
        self.assertEqual(str(error), "protected port on kit-fortiswitch")
        self.assertEqual(self.fake.calls, [])

    def test_default_ports_are_unchanged(self):
        self.assertEqual(self.scenario["ONE_SHOT"], {"fortiswitch": ("port-bounce", "port2"),
                                                     "kit-fortiswitch": ("poe-cycle", "port3")})
        self.assertNotIn("port", self.config["devices"]["fortiswitch"])
        protocol, error = self.run_scenario()
        self.assertIsNone(error)
        keys = sorted(json.loads(c[2])["key"] for c in self.fake.calls if c[1] == "admin_preview"
                      and json.loads(c[2]).get("table") in ("port-bounce", "poe-cycle"))
        self.assertEqual(keys, sorted([SW108 + ":port2", SW224 + ":port3"]))

    def test_default_port_of_the_108e_is_still_port2(self):
        bounce = {}

        def mutate(version, tool, args, data):
            if version == RC and tool == "switch_read" and args.get("managed_switch") == SW108:
                bounce["n"] = bounce.get("n", 0) + 1
                if bounce["n"] == 2:  # a change of port3 on the 108E is outside the default port2
                    data["records"] = [dict(row, admin_status="down") if row["name"] == "port3" else row
                                       for row in data["records"]]
            return data
        self.fake.mutate = mutate
        protocol, error = self.run_scenario()
        self.assertIsNone(error)
        self.assertEqual(protocol["restoration"]["fortiswitch"], "config_match")
        self.assertEqual(bounce["n"], 3)


class Refusals(Case):
    def test_4220_plan_on_protected_ports_is_refused_before_any_call(self):
        refused = self.scenario["Refused"]
        for key, changes in (("1/11", {}), ("3993", {"ports": "1/10-1/12"}), ("3993", {"untagged": "1/9,1/12"})):
            self.fake.calls.clear()
            self.config["devices"]["fabric-4220"]["request"].update(key=key, changes=changes)
            protocol, error = self.run_scenario()
            self.assertIsInstance(error, refused, key)
            self.assertEqual(self.fake.calls, [])
        guard = self.scenario["guard"]
        with self.assertRaises(refused):
            guard("fabric-4220", "admin_apply", {"key": "3992"})
        guard("fabric-4220", "admin_preview", {"key": "1/13", "changes": {"ports": "1/1-1/10"}})
        guard("fabric-engine", "admin_apply", {"key": "1/11"})

    def test_4220_plan_naming_a_protected_port_is_refused(self):
        def mutate(version, tool, args, data):
            if tool == "admin_preview" and args["device"] == TARGETS["fabric-4220"]:
                data["commands"] = ["vlan members add 3992 1/12"]
            return data
        self.fake.mutate = mutate
        protocol, error = self.run_scenario()
        self.assertIsInstance(error, self.scenario["Refused"])
        self.assertEqual([c[1] for c in self.admin_calls("fabric-4220")], ["admin_preview"])

    def test_adc_identity_requires_the_exact_scenario_build(self):
        check = self.scenario["check_identity"]
        banner = text("adc")
        check("adc", banner)
        for other in ("v7.6.7,build0676", "v7.6.8,build0700", "v7.6.9,build0711", "v7.6.8,build07110"):
            with self.subTest(other=other), self.assertRaisesRegex(ValueError, "^identity$"):
                check("adc", banner.replace("v7.6.8,build0711", other))

    def test_switched_off_devices_are_refused(self):
        refused = self.scenario["Refused"]
        for role, device in (("x670g2", {"target": "x670"}),
                             ("fabric-engine-vm", {"target": "edge-7720.example.net"})):
            config = make_config(self.tmp.name)
            config["devices"][role] = device
            self.config = config
            self.fake = Fake(config)
            protocol, error = self.run_scenario()
            self.assertIsInstance(error, refused, role)
            self.assertEqual(self.fake.calls, [])
        with self.assertRaises(refused):
            self.scenario["check_identity"]("fabric-4220", "SysDescr     : 7720-32C-FabricEngine (9.3.3.0)")

    def test_missing_required_device_fails(self):
        del self.config["devices"]["adc"]
        protocol, error = self.run_scenario()
        self.assertEqual(str(error), "required device missing")
        self.assertEqual(protocol["missing"], ["adc"])
        self.assertEqual(self.fake.calls, [])

    def test_required_device_without_result_fails(self):
        protocol, error = self.run_scenario()
        self.assertIsNone(error)
        # The same protocol without any 1.0.25 result of the 4220
        protocol["steps"] = [r for r in protocol["steps"]
                             if not (r["version"] == RC and r["step"].startswith("fabric-4220."))]
        holder = type("Holder", (), {"protocol": protocol})()
        with self.assertRaisesRegex(ValueError, "required device without result"):
            self.scenario["Scenario"].complete(holder)
        self.assertEqual(protocol["missing"], ["fabric-4220"])

    def test_isolated_vlan_on_5320(self):
        self.config["devices"]["fabric-engine"]["request"]["changes"] = {"name": "x", "ports": "1/5"}
        protocol, error = self.run_scenario()
        self.assertEqual(str(error), "isolated VLAN")
        self.assertEqual(self.admin_calls("fabric-engine"), [])


class Connections(Case):
    def test_calls_are_serial_and_spaced_per_device(self):
        protocol, error = self.run_scenario()
        self.assertIsNone(error)
        serial = self.scenario["Serial"](clock=self.clock, sleep=self.clock.sleep)
        self.clock.slept.clear()
        serial("fabric-engine", lambda tool, args: {}, "ssh_read", {})
        serial("fabric-engine", lambda tool, args: {}, "ssh_read", {})
        self.assertEqual(self.clock.slept, [2.0])
        self.assertLessEqual(serial.peak["fabric-engine"], self.scenario["LIMITS"]["fabric-engine"]["sessions"])

        def nested(tool, args):
            return serial("fabric-4220", lambda *a: {}, "ssh_read", {})
        with self.assertRaisesRegex(ValueError, "parallel"):
            serial("firewall", nested, "ssh_read", {})

    def test_parallel_run_is_refused(self):
        self.config["serial"] = False
        protocol, error = self.run_scenario()
        self.assertEqual(str(error), "serial run only")


class Report(Case):
    def test_report_is_masked_outside_the_tree_and_checked_separately(self):
        protocol, error = self.run_scenario()
        self.assertIsNone(error)
        protocol["status"] = "PASS"
        protocol["note"] = "target " + TARGETS["firewall"] + " via " + self.config[RC]["url"]
        path, digest = self.scenario["write_report"](Path(self.tmp.name) / "out", protocol, self.config)
        self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest)
        self.assertEqual(self.scenario["check_masking"](path, self.config), [])
        self.assertNotIn(TARGETS["firewall"], path.read_text())
        with self.assertRaisesRegex(ValueError, "candidate tree"):
            self.scenario["write_report"](ROOT / "release" / "report-out", protocol, self.config)

    def test_main_runs_one_group(self):
        self.config = make_config(self.tmp.name, "fortiadc")
        rc, err, calls = self.run_main(Path(self.tmp.name) / "run-adc", "--group", "fortiadc")
        self.assertEqual((rc, calls), (1, [OLD]))
        report = json.loads((Path(self.tmp.name) / "run-adc" / "protocol.json").read_text())
        self.assertEqual((report["status"], report["group"]), ("FAIL", "fortiadc"))

    def run_main(self, output, *extra):
        """main run with a recording stand-in for device_read (no network); returns rc, stderr and calls."""
        import sys
        import types
        config_path = Path(self.tmp.name) / "config.json"
        config_path.write_text(json.dumps(self.config))
        calls = []

        def gateway(version, endpoint):
            calls.append(version)
            raise ConnectionError("no gateway in this test")
        module = types.ModuleType("device_read")
        module.LiveGateway = gateway
        saved = sys.modules.get("device_read")
        sys.modules["device_read"] = module
        try:
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as err:
                try:
                    rc = self.scenario["main"](["run", "--config", str(config_path), "--output", str(output),
                                                *extra])
                except SystemExit as exc:
                    rc = exc.code
        finally:
            if saved is None:
                del sys.modules["device_read"]
            else:
                sys.modules["device_read"] = saved
        return rc, err.getvalue(), calls

    def test_output_directory_is_checked_before_any_gateway_call(self):
        existing = Path(self.tmp.name) / "previous-run"
        existing.mkdir()
        for output, reason in ((existing, "exists"), (Path(self.tmp.name) / "missing" / "run", "parent"),
                               (ROOT / "release" / "report-out", "candidate tree")):
            rc, err, calls = self.run_main(output)
            self.assertEqual(rc, 2, output)
            self.assertIn(reason, err)
            self.assertEqual(calls, [], output)
        self.assertFalse((ROOT / "release" / "report-out").exists())
        self.assertEqual(list(existing.iterdir()), [])
        # A new directory with an existing parent is accepted: the run starts and its report is written.
        rc, err, calls = self.run_main(Path(self.tmp.name) / "run")
        self.assertEqual((rc, calls), (1, [OLD]))
        report = json.loads((Path(self.tmp.name) / "run" / "protocol.json").read_text())
        self.assertEqual(report["status"], "FAIL")

    def test_unmasked_secret_in_report_fails_the_check(self):
        cases = {"private value": {"token": TOKEN}, "secret pattern": {"line": "set password fixture"},
                 "serial number": {"unit": "FGTEXAMPLE0000001"}, "address": {"host": "198.51.100.7"}}
        config_path = Path(self.tmp.name) / "config.json"
        config_path.write_text(json.dumps(self.config))
        for problem, leak in cases.items():
            path = Path(self.tmp.name) / (problem.replace(" ", "-") + ".json")
            path.write_text(json.dumps({"status": "PASS", **leak}))
            self.assertIn(problem, self.scenario["check_masking"](path, self.config))
            with redirect_stdout(io.StringIO()) as out:
                rc = self.scenario["main"](["check-report", "--config", str(config_path), "--report", str(path)])
            self.assertEqual(rc, 1)
            self.assertIn("masking FAIL", out.getvalue())
            self.assertNotIn(TOKEN, out.getvalue())


class FortiADCReadback(Case):
    """Bod 1: the named object load-balance real-server <key>; absence only from object-not-found."""

    def adc_reads(self):
        return [json.loads(c[2]) for c in self.fake.calls if c[1] == "config_read"
                and json.loads(c[2])["target"] == TARGETS["adc"]]

    def test_named_object_is_read_and_absence_is_object_not_found(self):
        self.config = make_config(self.tmp.name, "fortiadc")
        self.fake = Fake(self.config)
        protocol, error = self.run_scenario(group="fortiadc")
        self.assertIsNone(error, protocol)
        self.assertEqual(protocol["restoration"], {"adc": "config_match"})
        sections = [read["section"] for read in self.adc_reads()]
        self.assertEqual(sections, ["load-balance real-server accept-rs"] * 3)
        steps = [(r["step"], r["status"]) for r in protocol["steps"] if r["version"] == RC and "adc." in r["step"]]
        self.assertIn(("adc.readback", "PASS"), steps)
        before, after = (next(r for r in protocol["steps"] if r["step"] == name) for name in ("adc.before", "adc.after"))
        self.assertEqual(before["sha256"], after["sha256"])

    def failing_read(self, call, error):
        """The n-th FortiADC config_read (1 before, 2 readback, 3 after) answers error instead."""
        count = {"n": 0}

        def mutate(version, tool, args, data):
            if tool == "config_read" and args["target"] == TARGETS["adc"]:
                count["n"] += 1
                if count["n"] == call:
                    return Error(error)
            return data
        self.config = make_config(self.tmp.name, "fortiadc")
        self.fake = Fake(self.config)
        self.fake.mutate = mutate
        return self.run_scenario(group="fortiadc")

    def test_another_error_before_the_plan_fails_without_a_write(self):
        for error in (ROLE_FAILED, dict(OBJECT_NOT_FOUND, data=dict(OBJECT_NOT_FOUND["data"], reason="stream-incomplete")),
                      dict(OBJECT_NOT_FOUND, code=-32603)):
            with self.subTest(error=error):
                protocol, failure = self.failing_read(1, error)
                self.assertEqual(str(failure), "readback error")
                self.assertEqual([r["step"] for r in protocol["steps"] if r["status"] == "FAIL"], ["adc.before"])
                self.assertFalse(any(c[1].startswith("admin_") for c in self.fake.calls))

    def test_another_error_after_the_undo_is_no_restoration_proof(self):
        protocol, failure = self.failing_read(3, ROLE_FAILED)
        self.assertEqual(str(failure), "readback error")
        self.assertEqual(protocol["restoration"]["adc"], "service_confirmed")
        self.assertEqual([r["step"] for r in protocol["steps"] if r["status"] == "FAIL"], ["adc.after"])

    def test_readback_needs_the_requested_values(self):
        def mutate(version, tool, args, data):
            if tool == "config_read" and isinstance(data, dict):
                data["untrusted_device_output"] = data["untrusted_device_output"].replace("192.0.2.10", "192.0.2.11")
            return data
        self.config = make_config(self.tmp.name, "fortiadc")
        self.fake = Fake(self.config)
        self.fake.mutate = mutate
        protocol, error = self.run_scenario(group="fortiadc")
        self.assertEqual(str(error), "readback")
        # The undo still runs and restores the object.
        self.assertEqual(protocol["restoration"]["adc"], "config_match")
        self.assertIn("admin_undo", [c[1] for c in self.fake.calls])

    def test_values_of_the_edit_block(self):
        block = self.scenario["object_block"](
            'config load-balance real-server\n  edit "rs-a"\n    set ip 192.0.2.10\n  next\n'
            '  edit "rs-b"\n    set ip 192.0.2.11\n  next\nend\n', "rs-b")
        self.assertEqual(block, ["set ip 192.0.2.11"])
        has_values = self.scenario["has_values"]
        self.assertTrue(has_values(block, {"ip": "192.0.2.11"}))
        self.assertFalse(has_values(block, {"ip": "192.0.2.1"}))
        self.assertTrue(has_values(['set comments "a b"'], {"comments": "a b"}))
        self.assertTrue(has_values(["set port 80"], {"status": None, "port": 80}))
        self.assertFalse(has_values(["set status disable"], {"status": None}))
        self.assertIsNone(self.scenario["object_block"]("config x\nend\n", "rs-b"))

    def test_object_present_before_the_create_fails(self):
        self.config = make_config(self.tmp.name, "fortiadc")
        self.fake = Fake(self.config)
        self.fake.change["adc"] = "0" * 32
        self.fake.requests["adc"] = self.config["devices"]["adc"]["request"]
        protocol, error = self.run_scenario(group="fortiadc")
        self.assertEqual(str(error), "object present")
        self.assertFalse(any(c[1].startswith("admin_") for c in self.fake.calls))

    def test_readback_input_names_the_request_table(self):
        self.config = make_config(self.tmp.name, "fortiadc")
        self.config["devices"]["adc"]["readback"]["section"] = "load-balance pool"
        self.fake = Fake(self.config)
        protocol, error = self.run_scenario(group="fortiadc")
        self.assertEqual(str(error), "readback adc")
        self.assertEqual(self.fake.calls, [])

    def test_gateway_without_tool_error_results_fails_the_read(self):
        self.config = make_config(self.tmp.name, "fortiadc")
        fake = Fake(self.config)

        def factory(version, endpoint):
            inner = fake(version, endpoint)
            return lambda tool, args: inner(tool, args)
        protocol = {}
        serial = self.scenario["Serial"](clock=self.clock, sleep=self.clock.sleep)
        with redirect_stdout(io.StringIO()), self.assertRaisesRegex(ValueError, "gateway without tool error results"):
            self.scenario["compare"](self.config, factory, protocol, serial=serial, prompt=self.prompt,
                                     collector=fake.collect, group="fortiadc")


class FortiOSReadback(Case):
    """H1: the exact firewall address object, absent before, present with its values, absent after the undo."""

    def setUp(self):
        super().setUp()
        self.use()

    def use(self, **request):
        self.config = make_config(self.tmp.name, "fortios-60f")
        self.config["devices"]["firewall"]["request"].update(request)
        self.fake = Fake(self.config)

    def run_group(self):
        protocol, error = self.run_scenario(group="fortios-60f")
        return protocol, error, [r["step"] for r in protocol["steps"] if r["status"] == "FAIL"]

    def answer(self, change):
        """Change each config_read text; matched_lines as in the reproduction of the review."""
        reads = []

        def mutate(version, tool, args, data):
            if tool == "config_read":
                reads.append(args)
                data["matched_lines"] = 5
                data["untrusted_device_output"] = change(len(reads), data["untrusted_device_output"])
            return data
        self.fake.mutate = mutate

    def test_exact_object_proves_the_operation(self):
        self.use(key="accept-1")
        self.fake.addresses["accept-10"] = ["set subnet 192.0.2.10 255.255.255.255"]
        protocol, error, failed = self.run_group()
        self.assertIsNone(error, protocol)
        self.assertEqual(protocol["restoration"]["firewall"], "config_match")
        self.assertEqual(list(self.fake.addresses), ["accept-10"])
        reads = [json.loads(c[2])["section"] for c in self.fake.calls if c[1] == "config_read"]
        self.assertEqual(reads, ["firewall address"] * 3)

    def test_an_object_whose_name_contains_the_key_is_no_proof(self):
        self.use(key="accept-1")
        other = ("config firewall address\n    edit \"accept-10\"\n        set subnet 192.0.2.248 255.255.255.252\n"
                 "    next\nend\n")
        self.answer(lambda n, body: other)
        protocol, error, failed = self.run_group()
        self.assertEqual(str(error), "readback")
        self.assertEqual(failed, ["firewall.readback"])
        self.assertIn("admin_undo", [c[1] for c in self.fake.calls])

    def test_another_section_or_platform_is_refused_before_any_call(self):
        for part, change in (("readback", {"section": "firewall addrgrp"}), ("readback", {"platform": "fortiadc"}),
                             ("readback", {"redaction": "minimal"}), ("readback", {"include_all": True}),
                             ("request", {"table": "firewall addrgrp"}), ("request", {"changes": {}}),
                             ("request", {"changes": {"subnet": "192.0.2.249/30"}})):
            with self.subTest(change=change):
                self.use()
                self.config["devices"]["firewall"][part].update(change)
                protocol, error, failed = self.run_group()
                self.assertEqual(str(error), "readback firewall")
                self.assertEqual(self.fake.calls, [])
        # The same other table on both sides is bound, but it is not the table of the scenario.
        self.use(table="firewall addrgrp")
        self.config["devices"]["firewall"]["readback"]["section"] = "firewall addrgrp"
        self.assertEqual(str(self.run_group()[1]), "readback firewall")
        self.assertEqual(self.fake.calls, [])

    def test_object_present_before_the_plan_fails_without_a_write(self):
        self.fake.addresses["accept-0001"] = ["set subnet 192.0.2.248 255.255.255.252"]
        protocol, error, failed = self.run_group()
        self.assertEqual(str(error), "object present")
        self.assertEqual(failed, ["firewall.before"])
        self.assertEqual([c[:2] for c in self.fake.calls if c[1].startswith("admin_")], [(OLD, "admin_preview")])

    def test_text_without_the_section_proves_no_absence(self):
        for body in ("", "config firewall addrgrp\nend\n"):
            with self.subTest(body=body):
                self.use()
                self.answer(lambda n, text, body=body: body)
                protocol, error, failed = self.run_group()
                self.assertEqual(str(error), "readback section")
                self.assertEqual(failed, ["firewall.before"])

    def test_readback_needs_the_requested_values(self):
        printed = "    set subnet 192.0.2.248 255.255.255.252\n"
        for other in ("", "    set subnet 192.0.2.248 255.255.255.248\n"):
            with self.subTest(other=other):
                self.use()
                self.answer(lambda n, body, other=other: body.replace(printed, other))
                protocol, error, failed = self.run_group()
                self.assertEqual(str(error), "readback")
                self.assertEqual(failed, ["firewall.readback"])
                # The undo still runs and restores the section.
                self.assertEqual(protocol["restoration"]["firewall"], "config_match")

    def test_object_left_after_the_undo_is_a_mismatch(self):
        self.fake.after_undo["firewall"] = True
        protocol, error, failed = self.run_group()
        self.assertEqual(str(error), "configuration after undo differs")
        self.assertEqual(failed, ["firewall.after"])
        self.assertEqual(protocol["restoration"]["firewall"], "mismatch")

    def test_another_object_changed_after_the_undo_is_a_mismatch(self):
        self.answer(lambda n, body: body.replace("198.51.100.0", "198.51.100.128") if n == 3 else body)
        protocol, error, failed = self.run_group()
        self.assertEqual(str(error), "configuration after undo differs")
        self.assertEqual(protocol["restoration"]["firewall"], "mismatch")

    def test_captured_objects_hold_the_requested_values(self):
        block, values = self.scenario["object_block"], self.scenario["has_values"]
        printed = self.scenario["fortios_changes"]
        for path, name, changes in ADDRESS_CAPTURES:
            with self.subTest(name=name):
                captured = (ROOT / path).read_text(encoding="utf-8")
                self.assertTrue(values(block(captured, name), printed(changes)))
                self.assertFalse(values(block(captured, name), printed(dict(changes, subnet="203.0.113.0/24"))))
                self.assertIsNone(block(captured, name[:-1]))


class OneShotProof(Case):
    """The one-shot actions of fortios-60f and fortios-kit: the state and the Admin replies name the exact port."""

    ROLES = (("fortios-60f", "fortiswitch", SW108), ("fortios-kit", "kit-fortiswitch", SW224))

    def run_with(self, group, mutate):
        self.config = make_config(self.tmp.name, group)
        self.fake = Fake(self.config)
        self.fake.mutate = mutate
        protocol, error = self.run_scenario(group=group)
        return protocol, error, [r["step"] for r in protocol["steps"] if r["status"] == "FAIL"]

    def test_link_recovers_without_repeating_the_action(self):
        for group, role, serial in self.ROLES:
            with self.subTest(role=role):
                reads = []
                writes = []

                def mutate(version, tool, args, data):
                    if tool == "admin_apply" and args["key"].startswith(serial + ":"):
                        writes.append(args["key"])
                    if writes and tool == "switch_read" and args.get("managed_switch") == serial:
                        reads.append(self.clock())
                        if len(reads) <= 2:
                            row = next(r for r in data["records"] if r["name"] == writes[0].split(":")[1])
                            row["oper_status"] = "down" if row["oper_status"] == "up" else "up"
                    return data

                protocol, error, failed = self.run_with(group, mutate)
                self.assertIsNone(error, failed)
                self.assertEqual(protocol["restoration"][role], "config_match")
                self.assertEqual(writes, [REQUESTS[role]["key"]])
                self.assertEqual([t - reads[0] for t in reads], [0, 10, 20])

    def test_invalid_port_state_during_recovery_fails_immediately(self):
        reads = []

        def mutate(version, tool, args, data):
            if tool == "switch_read" and args.get("managed_switch") == SW224:
                reads.append(version)
                if len(reads) >= 4:
                    row = next(r for r in data["records"] if r["name"] == "port3")
                    row["admin_status"] = "down" if len(reads) == 4 else None
            return data

        protocol, error, failed = self.run_with("fortios-kit", mutate)
        self.assertEqual((str(error), failed), ("port state", ["kit-fortiswitch.after"]))
        self.assertEqual(len(reads), 5)
        self.assertEqual(protocol["restoration"]["kit-fortiswitch"], "unverified")

    def test_port_without_a_state_is_no_proof(self):
        for group, role, serial in self.ROLES:
            for field in ("admin_status", "oper_status"):
                with self.subTest(role=role, field=field):
                    def mutate(version, tool, args, data, field=field):
                        if tool == "switch_read" and "managed_switch" in args:
                            for row in data["records"]:
                                row[field] = None
                        return data
                    protocol, error, failed = self.run_with(group, mutate)
                    self.assertEqual(str(error), "port state")
                    # The first read of the interface table already requires the link state of every port.
                    read = {"fortiswitch": ".fortilink", "kit-fortiswitch": ".ports"}[role]
                    self.assertEqual(failed, [role + (read if field == "oper_status" else ".before")])
                    self.assertNotIn(role, protocol["restoration"])

    def test_admin_reply_about_another_port_fails(self):
        for group, role, serial in self.ROLES:
            for tool_name, step, reason in (("admin_preview", ".plan", "plan object"),
                                            ("admin_apply", ".apply", "action")):
                with self.subTest(role=role, tool=tool_name):
                    def mutate(version, tool, args, data, tool_name=tool_name, serial=serial):
                        if tool == tool_name and args.get("table") in ("port-bounce", "poe-cycle"):
                            data["key"] = args["key"] + "0"
                        return data
                    protocol, error, failed = self.run_with(group, mutate)
                    self.assertEqual(str(error), reason)
                    self.assertEqual(failed, [role + step])


class LiveGatewayResult(unittest.TestCase):
    """device_read.LiveGateway keeps the tool error for result() and raises for a call, as before."""

    def test_result_keeps_the_tool_error_and_call_raises(self):
        import sys
        sys.path.insert(0, str(ACCEPTANCE))
        import device_read
        error = {"isError": True, "content": [{"type": "text", "text": json.dumps(OBJECT_NOT_FOUND)},
                                              {"type": "text", "text": json.dumps(SECURITY)}]}
        replies = [(200, {}, {"jsonrpc": "2.0", "id": 2, "result": error}),
                   (200, {}, {"jsonrpc": "2.0", "id": 3, "result": error}),
                   (200, {}, {"jsonrpc": "2.0", "id": 4, "error": {"code": -32600, "message": "x"}}),
                   (500, {}, {"jsonrpc": "2.0", "id": 5, "result": error})]
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        token = Path(directory.name) / "token"
        token.write_text("t\n")
        gateway = device_read.LiveGateway(RC, {"url": "https://gw.invalid/mcp", "token_file": str(token)})
        gateway.sessions["token_file"] = ("t", None, "session")
        posted = []

        def post(url, message, **options):
            posted.append(message["params"]["name"])
            status, headers, reply = replies.pop(0)
            return status, headers, reply

        with unittest.mock.patch.object(device_read.blackbox, "post", post), \
                unittest.mock.patch.object(device_read.blackbox, "decode_rpc", lambda headers, raw, **k: raw), \
                unittest.mock.patch.object(device_read.time, "sleep", lambda seconds: None):
            self.assertEqual(gateway.result("config_read", {}), error)
            with self.assertRaisesRegex(ValueError, "Gateway call failed"):
                gateway("config_read", {})
            for _ in range(2):
                with self.assertRaisesRegex(ValueError, "Gateway call failed"):
                    gateway.result("config_read", {})
        self.assertEqual(posted, ["config_read"] * 4)

    def test_admin_tools_wait_for_the_limits_of_the_product(self):
        import ast
        import sys
        sys.path.insert(0, str(ACCEPTANCE))
        import device_read
        admin = ROOT / "components/netops-admin/src/netops_admin"

        def constant(module, name):
            tree = ast.parse((admin / module).read_text(encoding="utf-8"))
            return next(ast.literal_eval(node.value) for node in tree.body if isinstance(node, ast.Assign)
                        and getattr(node.targets[0], "id", None) == name)
        limit = (constant("access.py", "SNAPSHOT_TIMEOUT_SECONDS") + constant("config.py", "SAFEGUARD_MAX_SECONDS")
                 + constant("execute_values.py", "EXPIRY_GRACE_SECONDS") + constant("execute_values.py", "EXPIRY_WAIT_SLACK_SECONDS"))
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        gateway = device_read.LiveGateway(RC, {"url": "https://gw.invalid/mcp", "token_file": directory.name})
        gateway.sessions["token_file"] = ("t", None, "session")
        waited = {}

        def post(url, message, **options):
            waited[message["params"]["name"]] = options["timeout"]
            return 200, {}, {"result": {"isError": False}}
        with unittest.mock.patch.object(device_read.blackbox, "post", post), \
                unittest.mock.patch.object(device_read.blackbox, "decode_rpc", lambda headers, raw, **k: raw), \
                unittest.mock.patch.object(device_read.time, "sleep", lambda seconds: None):
            for tool in ("admin_preview", "admin_apply", "admin_undo_preview", "admin_undo", "admin_status", "ssh_read"):
                gateway.result(tool, {})
        self.assertEqual(waited.pop("ssh_read"), 90)
        self.assertEqual(set(waited.values()), {limit})
        self.assertEqual(runpy.run_path(str(SCENARIO))["STATUS_SECONDS"], limit)


class PortRoleRules(Case):
    """Bod 2: the 108E port-role rules come from the instance collection of its Auditor device."""

    def test_rules_of_the_108e_are_read_from_its_instance_collection(self):
        self.config = make_config(self.tmp.name, "fortios-60f")
        self.fake = Fake(self.config)
        protocol, error = self.run_scenario(group="fortios-60f")
        self.assertIsNone(error, protocol)
        collected = [json.loads(a) for v, t, a in self.fake.calls if t == "auditor collect"]
        self.assertEqual(collected, [{"device": AUDIT_108E, "policy": AUDIT_POLICY}] * 2)
        delegated = [json.loads(a)["device"] for v, t, a in self.fake.calls if t == "audit_collect"]
        self.assertEqual(delegated, [TARGETS["firewall"]] * 2)
        rules = [r["port_role_rules"] for r in protocol["steps"] if r["step"] == "fortiswitch.collect"]
        self.assertEqual(rules, [{f"fortiswitch.{rule}": "pass" for rule in PORT_ROLE}] * 2)

    def test_audit_device_and_policy_are_required_before_any_call(self):
        for audit in (None, {"device": AUDIT_108E}, {"device": AUDIT_108E, "policy": "/tmp/p.json"},
                      {"device": "fsw 108e", "policy": AUDIT_POLICY}):
            with self.subTest(audit=audit):
                self.config = make_config(self.tmp.name, "fortios-60f")
                if audit is None:
                    del self.config["devices"]["fortiswitch"]["audit"]
                else:
                    self.config["devices"]["fortiswitch"]["audit"] = audit
                self.fake = Fake(self.config)
                protocol, error = self.run_scenario(group="fortios-60f")
                self.assertEqual(str(error), "fortiswitch audit device and policy")
                self.assertEqual(self.fake.calls, [])

    def test_audit_device_and_policy_are_masked(self):
        values = self.scenario["private_values"](self.config)
        self.assertLessEqual({AUDIT_108E, AUDIT_POLICY}, values)


class VlanReadback(Case):
    """Bod 3: Switch Engine and Fabric Engine prove the restoration with the switch_read VLAN table."""

    def test_vlan_table_proves_the_restoration(self):
        for group, role in (("switch-engine", "switch-engine"), ("fabric-engine", "fabric-engine")):
            with self.subTest(group=group):
                self.config = make_config(self.tmp.name, group)
                self.fake = Fake(self.config)
                protocol, error = self.run_scenario(group=group)
                self.assertIsNone(error, protocol)
                self.assertEqual(protocol["restoration"][role], "config_match")
                self.assertFalse(any(c[1] == "config_read" for c in self.fake.calls))
                reads = [c for c in self.fake.calls if c[1] == "switch_read" and '"table": "vlan"' in c[2]]
                self.assertEqual([c[0] for c in reads], [RC] * 3)
                self.assertEqual(self.fake.vlans[role], VLANS[role])

    def test_vlan_left_after_the_undo_is_a_mismatch(self):
        self.config = make_config(self.tmp.name, "switch-engine")
        self.fake = Fake(self.config)
        self.fake.after_undo["switch-engine"] = True
        protocol, error = self.run_scenario(group="switch-engine")
        self.assertEqual(str(error), "configuration after undo differs")
        self.assertEqual(protocol["restoration"]["switch-engine"], "mismatch")

    def test_readback_needs_the_requested_vlan(self):
        for group, role, change in (("switch-engine", "switch-engine", {"tag": 3989}),
                                    ("fabric-engine", "fabric-engine", {"name": "other"})):
            with self.subTest(group=group):
                self.config = make_config(self.tmp.name, group)
                self.fake = Fake(self.config)
                request = self.config["devices"][role]["request"]

                def mutate(version, tool, args, data, request=request, change=change, role=role):
                    if tool == "switch_read" and args.get("table") == "vlan":
                        for row in data["records"]:
                            if str(row["vlan_id"]) == request["key"] or row["name"] == request["key"]:
                                row.update(vlan_id=change.get("tag", row["vlan_id"]), name=change.get("name", row["name"]))
                    return data
                self.fake.mutate = mutate
                protocol, error = self.run_scenario(group=group)
                self.assertEqual(str(error), "readback")
                self.assertEqual(protocol["restoration"][role], "config_match")

    def test_vlan_present_before_the_create_fails(self):
        self.config = make_config(self.tmp.name, "switch-engine")
        self.fake = Fake(self.config)
        self.fake.vlans["switch-engine"].append({"vlan_id": 3990, "name": "accept-vlan"})
        protocol, error = self.run_scenario(group="switch-engine")
        self.assertEqual(str(error), "object present")
        self.assertFalse(any(c[1].startswith("admin_") for c in self.fake.calls))

    def test_readback_input_is_the_vlan_table(self):
        for role, group, change in (
                ("switch-engine", "switch-engine", dict(readback=dict(platform="exos", section="vlan", redaction="full"))),
                ("fabric-engine", "fabric-engine", dict(readback=dict(platform="fabric_engine", section="vlan",
                                                                      redaction="full"))),
                ("fabric-engine", "fabric-engine", dict(changes={"name": "accept-v6-isolated"})),
                ("switch-engine", "switch-engine", dict(changes={"tag": "3990"}))):
            with self.subTest(role=role, change=change):
                self.config = make_config(self.tmp.name, group)
                device = self.config["devices"][role]
                if "readback" in change:
                    device["readback"] = change["readback"]
                else:
                    device["request"]["changes"] = change["changes"]
                self.fake = Fake(self.config)
                protocol, error = self.run_scenario(group=group)
                self.assertEqual(str(error), "readback " + role)
                self.assertEqual(self.fake.calls, [])

    def test_readback_in_the_strict_mode_is_opaque(self):
        self.config = make_config(self.tmp.name, "fabric-engine")
        self.fake = Fake(self.config)
        self.fake.disclosure["fabric-engine"] = "strict"
        protocol, error = self.run_scenario(group="fabric-engine")
        self.assertEqual(str(error), "readback opaque")
        self.assertEqual([r["step"] for r in protocol["steps"] if r["status"] == "FAIL"], ["fabric-engine.before"])


class FabricEngineReplies(Case):
    """Bod 4: Fabric Engine read times, the strict opaque table and the preview plan."""

    def test_source_times_are_volatile_only_in_the_source_records(self):
        normalized = self.scenario["normalized"]
        old = {"normalized": {"sources": [{"query": "version", "started_at": "a", "finished_at": "b"}]},
               "sources": [{"query": "vlan_summary", "started_at": "c", "finished_at": "d"}]}
        new = {"normalized": {"sources": [{"query": "version", "started_at": "e", "finished_at": "f"}]},
               "sources": [{"query": "vlan_summary", "started_at": "g", "finished_at": "h"}]}
        self.assertEqual(normalized(old), normalized(new))
        self.assertNotEqual(normalized({"started_at": "a"}), normalized({"started_at": "b"}))
        self.assertNotEqual(normalized({"sources": [{"query": "a"}]}), normalized({"sources": [{"query": "b"}]}))
        self.config = make_config(self.tmp.name, "fabric-engine")
        self.fake = Fake(self.config)
        protocol, error = self.run_scenario(group="fabric-engine")
        self.assertIsNone(error, protocol)
        self.assertEqual(protocol["declared_differences"], [])
        calls = [c for c in self.fake.calls if c[1] == "ssh_read"]
        self.assertTrue(calls)

    def test_strict_opaque_tables_are_compared_by_their_counts(self):
        self.config = make_config(self.tmp.name, "fabric-engine")
        del self.config["devices"]["fabric-engine-vm"]
        self.fake = Fake(self.config)
        self.fake.disclosure.update({"fabric-engine": "strict", "fabric-4220": "strict"})
        scenario = self.scenario["Scenario"](self.config, self.fake, {}, group="fabric-engine",
                                             serial=self.scenario["Serial"](clock=self.clock, sleep=self.clock.sleep),
                                             collector=self.fake.collect, prober=self.probe)
        scenario.preflight()
        for version in (OLD, RC):
            scenario.version = version
            scenario.gateways = {"default": self.fake(version, self.config[version])}
            scenario.reads_fabric_engine()
        self.assertEqual(scenario.protocol["differences"], [])
        tables = [json.loads(c[2])["table"] for c in self.fake.calls if c[1] == "switch_read"]
        self.assertEqual(tables, ["interface"] * 4)

        def mutate(version, tool, args, data):
            if version == RC and tool == "switch_read":
                data["page"]["counts"]["records"] += 1
                data["coverage"]["parsed_records"] += 1
            return data
        self.fake.mutate = mutate
        with self.assertRaisesRegex(ValueError, "undeclared difference"):
            scenario.reads_fabric_engine()
        table_rows = self.scenario["table_rows"]
        with self.assertRaisesRegex(ValueError, "rows"):
            table_rows({"status": "ok", "strict_coverage": "opaque", "page": {"counts": {"records": 0}}, "has_more": False,
                        "coverage": {"parsed_records": 0}})
        with self.assertRaisesRegex(ValueError, "rows"):
            table_rows({"status": "ok", "page": {"counts": {"records": 3}}, "has_more": False,
                        "coverage": {"parsed_records": 3}})

    def test_preview_reads_op_and_firmware_from_the_plan_of_fabric_engine(self):
        plan_fields = self.scenario["plan_fields"]
        nested = {"result": "ready", "plan": {"op": "create", "firmware_support": {"status": "tested"}}}
        self.assertIs(plan_fields(nested), nested["plan"])
        flat = {"result": "ready", "op": "create", "plan": "text"}
        self.assertIs(plan_fields(flat), flat)
        self.config = make_config(self.tmp.name, "fabric-engine")
        self.fake = Fake(self.config)
        protocol, error = self.run_scenario(group="fabric-engine")
        self.assertIsNone(error, protocol)
        plans = [r["step"] for r in protocol["steps"] if r["step"].endswith("plan")]
        self.assertEqual(plans, ["fabric-engine.plan", "fabric-engine.save-plan", "fabric-engine.undo-plan",
                                 "fabric-engine.undo-save-plan", "fabric-4220.plan"])

        def untested(version, tool, args, data):
            if tool == "admin_preview" and args["device"] == TARGETS["fabric-4220"]:
                data["plan"]["firmware_support"] = {"status": "untested"}
            return data
        self.fake = Fake(self.config)
        self.fake.mutate = untested
        protocol, error = self.run_scenario(group="fabric-engine")
        self.assertEqual(str(error), "firmware support")

        def other_device(version, tool, args, data):
            if tool == "admin_preview" and args["device"] == TARGETS["fabric-4220"]:
                data["plan"]["device"] = TARGETS["fabric-engine"]
            return data
        self.fake = Fake(self.config)
        self.fake.mutate = other_device
        protocol, error = self.run_scenario(group="fabric-engine")
        self.assertEqual(str(error), "plan object")


class GroupCase(Case):
    def use(self, group):
        self.config = make_config(self.tmp.name, group)
        self.fake = Fake(self.config)

    def run_group(self, group):
        protocol, error = self.run_scenario(group=group)
        return protocol, error, [r["step"] for r in protocol["steps"] if r["status"] == "FAIL"]

    def sent(self, *tools):
        return [json.loads(c[2]) for c in self.fake.calls if c[1] in tools]

    def step(self, protocol, name):
        return next(r for r in protocol["steps"] if (r["version"], r["step"]) == (RC, name))


class ToolErrors(GroupCase):
    """The reason of a refusal reaches the protocol; the error object is found by its content."""

    def test_error_block_is_selected_by_content(self):
        tool_error = self.scenario["tool_error"]
        block = lambda value: {"type": "text", "text": value if isinstance(value, str) else json.dumps(value)}
        reply = lambda *values, **more: dict(isError=True, content=[block(v) for v in values], **more)
        for values in ((OBJECT_NOT_FOUND, SECURITY), (SECURITY, OBJECT_NOT_FOUND), (OBJECT_NOT_FOUND,)):
            self.assertEqual(tool_error(reply(*values)), OBJECT_NOT_FOUND)
        self.assertIsNone(tool_error(reply({"result": "rejected"}, structuredContent={"result": "rejected"})))
        self.assertIsNone(tool_error(dict(reply(OBJECT_NOT_FOUND), isError=False)))
        for values in ((), (SECURITY,), ("Error calling tool", SECURITY), (OBJECT_NOT_FOUND, ROLE_FAILED)):
            with self.assertRaisesRegex(ValueError, "error reply"):
                tool_error(reply(*values))

    def test_refused_undo_plan_names_its_reason(self):
        def mutate(version, tool, args, data):
            if tool == "admin_undo_preview":
                return dict(status="finished", result="rejected", reasons=["device text"], reason_details=[],
                            reason_codes=[BASELINE, "Not a code"], notification="not-required")
            return data
        self.use("switch-engine")
        self.fake.mutate = mutate
        protocol, error, failed = self.run_group("switch-engine")
        self.assertEqual((str(error), failed), ("admin refused", ["switch-engine.undo-plan"]))
        self.assertEqual(self.step(protocol, "switch-engine.undo-plan")["reason_codes"], [BASELINE, "unknown"])
        self.assertNotIn("device text", json.dumps(protocol))

    def test_refused_apply_names_its_reason_and_is_not_undone(self):
        def mutate(version, tool, args, data):
            if tool == "admin_apply":
                return dict(status="finished", result="rejected", reasons=["x"], reason_details=[],
                            reason_codes=["plan_changed"], notification="not-required")
            return data
        self.use("fortiadc")
        self.fake.mutate = mutate
        protocol, error, failed = self.run_group("fortiadc")
        self.assertEqual((str(error), failed), ("admin refused", ["adc.apply"]))
        self.assertEqual(self.step(protocol, "adc.apply")["reason_codes"], ["plan_changed"])
        self.assertEqual(self.sent("admin_status", "admin_undo_preview"), [])

    def test_invalid_arguments_are_a_refusal_before_the_write(self):
        self.use("fortiadc")
        self.fake.mutate = lambda version, tool, args, data: Error(
            {"code": -32602, "message": "x", "data": {"category": "invalid_params", "field": "op"}}) \
            if tool == "admin_apply" else data
        protocol, error, failed = self.run_group("fortiadc")
        self.assertEqual((str(error), failed), ("admin refused", ["adc.apply"]))
        self.assertEqual(self.step(protocol, "adc.apply")["reason_codes"], ["invalid_params"])
        self.assertEqual(self.sent("admin_status"), [])


class FabricEngineSave(GroupCase):
    """Admin plans the undo only while running and startup agree: save, undo, save."""

    STEPS = ["before", "plan", "approval", "apply", "readback", "save-plan", "save-approval", "save", "undo-plan", "undo",
             "undo-save-plan", "undo-save-approval", "undo-save", "after"]

    def operations(self):
        return [(a.get("op", "undo"), a.get("request_id")) for a in self.sent("admin_apply", "admin_undo")]

    def steps(self, protocol):
        return [r["step"].partition(".")[2] for r in protocol["steps"] if r["version"] == RC
                and r["step"].startswith("fabric-engine.")][3:]

    def test_saves_before_and_after_the_undo_with_own_approval_and_request_id(self):
        self.use("fabric-engine")
        asked = []
        protocol, error = self.run_scenario(group="fabric-engine",
                                            prompt=lambda q: asked.append(q) or self.prompt(q))
        self.assertIsNone(error, protocol)
        self.assertEqual(self.steps(protocol), self.STEPS)
        self.assertEqual(self.operations(), [
            ("create", "fabric-engine-0001"), ("save", "fabric-engine-0001-save"), ("undo", None),
            ("save", "fabric-engine-0001-undo-save")])
        self.assertEqual(["approved" in q for q in asked], [True, True, False, True])
        self.assertEqual((protocol["restoration"], self.fake.unsaved), ({"fabric-engine": "config_match"}, []))

    def test_failed_readback_still_saves_and_undoes(self):
        def mutate(version, tool, args, data):
            if tool == "switch_read" and args["table"] == "vlan":
                for row in data["records"]:
                    row["name"] = "other" if row["vlan_id"] == 3991 else row["name"]
            return data
        self.use("fabric-engine")
        self.fake.mutate = mutate
        protocol, error, failed = self.run_group("fabric-engine")
        self.assertEqual((str(error), failed), ("readback", ["fabric-engine.readback"]))
        self.assertEqual(self.steps(protocol), self.STEPS)
        self.assertEqual((protocol["restoration"], self.fake.unsaved), ({"fabric-engine": "config_match"}, []))

    def test_save_of_any_other_change_is_refused(self):
        for lines in (["+ vlan create 3991 name \"accept-isolated\" type port-mstprstp 0", "+ ip routing"],
                      ["+ vlan create 3990 name \"accept-isolated\" type port-mstprstp 0"],
                      ["- vlan create 3991 name \"accept-isolated\" type port-mstprstp 0"], []):
            with self.subTest(lines=lines):
                self.use("fabric-engine")

                def mutate(version, tool, args, data, lines=lines):
                    if tool == "admin_preview" and args["op"] == "save":
                        data["plan"].update(diff=lines, changed_lines=len(lines))
                    return data
                self.fake.mutate = mutate
                protocol, error, failed = self.run_group("fabric-engine")
                self.assertEqual((str(error), failed), ("save diff", ["fabric-engine.save-plan", "fabric-engine.undo-plan"]))
                self.assertEqual([op for op, _ in self.operations()], ["create"])
                self.assertEqual(protocol["restoration"], {"fabric-engine": "unverified"})
        # The diff of Admin is limited to 100 lines; changed_lines counts all of them.
        self.use("fabric-engine")

        def more(version, tool, args, data):
            if tool == "admin_preview" and args["op"] == "save":
                data["plan"]["changed_lines"] = 2
            return data
        self.fake.mutate = more
        self.assertEqual(str(self.run_group("fabric-engine")[1]), "save diff")

    def after_save(self, name, change, tool="admin_apply"):
        """One run whose reply to the save with the suffix name is altered after Admin has done it."""
        self.use("fabric-engine")
        self.fake.mutate = lambda version, t, args, data: change(data) \
            if t == tool and args.get("request_id") == "fabric-engine-0001-" + name else data
        return self.run_group("fabric-engine")

    def test_unconfirmed_save_does_not_skip_the_undo(self):
        """The VLAN and the save are done, only the reply to the save is wrong: undo, save and read still run."""
        for change, message in (({"request_id": "other"}, "apply object"), ({"result": "unknown"}, "apply"),
                                ({"differences_total": 1}, "apply differences"), ({"change_id": None}, "change id")):
            with self.subTest(change=change):
                protocol, error, failed = self.after_save("save", lambda d: dict(d, **change))
                self.assertEqual((str(error), failed), (message, ["fabric-engine.save"]))
                self.assertEqual(self.steps(protocol), self.STEPS)
                self.assertEqual([op for op, _ in self.operations()], ["create", "save", "undo", "save"])
                self.assertEqual((protocol["restoration"], self.fake.unsaved), ({"fabric-engine": "config_match"}, []))
                self.assertNotIn(3991, [row["vlan_id"] for row in self.fake.vlans["fabric-engine"]])

    def test_failed_save_still_tries_the_undo(self):
        """Nothing was saved: Admin refuses the undo itself, the first problem stays the error of the run."""
        self.use("fabric-engine")
        self.fake.lost = lambda tool, args: "dropped" if args.get("request_id") == "fabric-engine-0001-save" \
            and tool == "admin_apply" else None
        protocol, error, failed = self.run_group("fabric-engine")
        self.assertEqual((str(error), failed),
                         ("operation not found", ["fabric-engine.save", "fabric-engine.undo-plan"]))
        self.assertEqual(self.step(protocol, "fabric-engine.undo-plan")["reason_codes"], [BASELINE])
        self.assertEqual(protocol["restoration"], {"fabric-engine": "unverified"})

    def test_unconfirmed_save_after_the_undo_is_no_restoration(self):
        for change in ({"request_id": "other"}, {"result": "unknown"}):
            protocol, error, failed = self.after_save("undo-save", lambda d: dict(d, **change))
            self.assertEqual(failed, ["fabric-engine.undo-save"])
            self.assertEqual(self.steps(protocol)[-1], "after")
            self.assertEqual(protocol["restoration"], {"fabric-engine": "unverified"})

    def test_unconfirmed_undo_still_saves_and_reads(self):
        for left, state, more in ((False, "unverified", []), (True, "mismatch", ["fabric-engine.after"])):
            self.use("fabric-engine")
            if left:
                self.fake.after_undo["fabric-engine"] = True
            self.fake.mutate = lambda v, tool, args, data: dict(data, request_id="other") if tool == "admin_undo" else data
            protocol, error, failed = self.run_group("fabric-engine")
            self.assertEqual((str(error), failed), ("apply object", ["fabric-engine.undo", *more]))
            self.assertEqual([op for op, _ in self.operations()], ["create", "save", "undo", "save"])
            self.assertEqual(protocol["restoration"], {"fabric-engine": state})

    def test_interrupted_save_does_not_skip_the_undo(self):
        self.use("fabric-engine")

        def interrupt(question):
            if len([a for a in self.sent("admin_apply")]) == 1:
                raise KeyboardInterrupt
            return self.prompt(question)
        with self.assertRaises(KeyboardInterrupt):
            self.run_scenario(group="fabric-engine", prompt=interrupt)
        self.assertEqual(len(self.sent("admin_undo_preview")), 1)

    def test_request_id_leaves_room_for_the_saves(self):
        for request_id, message in (("a" * 55, "save request id"), ("a" * 54, None)):
            self.use("fabric-engine")
            self.config["devices"]["fabric-engine"]["request"]["request_id"] = request_id
            protocol, error, _ = self.run_group("fabric-engine")
            self.assertEqual(None if error is None else str(error), message)
            self.assertEqual(bool(self.fake.calls), message is None)
        self.assertTrue(all(len(a["request_id"]) <= 64 for a in self.sent("admin_apply")))


class LostReply(GroupCase):
    """A write whose reply is lost is looked up by request_id and never sent again."""

    REVERSIBLE = (("fortios-60f", "firewall"), ("fortiadc", "adc"), ("switch-engine", "switch-engine"),
                  ("fabric-engine", "fabric-engine"))
    ONE_SHOT = (("fortios-60f", "fortiswitch"), ("fortios-kit", "kit-fortiswitch"))

    def once(self):
        writes = [c[2] for c in self.fake.calls if c[1] in ("admin_apply", "admin_undo")]
        self.assertEqual(len(writes), len(set(writes)))

    def test_applied_changes_are_found_and_undone(self):
        for group, role in self.REVERSIBLE:
            with self.subTest(group=group):
                self.use(group)
                self.fake.lost = lambda tool, args: "applied" if tool in ("admin_apply", "admin_undo") else None
                protocol, error, failed = self.run_group(group)
                self.assertIsNone(error, protocol)
                self.assertEqual(set(protocol["restoration"].values()), {"config_match"})
                self.assertIn("reply", self.step(protocol, role + ".apply"))
                self.assertIn("reply", self.step(protocol, role + ".undo"))
                self.once()
                self.assertEqual(len(self.sent("admin_status")), len(self.sent("admin_apply", "admin_undo")))

    def test_one_shot_action_is_found(self):
        for group, role in self.ONE_SHOT:
            with self.subTest(role=role):
                self.use(group)
                request = self.config["devices"][role]["request"]
                self.fake.lost = lambda tool, args: "applied" if (
                    tool == "admin_apply" and args["request_id"] == request["request_id"]) else None
                protocol, error, failed = self.run_group(group)
                self.assertIsNone(error, protocol)
                self.assertEqual(protocol["restoration"][role], "config_match")
                self.assertEqual(self.sent("admin_status"), [{"request_id": request["request_id"]}])
                self.once()

    def test_unknown_operation_fails_with_its_reason(self):
        for group, role in (*self.REVERSIBLE, *self.ONE_SHOT[1:]):
            with self.subTest(group=group):
                self.use(group)
                self.fake.lost = lambda tool, args: "dropped" if tool == "admin_apply" else None
                protocol, error, failed = self.run_group(group)
                self.assertEqual((str(error), failed), ("operation not found", [role + ".apply"]))
                self.assertEqual(len(self.sent("admin_apply")), 1)
                self.assertEqual(self.sent("admin_undo_preview"), [])
                self.assertEqual(protocol["restoration"][role], "unverified")

    def test_error_without_an_outcome_is_looked_up(self):
        # RoleUnavailable of the Gateway: plain text and the security data, the worker may still finish the write.
        self.use("fortiadc")
        original = self.fake.__call__

        def factory(version, endpoint):
            gateway = original(version, endpoint)
            inner = gateway.result

            def result(tool, args):
                reply = inner(tool, args)
                if tool == "admin_apply":
                    return {"isError": True, "content": [{"type": "text", "text": "Error calling tool 'admin_apply'"},
                                                         {"type": "text", "text": json.dumps(SECURITY)}]}
                return reply
            gateway.result = result
            return gateway
        protocol = {}
        with redirect_stdout(io.StringIO()):
            self.scenario["compare"](self.config, factory, protocol, prompt=self.prompt, group="fortiadc",
                                     serial=self.scenario["Serial"](clock=self.clock, sleep=self.clock.sleep),
                                     collector=self.fake.collect, prober=self.probe)
        self.assertEqual(protocol["restoration"], {"adc": "config_match"})
        self.once()

    def test_status_is_repeated_until_the_operation_finishes(self):
        self.use("fortiadc")
        answers = []

        def mutate(version, tool, args, data):
            if tool == "admin_status":
                answers.append(self.clock())
                if len(answers) < 4:
                    return dict(data, status="running", result=None)
            return data
        self.fake.mutate = mutate
        self.fake.lost = lambda tool, args: "applied" if tool == "admin_apply" or (
            tool == "admin_status" and len(answers) == 0) else None
        protocol, error, failed = self.run_group("fortiadc")
        self.assertIsNone(error, protocol)
        self.assertEqual(len(answers), 4)
        self.once()

    def test_operation_without_a_result_ends_at_the_limit(self):
        self.use("fortiadc")
        self.fake.lost = lambda tool, args: "applied" if tool in ("admin_apply", "admin_status") else None
        protocol, error, failed = self.run_group("fortiadc")
        self.assertEqual((str(error), failed), ("operation outcome unknown", ["adc.apply"]))
        self.assertGreaterEqual(self.clock.now, self.scenario["STATUS_SECONDS"])
        self.assertEqual(len(self.sent("admin_apply")), 1)

    def test_reply_that_breaks_a_rule_fails_after_the_undo(self):
        self.use("fortiadc")
        self.fake.mutate = lambda version, tool, args, data: dict(data, note=TOKEN) if tool == "admin_apply" else data
        protocol, error, failed = self.run_group("fortiadc")
        self.assertEqual((str(error), failed), ("token in reply", ["adc.apply"]))
        self.assertEqual(protocol["restoration"], {"adc": "config_match"})
        self.once()


class ExtenderLoad(GroupCase):
    def test_only_the_load_measurements_of_the_extender_are_volatile(self):
        self.use("fortios-kit")
        protocol, error, failed = self.run_group("fortios-kit")
        self.assertIsNone(error, protocol)
        self.use("fortios-kit")

        def mutate(version, tool, args, data):
            if version == RC and args.get("query") == "extender_firmware":
                data["fortiextender_firmware"]["fields"]["gateway"] = "192.0.2.1"
            return data
        self.fake.mutate = mutate
        protocol, error, failed = self.run_group("fortios-kit")
        self.assertEqual((str(error), failed), ("undeclared difference", ["kit-ha.extender_firmware.1"]))


def drop(name, *path):
    """A change that removes the field name of the reply, or of its part named by path."""
    def change(data):
        for key in path:
            data = data[key]
        del data[name]
    return change


class Inherited(GroupCase):
    """The checks of the 1.0.24 scenario (#23 S1-S4, N4, N5) on the replies of 1.0.25."""

    def reject(self, group, step, change, message=None, version=OLD, *, failed_check=None):
        """change(tool, args, data) alters the replies of both versions, so the comparison cannot find it."""
        self.use(group)
        self.fake.mutate = lambda v, tool, args, data: change(tool, args, data) or data
        protocol, error, failed = self.run_group(group)
        self.assertIsNotNone(error)
        self.assertEqual([(r["version"], r["step"]) for r in protocol["steps"] if r["status"] == "FAIL"],
                         [(version, step)], error)
        if message:
            self.assertEqual(str(error), message)
        if failed_check:
            # All coverage guards report the same public error. Identify the failing
            # require call without pinning the scenario to particular line numbers.
            (caller, line), (guard, _) = list(traceback.walk_tb(error.__traceback__))[-2:]
            self.assertIs(guard.f_code, self.scenario["require"].__code__)
            self.assertIn(failed_check, linecache.getline(caller.f_code.co_filename, line))
        return protocol

    def query(self, name, change):
        return lambda tool, args, data: change(data) if args.get("query") == name else None

    def tool(self, name, change):
        return lambda tool, args, data: change(data) if tool == name else None

    # S1
    def test_conflicting_values_of_the_object(self):
        printed, other = "    set subnet 192.0.2.248 255.255.255.252\n", "    set subnet 192.0.2.0 255.255.255.0\n"
        for lines in (other + printed, printed + other, printed + printed):
            with self.subTest(lines=lines):
                protocol = self.reject("fortios-60f", "firewall.readback", self.tool("config_read", lambda d: d.update(
                    untrusted_device_output=d["untrusted_device_output"].replace(printed, lines))), "readback", RC)
                self.assertEqual(protocol["restoration"]["firewall"], "config_match")
        for command in ("    unset subnet\n", "    append subnet 192.0.2.0 255.255.255.0\n"):
            for lines in (printed + command, command + printed):
                with self.subTest(lines=lines):
                    self.reject("fortios-60f", "firewall.readback", self.tool("config_read", lambda d: d.update(
                        untrusted_device_output=d["untrusted_device_output"].replace(printed, lines))), "readback", RC)
        for first in (True, False):
            def conflict(data, first=first):
                if not isinstance(data, Error):
                    ips = ["    set ip 192.0.2.99\n", "    set ip 192.0.2.10\n"]
                    data["untrusted_device_output"] = data["untrusted_device_output"].replace(
                        ips[1], "".join(ips if first else ips[::-1]))
            with self.subTest(adc_first=first):
                self.reject("fortiadc", "adc.readback", self.tool("config_read", conflict), "readback", RC)

    def test_a_value_of_the_next_object_or_an_unclosed_object_is_no_proof(self):
        printed = "    set subnet 192.0.2.248 255.255.255.252\nnext\n"
        for text in ('next\nedit "following"\n' + printed, 'edit "following"\n' + printed,
                     printed.replace("next\n", ""), printed + "edit accept-0001\n" + printed):
            with self.subTest(text=text):
                self.reject("fortios-60f", "firewall.readback", self.tool("config_read", lambda d: d.update(
                    untrusted_device_output=d["untrusted_device_output"].replace(printed, text))), None, RC)

    def test_configuration_reply_of_another_scope(self):
        for change in ({"target": "other"}, {"platform": "fortiadc"}, {"section": "firewall addrgrp"},
                       {"redaction": "minimal"}):
            with self.subTest(change=change):
                self.reject("fortios-60f", "firewall.before", self.tool("config_read", lambda d: d.update(change)),
                            "readback scope", RC)

    # S2
    def test_ha_roles_members_and_repeated_fields(self):
        first, second = "SSS00SSS00000001", "SSS00SSS00000002"
        good = text("ha") + "\n"  # the capture ends with the prompt
        role = f"Secondary: {second}, HA operating index = 1"
        self.assertIn(role, good)
        for body in (good.replace(role, role.replace(second, first)), good.replace(role, role.replace(second, "node03")),
                     good.replace(role, ""), good.replace(role, f"Primary: {first}, HA operating index = 0\n" + role),
                     good + "Mode: Standalone\n", good + "number of member: 3\n", good + "HA Health Status: ERROR\n",
                     good.replace("Model: FortiGate-80F", "Model: FortiGate-60F"),
                     good + "node03(updated 3 seconds ago): out-of-sync\n",
                     good + f"{first}(updated 3 seconds ago): error\n",
                     good + "node03(updated 3 seconds ago):\n"):
            with self.subTest(body=body[-120:]):
                self.assertNotEqual(body, good)
                self.reject("fortios-kit", "kit-ha.ha", self.query("ha_status", lambda d: d.update(
                    untrusted_device_output=body)))

    def test_ha_captured_cluster_labels(self):
        body = text("ha").replace("SSS00SSS00000001, SSS", "Primary : SSS00SSS00000001, SSS").replace(
            "SSS00SSS00000002, SSS", "Secondary : SSS00SSS00000002, SSS")
        self.assertIn("Primary :", body)
        for good in (text("ha"), body):
            # The two kinds of index need not agree, even with labelled cluster rows.
            good = good.replace("HA cluster index = 0", "HA cluster index = 7")
            self.scenario["check_ha"](good)
            cluster = next(line for line in good.splitlines() if "HA cluster index = 7" in line)
            cases = (good.replace(cluster, ""), good.replace(cluster, cluster + "\n" + cluster),
                     good.replace(cluster, cluster.replace("SSS00SSS00000001", "node03")),
                     good.replace("HA cluster index = 1", "HA cluster index = 07"),
                     good.replace("HA operating index = 1", "HA operating index = 00"),
                     good + "\nPrimary: node03, HA operating index = ?\n",
                     good + "\nSecondary: unreadable\n",
                     *(good.replace(header, "") for header in (
                         "HA Health Status: OK", "Model: FortiGate-80F", "Mode: HA A-P", "number of member: 2")))
            for index, bad in enumerate(cases):
                with self.subTest(labelled="Primary :" in good, case=index):
                    self.assertNotEqual(bad, good)
                    self.reject("fortios-kit", "kit-ha.ha", self.query("ha_status", lambda d: d.update(
                        untrusted_device_output=bad)))
                    self.assertEqual(self.sent("ssh_read")[-1]["query"], "ha_status")

    # S3
    def test_invalid_coverage(self):
        for group, passed, failed, optional, excluded in (
                ("fortios-60f", "fortios.mgmt.idle-timeout", "fortios.mgmt.lockout-threshold",
                 "fortios.aaa.external-login", "fortios.ports.unused-up"),
                ("fortiadc", "fortiadc.tls.legacy-versions", "fortiadc.mgmt.trusted-hosts-open",
                 "fortiadc.tls.factory-certificate", "fortiadc.tls.certificate-expiry")):
            rules = {passed: "pass", failed: "fail", optional: "not_evaluated", excluded: "not_applicable"}
            report = dict(evaluation_complete=True, coverage=coverage(rules))
            if group == "fortiadc":
                report["rule_status"] = rule_status(rules)
            self.check_collection(group, report, valid=True)

            cases = (
                ("type(complete)", lambda d, c: d.update(evaluation_complete=False)),
                ("type(complete)", lambda d, c: d.update(evaluation_complete=1)),
                ("type(complete)", lambda d, c: c.update(complete=1)),
                ("isinstance(group, list)", lambda d, c: c.update(actionable_gaps=1)),
                ("set(results)", lambda d, c: c["rule_outcomes"].update({passed: "not_evaluated"})),
                ("result in", lambda d, c: c["rule_outcomes"].update({passed: "unknown"})),
                ("set(results)", lambda d, c: c["outcomes"].update(not_evaluated=0)),
                ("isinstance(value, dict)", lambda d, c: c.update(rule_outcomes=[])),
                ("isinstance(value, dict)", lambda d, c: c.update(counts=None)),
                ('counts["evaluated"]', lambda d, c: c["counts"].update(not_evaluated=1)),
                ("complete is not bool(gaps)", lambda d, c: (d.update(evaluation_complete=False),
                                                            c.update(complete=False))),
                *(("type(value) is int", lambda d, c, v=v: c["counts"].update(evaluated=v))
                  for v in (-1, True, 2.0, "2")))
            for index, (check, change) in enumerate(cases):
                with self.subTest(group=group, case=index, check=check):
                    bad = deepcopy(report)
                    change(bad, bad["coverage"])
                    self.check_collection(group, bad, failed_check=check)

            # Start each gap case from a valid partial report, including CLI statuses.
            for rule, reason in ((optional, "permission-denied"), (passed, "truncated")):
                outcomes = {**rules, rule: "not_evaluated"}
                c = coverage(outcomes, [rule])
                c["actionable_gaps"][0]["reason"] = reason
                partial = dict(evaluation_complete=False, coverage=c)
                if group == "fortiadc":
                    partial["rule_status"] = rule_status(outcomes)
                    partial["rule_status"][rule].update(required=True, reason=reason)
                with self.subTest(group=group, rule=rule):
                    self.check_collection(group, partial, valid=True)
                    if rule == passed:
                        del c["actionable_gaps"][0]["reason"]
                        self.check_collection(group, partial, failed_check="isinstance(rule, str)")
                        continue
                    self.reject_complete_with_gap(group, partial)
                    c["inherent_gaps"], c["actionable_gaps"] = c["actionable_gaps"], []
                    if group == "fortiadc":
                        reason = "factory-provenance-unproven"
                        c["inherent_gaps"][0]["reason"] = reason
                        partial["rule_status"][rule]["reason"] = reason
                        self.check_collection(group, partial, valid=True)
                        self.reject_complete_with_gap(group, partial)
                    else:
                        self.check_collection(group, partial, failed_check="factory ==")

    def reject_complete_with_gap(self, group, partial):
        bad = deepcopy(partial)
        bad["evaluation_complete"] = bad["coverage"]["complete"] = True
        self.check_collection(group, bad, failed_check="complete is not bool(gaps)")

    def test_counters_with_an_unchanged_sum(self):
        optional = "fortios.aaa.external-login"
        rules = {"fortios.mgmt.idle-timeout": "pass", optional: "not_evaluated"}
        for gaps in ((), [optional]):
            with self.subTest(gaps=gaps):
                c = coverage(rules, gaps)
                if gaps:
                    c["actionable_gaps"][0]["reason"] = "admin-visibility-unproven"
                report = dict(evaluation_complete=not gaps, coverage=c)
                self.check_collection("fortios-60f", report, valid=True)
                c["counts"].update(not_evaluated=0, unsupported=1)
                self.check_collection("fortios-60f", report, failed_check='counts["unsupported"]')

    def check_collection(self, group, report, *, valid=False, failed_check=None):
        role, tool = {"fortios-60f": ("firewall", "audit_collect"), "fabric-engine": ("fabric-engine", "audit_collect"),
                      "fortiadc": ("adc", "auditor collect")}[group]
        change = self.tool(tool, lambda data: data.update(deepcopy(report)))
        if not valid:
            self.reject(group, role + ".collect", change, "coverage", failed_check=failed_check)
            return
        self.use(group)
        self.fake.mutate = lambda v, tool, args, data: change(tool, args, data) or data
        protocol, error, _ = self.run_group(group)
        self.assertIsNone(error, error)
        return [r for r in protocol["steps"] if r["step"] == role + ".collect"]

    def test_scope_gates_are_platform_specific(self):
        for group, gate, rule in (
                ("fortios-60f", "fortios.scope.vdom-unsupported", "fortios.mgmt.idle-timeout"),
                ("fortiadc", "fortiadc.scope.unsupported-version", "fortiadc.tls.legacy-versions"),
                ("fortiadc", "fortiadc.scope.vdom-unsupported", "fortiadc.tls.legacy-versions")):
            outcomes = {gate: "fail", rule: "not_evaluated"}
            c = coverage(outcomes, [rule])
            c["counts"].update(not_evaluated=0, unsupported=1)
            report = dict(evaluation_complete=False, coverage=c)
            if group == "fortiadc":
                report["rule_status"] = rule_status(outcomes)
                report["rule_status"][rule].update(status="unsupported", required=True, reason=gate)
            with self.subTest(gate=gate):
                self.check_collection(group, report)
                c["actionable_gaps"][0]["reason"] = gate
                self.check_collection(group, report, valid=True)
                self.check_collection("fabric-engine", report)
                c["counts"].update(not_evaluated=1, unsupported=0)
                self.check_collection(group, report)

    def test_gate_must_explain_all_blocked_rules(self):
        gate, first, second = "fortios.scope.vdom-unsupported", "fortios.mgmt.idle-timeout", "fortios.ref.dangling"
        c = coverage({gate: "fail", first: "not_evaluated", second: "not_evaluated"}, [first, second])
        c["counts"].update(not_evaluated=0, unsupported=2)
        for gap in c["actionable_gaps"]:
            gap["reason"] = gate
        # The FortiOS gate finding is itself a scope marker in both releases.
        c["actionable_gaps"].append(dict(rule_id=gate, reason="snapshot-incomplete"))
        report = dict(evaluation_complete=False, coverage=c)
        self.check_collection("fortios-60f", report, valid=True)
        with self.subTest(case="wrong reason"):
            c["actionable_gaps"][1]["reason"] = "permission-denied"
            self.check_collection("fortios-60f", report)
        with self.subTest(case="missing gap"):
            c["actionable_gaps"].pop(1)
            self.check_collection("fortios-60f", report)

    def test_a_finding_cannot_block_other_rules(self):
        for failed in ("fortios.mgmt.idle-timeout", "fortiadc.scope.unsupported-version"):
            rule = "fortios.mgmt.default-admin-account"
            c = coverage({failed: "fail", rule: "not_evaluated"}, [rule])
            c["counts"].update(not_evaluated=0, unsupported=1)
            c["actionable_gaps"][0]["reason"] = failed
            with self.subTest(failed=failed):
                self.check_collection("fortios-60f", dict(evaluation_complete=False, coverage=c))

    def test_coverage_labels(self):
        """A rule that was not evaluated is named in the protocol, also when the evaluation is complete."""
        for gaps, label in (((), "complete"), (["fortios.aaa.external-login"], "partial")):
            rules = {"fortios.mgmt.idle-timeout": "pass", "fortios.aaa.external-login": "not_evaluated"}
            c = coverage(rules, gaps)
            if gaps:
                c["actionable_gaps"][0]["reason"] = "admin-visibility-unproven"
            steps = self.check_collection("fortios-60f", dict(evaluation_complete=not gaps, coverage=c), valid=True)
            self.assertEqual([(r["evaluation"], r["not_evaluated"]) for r in steps], [(label, 1)] * 2)

    def test_delegated_gap_reasons_belong_to_their_rule(self):
        for group, rule, other, reason, other_reason in (
                ("fortios-60f", "fortios.mgmt.idle-timeout", "fortios.mgmt.default-admin-account",
                 "value-not-numeric", "admin-visibility-unproven"),
                ("fabric-engine", "fabric-engine.mgmt.telnet-enabled", "fabric-engine.time.ntp-unsynchronized",
                 "section-incomplete", "permission-denied")):
            c = coverage({rule: "not_evaluated", other: "not_evaluated"}, [rule, other])
            report = dict(evaluation_complete=False, coverage=c)
            gap, second = c["actionable_gaps"]
            gap["reason"], second["reason"] = reason, other_reason
            self.check_collection(group, report, valid=True)
            for bad in ([second], [dict(gap, rule_id=other), dict(second, rule_id=rule)],
                        [dict(gap, rule_id=[]), second],
                        *([dict(gap, reason=value), second] for value in (
                            "unrecognized", " ", "factory-provenance-unproven", "snapshot-incomplete"))):
                with self.subTest(group=group, gaps=bad):
                    c["actionable_gaps"] = bad
                    self.check_collection(group, report)

    def test_cli_gaps_match_required_rule_status_before_projection(self):
        first, second, optional = ("fortiadc.tls.legacy-versions", "fortiadc.tls.factory-certificate",
                                   "fortiadc.tls.certificate-expiry")
        outcomes = dict.fromkeys((first, second, optional), "not_evaluated")
        report = dict(evaluation_complete=False, coverage=coverage(outcomes, [first, second]),
                      rule_status=rule_status(outcomes))
        for gap, reason in zip(report["coverage"]["actionable_gaps"], ("permission-denied", "truncated")):
            gap["reason"] = reason
            report["rule_status"][gap["rule_id"]].update(required=True, reason=reason)
        self.check_collection("fortiadc", report, valid=True)
        for index, change in enumerate((
                lambda gaps, states: gaps.append(gaps[0]), lambda gaps, states: gaps.pop(),
                lambda gaps, states: gaps[1].update(rule_id=optional),
                lambda gaps, states: gaps[0].update(reason=""),
                lambda gaps, states: gaps[0].update(reason=None),
                lambda gaps, states: gaps[0].update(reason="truncated"),
                lambda gaps, states: states[first].update(status="unsupported"),
                lambda gaps, states: states[first].update(status="evaluated"),
                lambda gaps, states: states[first].update(required=False),
                lambda gaps, states: states[optional].update(required=True),
                lambda gaps, states: states.pop(first))):
            bad = deepcopy(report)
            change(bad["coverage"]["actionable_gaps"], bad["rule_status"])
            with self.subTest(case=index):
                self.check_collection("fortiadc", bad)
        self.reject("fortiadc", "adc.collect", self.tool("auditor collect", drop("rule_status")), "coverage")

    def test_inherent_gaps_only_cover_factory_provenance(self):
        for rule in ("fortiadc.tls.factory-certificate", "fortiadc.tls.legacy-versions"):
            for reason in ("factory-provenance-unproven", "factory-provenance-unproven:detail"):
                c = coverage({rule: "not_evaluated"})
                gap = dict(rule_id=rule, reason=reason)
                c.update(complete=False, inherent_gaps=[gap])
                report = dict(evaluation_complete=False, coverage=c, rule_status={
                    rule: dict(status="not-evaluated", reason=reason, required=True)})
                with self.subTest(rule=rule, reason=reason):
                    with self.subTest(kind="inherent"):
                        self.check_collection("fortiadc", report, valid=rule.endswith("factory-certificate"))
                    with self.subTest(kind="overlap"):
                        c["actionable_gaps"] = [gap]
                        self.check_collection("fortiadc", report)
                    with self.subTest(kind="actionable"):
                        c["inherent_gaps"] = []
                        self.check_collection("fortiadc", report)

    def test_incomplete_snapshot_is_a_gap_of_its_marker(self):
        marker = dict(rule_id="fortios.snapshot.incomplete", reason="snapshot-incomplete")
        c = coverage({"fortios.mgmt.idle-timeout": "pass"})
        c.update(complete=False, actionable_gaps=[marker])
        report = dict(evaluation_complete=False, coverage=c)
        self.check_collection("fortios-60f", report, valid=True)
        for bad in (dict(marker, reason="other"), dict(marker, rule_id="fortiadc.snapshot.incomplete"),
                    dict(marker, rule_id="fortios.mgmt.idle-timeout"), dict(marker, rule_id="unknown")):
            with self.subTest(bad=bad):
                c["actionable_gaps"] = [bad]
                self.check_collection("fortios-60f", report)

    def test_cli_snapshot_marker_requires_its_finding(self):
        rule = "fortiadc.tls.legacy-versions"
        reason = "snapshot-incomplete"
        c = coverage({rule: "not_evaluated"}, [rule])
        marker = "fortiadc.snapshot.incomplete"
        c["actionable_gaps"][0]["reason"] = reason
        c["actionable_gaps"].append(dict(rule_id=marker, reason=reason))
        report = dict(evaluation_complete=False, coverage=c, findings=[dict(rule_id=marker)],
                      rule_status={rule: dict(status="not-evaluated", required=True, reason=reason)})
        self.check_collection("fortiadc", report, valid=True)
        with self.subTest(missing="finding"):
            self.check_collection("fortiadc", dict(report, findings=[]))
        with self.subTest(missing="gap"):
            c["actionable_gaps"].pop()
            self.check_collection("fortiadc", report)

    def test_run_id_of_a_collection(self):
        for value in (0, -1, True, None):
            self.reject("fortios-60f", "firewall.collect", self.tool("audit_collect", lambda d: d.update(run_id=value)),
                        "collect")

    # S4
    def test_invalid_interfaces(self):
        def duplicate(data):
            data["records"].append(dict(data["records"][0], name=" " + data["records"][0]["name"] + " "))
            data["coverage"]["parsed_records"] += 1
        common = [duplicate, lambda d: d["records"][0].update(name="  "), lambda d: d["records"][0].update(name=None),
                  lambda d: d["coverage"].update(parsed_records=True), lambda d: d["coverage"].update(parsed_records="2"),
                  lambda d: d["coverage"].update(parsed_records=float(len(d["records"]))),
                  lambda d: d["coverage"].update(parsed_records=len(d["records"]) + 1),
                  lambda d: d["coverage"].update(unparsed_lines=1), lambda d: d.update(unparsed=[{"line": 1}]),
                  *[lambda d, m=m: d["coverage"].update(complete=False, missing_fields=m) for m in (
                      [], ["oper_status"], ["trunk"], ["oper_status", "trunk", "vlan_id"])],
                  lambda d: d.update(target="other"),
                  lambda d: d.update(table="vlan")]
        fortinet = [lambda d: d["sources"][0].update(status="incomplete"),
                    lambda d: d["records"][0].update(oper_status="unknown"), lambda d: d.update(profile="exos"),
                    lambda d: d["sources"][0].update(query="other")]
        for group, step, cases in (("fortios-60f", "firewall.interfaces", common + fortinet),
                                   ("fortios-kit", "kit-fortiswitch.ports", common + fortinet),
                                   ("fabric-engine", "fabric-engine.interfaces", common)):
            for index, case in enumerate(cases):
                with self.subTest(step=step, case=index):
                    self.reject(group, step, lambda tool, args, data: case(data) if tool == "switch_read" and (
                        "managed_switch" in args) == (step == "kit-fortiswitch.ports") else None)
        # The error counters name the port in port.
        for case in (lambda d: d["records"][1].update(port=d["records"][0]["port"]), lambda d: d["records"][0].update(port=" "),
                     lambda d: d["coverage"].update(parsed_records=True)):
            self.reject("switch-engine", "switch-engine.interface_errors", self.tool("switch_read", case))

    def test_interface_unparsed_counts_are_integer_zeros(self):
        check = self.scenario["check_table"]
        for opaque in (False, True):
            data = dict(ok=True, target="switch", table="interface", status="ok", has_more=False,
                        coverage=dict(complete=True, parsed_records=1, unparsed_lines=0))
            if opaque:
                data.update(strict_coverage="opaque", page=dict(counts=dict(records=1, unparsed=0)))
            else:
                data.update(records=[dict(name="port")], unparsed=[])
            check(data, "switch", "interface")
            for parent, key in ((data["coverage"], "unparsed_lines"),
                                (data["page"]["counts"] if opaque else data, "unparsed")):
                for value in (False, True, 0.0, "0", -1, 1, None, 0 if parent is data else []):
                    with self.subTest(opaque=opaque, key=key, value=value):
                        original = parent.pop(key)
                        if value is not None:
                            parent[key] = value
                        with self.assertRaises(ValueError):
                            check(data, "switch", "interface")
                    parent[key] = original

    def test_parsed_records_of_an_opaque_table(self):
        table_rows = self.scenario["table_rows"]
        opaque = lambda parsed: dict(status="ok", has_more=False, strict_coverage="opaque", page={"counts": {"records": 3, "unparsed": 0}},
                                     coverage={"complete": True, "parsed_records": parsed})
        self.assertIsNone(table_rows(opaque(3)))
        for parsed in (True, 3.0, 2, None):
            with self.assertRaisesRegex(ValueError, "rows"):
                table_rows(opaque(parsed))

    def test_mandatory_fields_that_are_missing(self):
        """The absence of a field, not only a wrong value (S4 and the reads of S24)."""
        cases = [("fortios-60f", "firewall.identity", self.query("system_status", drop(name)))
                 for name in ("ok", "target", "platform", "query", "rc", "complete", "untrusted_device_output")]
        for group, step in (("fortios-60f", "firewall.interfaces"), ("fortios-60f", "fortiswitch.fortilink"),
                            ("fortios-kit", "kit-ha.interfaces"), ("fortios-kit", "kit-fortiswitch.ports"),
                            ("fabric-engine", "fabric-engine.interfaces")):
            managed = step in ("fortiswitch.fortilink", "kit-fortiswitch.ports")
            for change in (*map(drop, ("ok", "target", "table", "status", "has_more", "unparsed", "records", "coverage")),
                           *(drop(name, "coverage") for name in ("complete", "parsed_records", "unparsed_lines"))):
                cases.append((group, step, lambda tool, args, data, change=change, managed=managed: change(data)
                              if tool == "switch_read" and ("managed_switch" in args) == managed else None))
        for change in (drop("profile"), drop("sources"), drop("missing_fields", "coverage"), drop("query", "sources", 0),
                       drop("status", "sources", 0), drop("name", "records", 0), drop("oper_status", "records", 0)):
            cases.append(("fortios-60f", "firewall.interfaces", self.tool("switch_read", change)))
        cases += [("fortiadc", "adc.identity", self.query("system_status", drop(name))) for name in ("ok", "platform")]
        cases += [("switch-engine", "switch-engine.interface_errors", self.tool("switch_read", drop(name)))
                  for name in ("status", "has_more")]
        cases += [("switch-engine", "switch-engine.history", self.tool("history_capture", drop(name)))
                  for name in ("ok", "status")]
        cases += [("fortios-kit", "kit-ha.extender_list", self.query("extender_list", drop(name)))
                  for name in ("status", "untrusted_device_output", "firmware_support", "fortiextender_serials")]
        cases += [("fortios-kit", "kit-ha.extender_firmware.1", self.query("extender_firmware", change)) for change in (
            drop("status"), drop("untrusted_device_output"), drop("firmware_support"), drop("fortiextender_firmware"),
            *(drop(name, "fortiextender_firmware") for name in ("serial", "model_code", "identity_check", "image",
                                                                "version", "build", "hardware_version")))]
        cases += [("fortios-60f", "firewall.collect", self.tool("audit_collect", drop(*path))) for path in (
            ("ok",), ("device",), ("run_id",), ("evaluation_complete",), ("coverage",), ("complete", "coverage"),
            *((name, "coverage") for name in ("counts", "outcomes", "rule_outcomes", "inherent_gaps", "actionable_gaps")),
            *((name, "coverage", "counts") for name in ("evaluated", "not_evaluated", "unsupported")))]
        for index, (group, step, change) in enumerate(cases):
            with self.subTest(step=step, case=index):
                self.reject(group, step, change)
        candidate = [("fortios-60f", "firewall.before", self.tool("config_read", drop(name))) for name in (
            "ok", "target", "platform", "section", "redaction", "capture_complete", "untrusted_device_output")]
        candidate += [("fortiadc", "adc.apply", self.tool("admin_apply", drop(name))) for name in (
            "op", "device", "table", "key", "result", "status", "request_id", "change_id", "differences",
            "differences_total")]
        candidate += [("fortiadc", "adc.undo", self.tool("admin_undo", drop(name))) for name in (
            "op", "device", "table", "key", "result", "status", "request_id", "change_id", "differences",
            "differences_total")]
        candidate += [("fortiadc", "adc.plan", self.tool("admin_preview", drop(name))) for name in (
            "op", "device", "table", "key", "result", "plan_sha256", "firmware_support", "approval")]
        candidate += [("fortios-60f", "fortiswitch.apply", lambda tool, args, data, change=drop(name): change(data)
                       if tool == "admin_apply" and args["table"] == "port-bounce" else None)
                      for name in ("op", "table", "key", "result", "status")]
        for index, (group, step, change) in enumerate(candidate):
            with self.subTest(step=step, case=index):
                self.reject(group, step, change, version=RC)

    def test_opaque_table_without_its_counts(self):
        """The strict table of Fabric Engine has no unparsed lines, only their count."""
        for change in (drop("unparsed", "page", "counts"), lambda d: d["page"]["counts"].update(unparsed=1),
                       drop("counts", "page"), drop("page"), drop("has_more")):
            self.use("fabric-engine")
            self.fake.disclosure = {"fabric-engine": "strict"}
            self.fake.mutate = lambda v, tool, args, data: change(data) or data if tool == "switch_read" else data
            protocol, error, failed = self.run_group("fabric-engine")
            self.assertEqual(failed, ["fabric-engine.interfaces"], error)

    # interfaces, parser and plan of the 1.0.24 scenario on both versions
    def test_every_step_of_the_1024_scenario_has_its_counterpart(self):
        """The steps come from the 1.0.24 scenario itself, the counterparts from the recorded run, on the same versions."""
        steps = runpy.run_path(str(ACCEPTANCE / "live-1.0.24" / "scenario.py"))
        counterpart = {
            "standalone.status": "firewall.identity", "standalone.interfaces": "firewall.interfaces",
            "pair.status": "kit-ha.identity", "pair.interfaces": "kit-ha.interfaces", "pair.ha": "kit-ha.ha",
            "pair.list": "kit-ha.extender_list", "pair.firmware.1": "kit-ha.extender_firmware.1",
            "pair.firmware.2": "kit-ha.extender_firmware.2", "standalone.collect": "firewall.collect",
            "standalone.plan": "firewall.plan", "approval": "firewall.approval", "apply": "firewall.apply",
            "readback": "firewall.readback", "undo-plan": "firewall.undo-plan", "undo": "firewall.undo",
            "restore-readback": "firewall.after"}
        protocol, error = self.run_scenario()
        self.assertIsNone(error, protocol)
        passed = {(r["version"], r["step"]) for r in protocol["steps"] if r["status"] == "PASS"}
        for version, names in ((OLD, steps["COMMON"]), (RC, steps["CANDIDATE"])):
            for name in names:
                self.assertIn((version, counterpart[name]), passed)
        self.assertEqual(set(counterpart), set(steps["CANDIDATE"]))

    def test_interfaces_of_the_pair_are_compared(self):
        def state(version, tool, args, data):
            if version == RC and tool == "switch_read" and "managed_switch" not in args:
                data["records"][0]["oper_status"] = "down"
            return data

        def text_only(version, tool, args, data):
            if version == RC and tool == "switch_read" and "managed_switch" not in args:
                data["sources"][0]["content_sha256"] = "0" * 64
            return data
        for group, step in (("fortios-kit", "kit-ha.interfaces"), ("fortios-60f", "firewall.interfaces")):
            for mutate in (state, text_only):
                self.use(group)
                self.fake.mutate = mutate
                protocol, error, failed = self.run_group(group)
                self.assertEqual((str(error), failed), ("undeclared difference", [step]))
        calls = [c for c in self.fake.calls if c[1] == "admin_apply"]
        self.assertEqual(calls, [])

    def test_plan_of_the_standalone_firewall_is_compared(self):
        for change in ({"plan_sha256": "f" * 64}, {"commands": ["config firewall address"]}):
            self.use("fortios-60f")
            self.fake.mutate = lambda v, tool, args, data: dict(data, **change) \
                if (v, tool) == (RC, "admin_preview") and args["table"] == "firewall address" else data
            protocol, error, failed = self.run_group("fortios-60f")
            self.assertEqual((str(error), failed), ("undeclared difference", ["firewall.plan"]))
            self.assertEqual(self.sent("admin_apply"), [])
        self.assertEqual([c[1] for c in self.fake.calls if c[0] == OLD and c[1].startswith("admin_")], ["admin_preview"])
        for name, change in (("firmware", {"firmware": "7.6.8 build3744"}), ("approval", {"approval": {}})):
            with self.subTest(old=name):
                self.reject("fortios-60f", "firewall.plan", self.tool("admin_preview", lambda d: d.update(change)))

    def test_parser_probe(self):
        self.use("fortios-60f")
        protocol, error, _ = self.run_group("fortios-60f")
        self.assertIsNone(error, protocol)
        self.assertEqual([(r["parser"], r["support"], r["rows"]) for r in protocol["steps"]
                          if r["step"] == "firewall.interfaces"], [("physical", "tested", 2)] * 2)
        self.assertEqual([(a[-6], a[-3:]) for a in self.fake.probes],
                         [(self.config[v]["image"], ["FortiGate-60F", "7.6.9", "3752"]) for v in (OLD, RC)])
        self.assertTrue(all({"--pull=never", "--network=none", "--read-only", "--cap-drop=ALL"} <= set(a)
                            for a in self.fake.probes))
        for change in ({"parser": "physical_v8"}, {"support": "untested"}, {"version": "1.0.23"}, None):
            for group, step in (("fortios-60f", "firewall.interfaces"), ("fortios-kit", "kit-ha.interfaces")):
                self.use(group)
                self.fake.probed = lambda v, reply: change and dict(reply, **change) if v == RC else reply
                protocol, error, failed = self.run_group(group)
                self.assertEqual((str(error), failed), ("parser probe", [step]))

    # N5
    def test_undo_reply_of_another_change(self):
        for change in ({"change_id": "   "}, {"request_id": "undo-" + "3" * 32}, {"request_id": None}, {"key": "other"},
                       {"table": "other"}, {"device": "other"}):
            for group, role in LostReply.REVERSIBLE:
                with self.subTest(group=group, change=change):
                    protocol = self.reject(group, role + ".undo", self.tool("admin_undo", lambda d: d.update(change)),
                                           None, RC)
                    self.assertEqual(protocol["restoration"][role], "unverified")

    def test_undo_reply_with_the_change_id_of_the_original(self):
        applied = {}

        def change(tool, args, data):
            if tool == "admin_apply":
                applied["id"] = data["change_id"]
            elif tool == "admin_undo":
                data["change_id"] = applied["id"]
        protocol = self.reject("fortiadc", "adc.undo", change, "undo change", RC)
        self.assertEqual(protocol["restoration"], {"adc": "unverified"})

    def test_apply_reply_of_another_change_never_reaches_the_undo(self):
        for change in ({"change_id": "   "}, {"request_id": "other"}, {"key": "other"}, {"device": "other"},
                       {"op": "delete"}, {"op": None}):
            with self.subTest(change=change):
                protocol = self.reject("fortiadc", "adc.apply", self.tool("admin_apply", lambda d: d.update(change)),
                                       None, RC)
                self.assertEqual(protocol["restoration"], {"adc": "unverified"})
                self.assertEqual(self.sent("admin_undo_preview", "admin_undo"), [])

    def test_plan_of_another_object(self):
        for change in ({"key": "other"}, {"table": "other"}, {"platform": "fortiadc"}, {"firmware": "7.6.8 build3744"}):
            for tool, step in (("admin_preview", "firewall.plan"), ("admin_undo_preview", "firewall.undo-plan")):
                with self.subTest(change=change, tool=tool):
                    self.reject("fortios-60f", step, self.tool(tool, lambda d: d.update(change)), "plan object",
                                OLD if tool == "admin_preview" else RC)

    def test_approval_of_the_plan(self):
        for approval in ({}, {"preview_id": None, "approve_command": self.scenario["APPROVE"] + "None"},
                         {"status": "not-required"}):
            with self.subTest(approval=approval):
                self.reject("fortiadc", "adc.plan", self.tool("admin_preview", lambda d: d.update(
                    approval=dict(d["approval"], **approval) if approval else {})), "approval command", RC)

    # Reads
    def test_status_of_the_fortigates(self):
        for group, role, mode in (("fortios-60f", "firewall", "standalone"), ("fortios-kit", "kit-ha", "a-p, primary")):
            for change in (lambda t: t + "\nCurrent HA mode: other\n",
                           lambda t: t.replace(f"Current HA mode: {mode}", "Current HA mode: x"),
                           lambda t: t.replace("Serial-Number:", "Serial:"),
                           lambda t: t + "\nVersion: FortiGate-40F v7.6.9,build3752\n"):
                with self.subTest(role=role):
                    self.reject(group, role + ".identity", self.query("system_status", lambda d: d.update(
                        untrusted_device_output=change(d["untrusted_device_output"]))), "identity")

    def test_ssh_reply_of_another_platform_or_exit_status(self):
        for change in ({"platform": "exos"}, {"rc": 1}, {"warnings": [{"code": "firmware_untested"}]}, {"offset": 10}):
            with self.subTest(change=change):
                self.reject("fortios-60f", "firewall.identity", self.query("system_status", lambda d: d.update(change)))

    def test_extenders(self):
        firmware = lambda **values: lambda d: d["fortiextender_firmware"].update(values)
        for name, step, cases in (
                ("extender_list", "extender_list", [
                    lambda d: d["firmware_support"].update(status="untested"), lambda d: d.update(untrusted_device_output="x"),
                    lambda d: d.update(fortiextender_serials=[SERIALS[0]] * 2)]),
                ("extender_firmware", "extender_firmware.1", [
                    lambda d: d["firmware_support"].update(status="untested"), lambda d: d.update(untrusted_device_output="x"),
                    firmware(serial=SERIALS[1]), firmware(model_code="E21F"), firmware(identity_check="x"),
                    firmware(version="8.0.2"), firmware(build=59), firmware(hardware_version=""), firmware(image="x")])):
            for index, case in enumerate(cases):
                with self.subTest(step=step, case=index):
                    self.reject("fortios-kit", "kit-ha." + step, self.query(name, case))

    def test_private_input(self):
        for serials in ([SERIALS[0], SERIALS[1], SERIALS[1]], ["FXE11F", "X" * 16]):
            self.use("fortios-kit")
            self.config["devices"]["kit-ha"]["extender_serials"] = serials
            self.assertEqual(str(self.run_group("fortios-kit")[1]), "two extenders")
        self.use("fabric-engine")
        self.config["devices"]["fabric-4220"]["target"] = self.config["devices"]["fabric-engine"]["target"]
        self.assertEqual(str(self.run_group("fabric-engine")[1]), "one device in two roles")
        self.assertEqual(self.fake.calls, [])

    def test_a_step_without_a_baseline_or_a_missing_step_fails(self):
        protocol, error = self.run_scenario()
        self.assertIsNone(error, protocol)
        complete = self.scenario["Scenario"].complete
        for version, step in ((OLD, "firewall.collect"), (RC, "adc.collect"), (RC, "fabric-engine.undo-save"),
                              (RC, "kit-ha.extender_firmware.2"), (OLD, "fabric-engine-vm.identity")):
            with self.subTest(step=step):
                steps = [r for r in protocol["steps"] if (r["version"], r["step"]) != (version, step)]
                holder = type("Holder", (), {"protocol": dict(protocol, steps=steps), "config": self.config})()
                with self.assertRaisesRegex(ValueError, "required device without result"):
                    complete(holder)
        scenario = self.scenario["Scenario"](self.config, self.fake, {})
        scenario.version = RC
        with self.assertRaisesRegex(ValueError, "no result of 1.0.24"):
            scenario.verify({"step": "adc.identity"}, dict(tool="ssh_read", family="fortiadc"), {})

    # Last Reboot
    def last_reboot(self, old, new):
        self.use("fortiadc")
        line = re.search(r"(?m)^Last Reboot:.*$", text("adc"))[0]
        moment = re.search(r"\w{3} \w{3} .*", line)[0]

        def mutate(version, tool, args, data):
            if args.get("query") == "system_status":
                data["untrusted_device_output"] = data["untrusted_device_output"].replace(
                    moment, old if version == OLD else new)
            return data
        self.fake.mutate = mutate
        return self.run_group("fortiadc")

    def test_last_reboot_moves_by_a_second(self):
        # Measured on FortiADC 7.6.8 without a restart: the device derives the time from its uptime.
        for old, new in (("Tue Dec 22 02:40:33 PST 2026", "Tue Dec 22 02:40:34 PST 2026"),
                         ("Tue Dec 22 02:40:00 PST 2026", "Tue Dec 22 02:39:59 PST 2026"),
                         ("Tue Dec 22 02:40:33 PST 2026", "Tue Dec 22 02:40:35 PST 2026")):
            protocol, error, _ = self.last_reboot(old, new)
            self.assertIsNone(error, protocol)
            self.assertEqual(len({r["sha256"] for r in protocol["steps"] if r["step"] == "adc.identity"}), 1)

    def test_restart_between_the_reads_is_a_difference(self):
        for new in ("Tue Dec 22 02:45:33 PST 2026", "Tue Dec 22 02:40:36 PST 2026", "Tue Dec 22 02:40:30 PST 2026",
                    "Tue Dec 22 02:40:33 CET 2026", "unknown"):
            protocol, error, failed = self.last_reboot("Tue Dec 22 02:40:33 PST 2026", new)
            self.assertEqual((str(error), failed), ("undeclared difference", ["adc.identity"]))
            self.assertEqual(protocol["differences"], ["adc.identity"])

    def test_every_last_reboot_line_is_compared(self):
        first, second = "Tue Dec 22 02:40:33 PST 2026", "Tue Dec 22 01:00:00 PST 2026"
        both = first + "\nLast Reboot: "
        for new, passes in ((both + "Tue Dec 22 01:00:02 PST 2026", True), (both + "Tue Dec 22 01:00:03 PST 2026", False),
                            (both + "Tue Dec 22 05:00:00 PST 2026", False), (first, False)):
            with self.subTest(new=new):
                protocol, error, failed = self.last_reboot(both + second, new)
                self.assertEqual((error is None, failed), (passes, [] if passes else ["adc.identity"]), error)

    # N4
    def test_temporary_directory_inside_the_candidate(self):
        with unittest.mock.patch.object(tempfile, "tempdir", str(ROOT)):
            self.setUp()
        self.assertFalse(Path(self.tmp.name).resolve().is_relative_to(ROOT))
        protocol, error = self.run_scenario()
        self.assertIsNone(error, protocol)
        path, _ = self.scenario["write_report"](Path(self.tmp.name) / "out", protocol, self.config)
        self.assertTrue(path.is_file())


if __name__ == "__main__":
    unittest.main()
