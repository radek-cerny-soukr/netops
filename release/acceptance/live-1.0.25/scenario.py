"""Serial live parity of 1.0.24 and 1.0.25 on the required lab devices.

Only fixed labels, counts, digests and declaration references enter the protocol. Expected
differences come only from the release declaration read by release/api_changes.py.

Run:   python3 -B release/acceptance/live-1.0.25/scenario.py run --group GROUP --config FILE --output DIR
Check: python3 -B release/acceptance/live-1.0.25/scenario.py check-report --config FILE --report FILE
"""
from contextlib import contextmanager
from copy import deepcopy
from datetime import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
RELEASE = HERE.parents[1]
ROOT = RELEASE.parent
if str(RELEASE) not in sys.path:
    sys.path.insert(0, str(RELEASE))
import api_changes  # noqa: E402  the only reader of expected differences

OLD, RC = "1.0.24", "1.0.25"
DECLARATION = ROOT / api_changes.declaration_path(OLD, RC)
HEX = r"[0-9a-f]{64}"

# Required devices of the release plan (6.4) and the read that proves their identity.
# fortiswitch and kit-fortiswitch are FortiLink switches read through their FortiGate (via).
DEVICES = {
    "firewall": dict(family="fortios", platform="fortinet", query="system_status",
                     identity=r"Version: FortiGate-60F v7\.6\.9,build3752\b", mode="standalone",
                     plan=dict(platform="fortios", firmware="7.6.9 build3752")),
    "fortiswitch": dict(family="fortiswitch", via="firewall"),
    "kit-ha": dict(family="fortios", platform="fortinet", query="system_status",
                   identity=r"Version: FortiGate-80F v8\.0\.3,build0253\b", mode="a-p, primary"),
    "kit-fortiswitch": dict(family="fortiswitch", via="kit-ha"),
    "adc": dict(family="fortiadc", platform="fortiadc", query="system_status",
                identity=r"Version:\s+FortiADC-\S+ v7\.6\.8,build0711\b"),
    "switch-engine": dict(family="exos", platform="exos", query="version",
                          identity=r"ExtremeXOS version 33\.7\.1\.6 33\.7\.1\.6-patch1-11\b"),
    "fabric-engine": dict(family="fabric_engine", platform="fabric_engine", query="version",
                          identity=r"SysDescr\s*: 5320-48T-8XE-FabricEngine \(9\.3\.3\.0\)"),
    "fabric-4220": dict(family="fabric_engine", platform="fabric_engine", query="version",
                        identity=r"SysDescr\s*: 4220-12P-4X-FabricEngine \(9\.3\.3\.0\)"),
}
REQUIRED = tuple(DEVICES)
# Supplements: checked when configured, never required.
OPTIONAL = {
    "fabric-engine-vm": dict(family="fabric_engine", platform="fabric_engine", query="version",
                             identity=r"SysDescr\s*: \S+ \(9\.3\.1\.0\)"),
    "fabric-engine-vm-b": dict(family="fabric_engine", platform="fabric_engine", query="version",
                               identity=r"SysDescr\s*: \S+ \(9\.3\.1\.0\)"),
    "switch-engine-vm": dict(family="exos", platform="exos", query="version",
                             identity=r"ExtremeXOS version 33\.6\.1\.14\b"),
}
# One live task per OS (release plan 6.4): a run with a group reads and changes only these roles.
GROUPS = {
    "fortios-60f": ("firewall", "fortiswitch"),
    "fortios-kit": ("kit-ha", "kit-fortiswitch"),
    "fortiadc": ("adc",),
    "switch-engine": ("switch-engine", "switch-engine-vm"),
    "fabric-engine": ("fabric-engine", "fabric-4220", "fabric-engine-vm", "fabric-engine-vm-b"),
}
# The steps of each role. A run passes only when every step of its roles passed, in this order.
READ_STEPS = {
    "firewall": ("identity", "interfaces", "dhcp_reservations", "collect"),
    "fortiswitch": ("fortilink", "collect"),
    "kit-ha": ("identity", "interfaces", "ha", "extender_list", "extender_firmware.1", "extender_modem_status.1",
               "extender_firmware.2", "extender_modem_status.2", "ap", "collect"),
    "kit-fortiswitch": ("ports",),
    "adc": ("identity", "interfaces", "collect"),
    "switch-engine": ("identity", "interface_errors", "history", "collect"),
    "fabric-engine": ("identity", "interfaces", "collect"),
    "fabric-4220": ("identity", "interfaces"),
}
# The Admin plan of the standalone FortiGate is compared between the versions, so 1.0.24 makes it too (preview only).
BASELINE_STEPS = {"firewall": ("plan",)}
UNDO_STEPS = ("before", "plan", "approval", "apply", "readback", "undo-plan", "undo", "after")
ACTION_STEPS = ("before", "plan", "approval", "apply", "after")
CANDIDATE_STEPS = {
    "firewall": UNDO_STEPS, "adc": UNDO_STEPS, "switch-engine": UNDO_STEPS,
    "fabric-engine": ("before", "plan", "approval", "apply", "readback", "save-plan", "save-approval", "save",
                      "undo-plan", "undo", "undo-save-plan", "undo-save-approval", "undo-save", "after"),
    "fortiswitch": ACTION_STEPS, "kit-fortiswitch": ACTION_STEPS, "fabric-4220": ("plan",),
}
# Switched off for this release: never configured, never read.
FORBIDDEN = re.compile(r"X670|\b7720\b|7720-", re.I)
FORBIDDEN_ROLES = ("x670g2", "x670-g2", "vsp7720", "7720")
# 4220 carries the ZoneFlex path: plan only, and never these ports.
PROTECTED_PORTS = {"fabric-4220": ("1/11", "1/12")}
WRITE_TOOLS = ("admin_apply", "admin_undo", "admin_changeset_apply", "admin_changeset_undo", "admin_submit",
               "admin_schema_apply", "admin_fabric_engine_pair_apply", "admin_fortios_maintenance", "admin_unblock")
# Inventory 6: seconds between two device operations and the SSH session ceiling of each device.
# The scenario is serial, so at most one session is open; the ceiling documents the device limit.
SPACING = 2.0
LIMITS = {"fabric-engine": dict(sessions=8, spacing=2.0)}
# The six port-role rules of the 108E, confirmed live on both versions. The candidate must evaluate them (enforced on
# 1.0.25 only, 1.0.24 outcomes are recorded), and any difference between the versions must be declared.
PORT_ROLE_RULES = tuple("fortiswitch." + rule for rule in (
    "dhcp.trusted-access-port", "l2.access-default-vlan", "l2.storm-control-off",
    "lldp.auto-isl-on-access", "stp.access-port-stp-off", "stp.edge-without-bpdu-guard"))
UNPROVEN = ("not_evaluated", "port-role-unproven")
REVERSIBLE = ("firewall", "adc", "switch-engine", "fabric-engine")
REASON_CODE = re.compile(r"[a-z][a-z0-9_]{0,63}")
# The Auditor has delegated audit_collect only for FortiOS, Fabric Engine, Linux and Ruckus. FortiADC and Switch Engine
# collect in the running instance of each version (netops auditor collect --json); the compared receipt is the same
# projection as the delegated one, so the changed exos catalogue digest in rules_version stays outside it.
# The fortiswitch catalogue (port-role rules of the 108E) is collected only for an Auditor device of platform
# fortiswitch read through its FortiLink controller, in both versions never by the delegated audit_collect of the
# FortiGate: its instance collection names the Auditor device and the imported audit_intent policy of the 108E.
INSTANCE_COLLECT = ("adc", "switch-engine", "fortiswitch")
RECEIPT = ("device", "evaluation_complete", "coverage")
COLLECT_SECONDS = 900
AUDIT_POLICY = re.compile(r"/var/lib/netops/auditor/inputs/[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.policy\.json")
AUDIT_DEVICE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}")
# Proof of the restoration of each reversible operation, read on 1.0.25 only. FortiOS reads the whole section of the
# request table and finds the exact object in it: absent before, present with its values after the apply, and the
# section after the undo equal to the section before. FortiADC reads the named object: config_read refuses the whole
# table, and only the refusal -32602 with data.reason object-not-found proves that the object is absent. Switch
# Engine and Fabric Engine have no supported config_read of a VLAN section (EXOS accepts only section all with
# include_all, Fabric Engine no platform), so the proof is the Helper VLAN table of switch_read in both versions.
READBACK = {"firewall": "config_read", "adc": "config_object", "switch-engine": "vlan_table",
            "fabric-engine": "vlan_table"}
OBJECT_NOT_FOUND = "object-not-found"
FORTIOS_TABLE = "firewall address"
# The NAME column of the Fabric Engine VLAN table (show vlan basic) is 16 characters wide.
FABRIC_ENGINE_VLAN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,15}")
# Fabric Engine plans a change or an undo only while running and startup agree (exec_fabric_engine.plan_change), so the
# scenario saves the configuration through Admin after the apply and again after the undo.
STARTUP = "startup-config"
SAVE_SUFFIXES = {"save": "-save", "undo-save": "-undo-save"}
# netops_admin.state.REQUEST_NAME allows 64 characters; the longest suffix must still fit.
SAVE_REQUEST = re.compile(r"[A-Za-z0-9._:-]{8,54}")
# A write whose reply is lost is looked up by its request_id for STATUS_SECONDS, the longest Admin operation
# (device_read.ADMIN_SECONDS, the same sum of product limits). It is never sent again.
STATUS_SECONDS = 180 + 900 + 20 + 60
STATUS_POLL = 10
PORT_RECOVERY_SECONDS = 300
PORT_POLL = 10
INVALID_PARAMS = -32602
# Admin table and default port of each one-shot action; devices.<role>.port of the private input names another port.
ONE_SHOT = {"fortiswitch": ("port-bounce", "port2"), "kit-fortiswitch": ("poe-cycle", "port3")}
SWITCH_PORT = re.compile(r"port[1-9][0-9]{0,2}")
APPROVE = "docker compose exec netops netops admin approve "
# FortiOS prints no trunk and no VLAN in its interface tables, so the product names exactly these fields as missing.
FORTIOS_MISSING = ["trunk", "vlan_id"]
# switch_read exposes the parsed rows but not the selected function. Resolve the registered parser of the physical
# interfaces for the verified identity in the pinned image of each version, offline (as the 1.0.24 scenario).
PROBED = {"firewall": ("FortiGate-60F", "7.6.9", "3752"), "kit-ha": ("FortiGate-80F", "8.0.3", "0253")}
PROBE = """
import json, sys
from netops import __version__
from netops_core import platforms, tested
from netops_helper import tables
model, version, build = sys.argv[1:]
parser = tables.QUERY_PARSERS["fortinet", "interface", "physical_interfaces"]
if hasattr(parser, "select"):
    parser = parser.select(platforms.device_identity("fortios", version, model, build=build))
support = tested.device_firmware("fortios", version + " build" + build, model)
print(json.dumps(dict(version=__version__, parser=parser.__name__, support=support["status"])))
"""
# Volatile values. Everything else, including field presence and order of arrays, stays significant.
VOLATILE_KEYS = ("captured_at", "run_id", "content_sha256", "total_bytes", "returned_bytes", "elapsed_ms",
                 "preview_id", "approve_command", "change_id", "request_id")
# Times of one device read, volatile only in the source records (sources[*]) of a Helper reply, for example the
# normalized identity and the switch_read tables of Fabric Engine in the standard disclosure mode.
SOURCE_TIMES = ("started_at", "finished_at")
# Sources without counters or times: the digest of the device text stays significant (as in the 1.0.24 scenario).
STABLE_SOURCES = ("physical_interfaces",)
# Load measurements that `get extender sys-info` prints with the firmware (fortiextender_firmware.fields).
EXTENDER_LOAD = ("cpu_usage", "mem_usage", "temperature")
VOLATILE_TEXT = (
    (r"(?m)^(System time|Cluster uptime|Cluster state change time|Cluster Uptime): [^\r\n]+", r"\1: *"),
    (r"(?m)^([A-Za-z][A-Za-z0-9 /-]*): \d+\.\d+\(\d{4}-\d{2}-\d{2} \d{2}:\d{2}\)(?=\r?$)", r"\1: *"),
    (r"\(updated \d+ seconds? ago\)", "(updated *)"),
    (r"\bsessions=\d+, average-cpu-user/nice/system/idle=(?:\d+%/){3}\d+%, memory=\d+%", "usage=*"),
    (r"(rx-bytes/packets/dropped/errors=)\d+/\d+/(\d+/\d+), tx=\d+/\d+/(\d+/\d+)", r"\1*/*/\2, tx=*/*/\3"),
    (r"(?m)^(\s*Command Execution Time:) [^\r\n]+", r"\1 *"),
    (r"(?m)^(System Time:|Uptime:|System Up Time:|Last Reboot:)\s*[^\r\n]+", r"\1 *"),
)
# FortiADC derives the time of its last reboot from the uptime, so it moves by a second between two reads without a
# restart. The text is volatile (above); verify compares the times, so a restart between the versions still fails.
LAST_REBOOT = re.compile(r"(?m)^Last Reboot:\s*([^\r\n]*?)\s*$")
REBOOT_TIME = re.compile(r"\w{3} (\w{3})\s+(\d{1,2}) (\d\d:\d\d:\d\d) (\S+) (\d{4})")
REBOOT_SHIFT = 2
CHANGE_ID = re.compile(r"[0-9a-f]{32}")
SENSITIVE = re.compile(r"\bENC\s+\S|\bBearer\s+\S|-----BEGIN [^-]*PRIVATE KEY|"
                       r"\bset\s+(?:login-password|password|psk(?:secret)?|community|secret|token|api[_-]?key)\s+\S|"
                       r'"(?:login-password|password|psk(?:secret)?|community|secret|token|api[_-]?key)"\s*:', re.I)


class Refused(ValueError):
    """A request the scenario must never send."""


def require(condition, reason="scenario expectation failed"):
    if not condition:
        raise ValueError(reason)


def read_declaration(path=DECLARATION):
    """The single source of expected differences, validated by release/api_changes.py."""
    doc = api_changes.read(None, str(Path(path).resolve()))
    require(doc is not None and (doc["from"], doc["to"]) == (OLD, RC), "wrong declaration pair")
    return doc


def field(data, name):
    """A mandatory field of a reply. Its absence is an error, never a default value."""
    require(isinstance(data, dict) and name in data, "missing field " + name)
    return data[name]


def probe(image, version, role, run=subprocess.run):
    """The parser and the firmware support that the image of version selects for the FortiGate of role."""
    done = run(["docker", "run", "--rm", "--pull=never", "--network=none", "--read-only", "--cap-drop=ALL",
                "--user=51000:51000", "--entrypoint=python", image, "-IBc", PROBE, *PROBED[role]],
               capture_output=True, text=True, timeout=90)
    require(done.returncode == 0, "parser probe")
    evidence = {"parser": "physical", "support": "tested"}
    require(json.loads(done.stdout) == dict(evidence, version=version), "parser probe")
    return evidence


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def normalized(data):
    value = deepcopy(data)

    def walk(node, source=False):
        if isinstance(node, dict):
            for key in list(node):
                if source and key == "content_sha256" and node.get("query") in STABLE_SOURCES:
                    continue
                if key in VOLATILE_KEYS or source and key in SOURCE_TIMES:
                    node[key] = "*"
                elif key == "sources" and isinstance(node[key], list):
                    for item in node[key]:
                        walk(item, source=True)
                elif key == "fortiextender_firmware" and isinstance(node[key], dict):
                    fields = node[key].get("fields")
                    if isinstance(fields, dict):
                        fields.update((name, "*") for name in EXTENDER_LOAD if name in fields)
                    walk(node[key])
                elif key == "untrusted_device_output" and isinstance(node[key], str):
                    text = node[key]
                    for pattern, replacement in VOLATILE_TEXT:
                        text = re.sub(pattern, replacement, text)
                    node[key] = text
                else:
                    walk(node[key])
        elif isinstance(node, list):
            for item in node:
                walk(item)
    walk(value)
    return value


def last_reboot(data):
    """The time of every Last Reboot line of a reply, in order; each of them is masked in the compared text."""
    text = data.get("untrusted_device_output")
    return LAST_REBOOT.findall(text) if isinstance(text, str) else []


def same_reboot(old, new):
    """Two printed reboot times name one reboot: equal, or at most REBOOT_SHIFT seconds apart in one time zone."""
    if old == new:
        return True
    times = [REBOOT_TIME.fullmatch(value or "") for value in (old, new)]
    if None in times or times[0][4] != times[1][4]:
        return False
    try:
        first, second = (datetime.strptime(" ".join(m.group(1, 2, 3, 5)), "%b %d %H:%M:%S %Y") for m in times)
    except ValueError:
        return False
    return abs((first - second).total_seconds()) <= REBOOT_SHIFT


def same_reboots(old, new):
    """Every printed reboot time has its counterpart in the other reply."""
    return len(old) == len(new) and all(map(same_reboot, old, new))


def _drop(value, pointer):
    parts = [p.replace("~1", "/").replace("~0", "~") for p in pointer.lstrip("/").split("/")]
    node = value
    for part in parts[:-1]:
        if isinstance(node, dict) and part in node:
            node = node[part]
        elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        else:
            return
    last = parts[-1]
    if isinstance(node, dict):
        node.pop(last, None)
    elif isinstance(node, list) and last.isdigit() and int(last) < len(node):
        node[int(last)] = "*"


def renamed(item, old, new):
    """A platform rename (before/after result_platform) explains a difference only when renaming the platform of
    the 1.0.24 reply, and the normalized profile the candidate may add with the new name, removes it. Directional:
    only the old name leaves the 1.0.24 reply and only the new name the candidate reply, never the old one."""
    before, after = item["before"]["result_platform"], item["after"]["result_platform"]
    old, new = deepcopy(old), deepcopy(new)
    if not isinstance(old, dict) or not isinstance(new, dict) or old.get("platform") != before:
        return False
    old["platform"] = after
    for value, name in ((old, before), (new, after)):
        profile = value.get("normalized")
        if isinstance(profile, dict) and profile.get("profile") == name:
            profile.pop("profile")
            if not profile:
                value.pop("normalized")
    return canonical(old) == canonical(new)


def removed_firmware_warning(item, old, new):
    """The previous release alone warned about the newly tested connection build."""
    before, after = item["before"], item["after"]
    warnings = old.get("warnings")
    if not isinstance(warnings, list) or len(warnings) != 1 or not isinstance(warnings[0], dict):
        return False
    warning = warnings[0]
    return (before["status"] == "untested" and after["status"] == "tested"
            and warning.get("code") == "firmware_untested" and warning.get("target") == old["target"]
            and warning.get("platform") == old["platform"]
            and warning.get("device_version") == before["device_version"] == after["device_version"]
            and warning.get("verified_versions") == before["tested_versions"]
            and canonical({k: v for k, v in old.items() if k != "warnings"}) == canonical(new))


def declared(doc, step, old, new):
    """References of declarations that explain the difference of one step, or []."""
    references = []
    for index, item in enumerate(doc.get("behavior", [])):
        if item["operation"] not in (step["tool"], step.get("operation")):
            continue
        if "families" in item and step["family"] not in item["families"]:
            continue
        if "point" in item and item["point"] not in step.get("points", ()):
            continue
        if item["operation"] == "firmware_support" and not removed_firmware_warning(item, old, new):
            continue
        if isinstance(item.get("before"), dict) and "result_platform" in item["before"] \
                and not renamed(item, old, new):
            continue
        references.append(f"behavior/{index}")
    for index, item in enumerate(doc["changes"]):
        if item["tool"] != step["tool"] or item["kind"] != "response":
            continue
        if "families" in item and step["family"] not in item["families"]:
            continue
        pointers = [p for field in ("added_keys", "removed_keys", "changed_keys") for p in item.get(field, ())]
        a, b = deepcopy(old), deepcopy(new)
        for pointer in pointers:
            _drop(a, pointer)
            _drop(b, pointer)
        if canonical(a) == canonical(b):
            references.append(f"changes/{index}")
    return references


def port_refs(text):
    """Every slot/port named in text, ranges expanded (1/10-1/12 and 1/10-12)."""
    ports = set()
    for match in re.finditer(r"(?<![\d/.])(\d+)/(\d+)(?:\s*-\s*(?:(\d+)/)?(\d+))?(?![\d/.])", text):
        slot, first = int(match[1]), int(match[2])
        last = int(match[4]) if match[4] else first
        if match[3] and int(match[3]) != slot:
            last = first
        ports.update(f"{slot}/{port}" for port in range(first, max(first, last) + 1))
    return ports


def guard(role, tool, arguments):
    """Refuse a request before it reaches the Gateway."""
    if FORBIDDEN.search(canonical(arguments)) or role in FORBIDDEN_ROLES:
        raise Refused("device switched off for this release")
    protected = PROTECTED_PORTS.get(role, ())
    if protected and tool.startswith("admin_"):
        if tool in WRITE_TOOLS:
            raise Refused("plan only on " + role)
        if port_refs(canonical(arguments)) & set(protected):
            raise Refused("protected port on " + role)


class Serial:
    """One Gateway call at a time, spaced per device as the inventory requires."""

    def __init__(self, clock=time.monotonic, sleep=time.sleep):
        self.clock, self.sleep = clock, sleep
        self.busy = False
        self.last = {}
        self.open = {}
        self.peak = {}

    def __call__(self, role, gateway, tool, arguments):
        require(not self.busy, "parallel device operation")
        limit = LIMITS.get(role, {})
        spacing = limit.get("spacing", SPACING)
        if role in self.last:
            wait = self.last[role] + spacing - self.clock()
            if wait > 0:
                self.sleep(wait)
        self.busy = True
        self.open[role] = self.open.get(role, 0) + 1
        self.peak[role] = max(self.peak.get(role, 0), self.open[role])
        try:
            require(self.open[role] <= limit.get("sessions", 1), "session limit")
            return gateway(tool, arguments)
        finally:
            self.open[role] -= 1
            self.busy = False
            self.last[role] = self.clock()


def field_values(text, name):
    """The values of every line `name: value` of a FortiOS status text."""
    return [line.partition(":")[2].strip() for line in text.splitlines() if line.partition(":")[0].strip() == name]


def check_identity(role, text):
    spec = DEVICES.get(role) or OPTIONAL[role]
    if FORBIDDEN.search(text):
        raise Refused("device switched off for this release")
    require(re.search(spec["identity"], text), "identity")
    if "mode" in spec:
        # A FortiGate names itself once, in the expected HA mode.
        require(len(field_values(text, "Version")) == 1 and field_values(text, "Current HA mode") == [spec["mode"]]
                and re.search(r"(?m)^Serial-Number: \S+", text), "identity")


def check_ha(text):
    """One healthy A-P cluster: two members, both in sync, holding the two different roles."""
    for name, value in (("HA Health Status", "OK"), ("Model", "FortiGate-80F"), ("Mode", "HA A-P"),
                        ("number of member", "2")):
        require(field_values(text, name) == [value], "ha")
    cluster, operating = {}, {}
    roles, members, synced = set(), set(), []
    for line in map(str.strip, text.splitlines()):
        # A cluster row names the host and then the serial. Its optional label is not an operating role.
        if "HA cluster index" in line:
            match = re.fullmatch(r"(?:(?:Primary|Secondary)\s*:\s*)?[^,:]+,\s*(\w+),\s*"
                                 r"HA cluster index = ([0-9]+)", line)
            require(match and match[1] not in cluster, "ha cluster")
            cluster[match[1]] = int(match[2])
        elif "HA operating index" in line or re.match(r"(Primary|Secondary)\s*:", line):
            match = re.fullmatch(r"(Primary|Secondary)\s*:\s*(\w+),\s*HA operating index = ([0-9]+)", line)
            require(match and match[1] not in roles and match[2] not in operating, "ha roles")
            roles.add(match[1])
            operating[match[2]] = int(match[3])
        # Usage and link statistics repeat the member headers without a sync state.
        if "(updated " in line:
            match = re.fullmatch(r"(\w+)\(updated [^)]+\):\s*(.*)", line)
            require(match and match[2] in ("", "in-sync"), "ha sync")
            members.add(match[1])
            if match[2]:
                synced.append(match[1])
    require(len(synced) == len(members) == 2 and set(synced) == members, "ha sync")
    require(cluster.keys() == members and len(set(cluster.values())) == 2, "ha cluster")
    require(operating.keys() == members and len(set(operating.values())) == 2, "ha roles")


# Both released catalogues use the same gates and delegated rule IDs. Keep this replay independent
# of the installed product. Only the CLI supplies the per-rule status behind a coverage summary.
SCOPE_GATES = {
    "fortios": {"fortios.scope.vdom-unsupported"},
    "fortiadc": {"fortiadc.scope.unsupported-version", "fortiadc.scope.vdom-unsupported"},
}
FACTORY_RULE = "fortiadc.tls.factory-certificate"
FACTORY_REASON = "factory-provenance-unproven"
READ_FAILURES = {"permission-denied", "command-rejected", "truncated", "timeout", "output-limit",
                 "invalid-utf8", "transport-error", "authentication-failed", "pager"}
GLOBAL_MISSING = {"section-missing: system global"}
ADMIN_GAPS = {"admin-visibility-unproven", "admin-profile-mismatch"}
POLICY_GAPS = {"section-missing: firewall policy", "dstintf-unresolved", "ngfw-mode-policy-based",
               "profile-group-not-found", "value-not-recognized"}
# FortiOS probes the primary path of each check. Beyond read failures, only the check's own
# sections and status function can explain a missing result.
FORTIOS_GAPS = {
    **dict.fromkeys(("ref.dangling", "policy.utm-without-ssl", "policy.service-all", "policy.logging-disabled"),
                    {"section-missing: firewall policy"}),
    **dict.fromkeys(("mgmt.wan-admin-access", "mgmt.plaintext-admin-access"), {"section-missing: system interface"}),
    **dict.fromkeys(("logging.no-syslog-target", "time.no-ntp-sync", "system.usb-auto-install",
                     "snmp.v1v2c-community", "auth.ldap-without-tls", "management.group-empty",
                     "management.group-cycle", "management.dhcp-conflict", "management.dhcp-subnet"), set()),
    **dict.fromkeys(("crypto.static-key-ciphers", "crypto.strong-crypto-disabled", "mgmt.gui-legacy-tls",
                     "logging.event-disabled"), GLOBAL_MISSING),
    **dict.fromkeys(("mgmt.idle-timeout", "mgmt.lockout-threshold"), GLOBAL_MISSING | {"value-not-numeric"}),
    "mgmt.default-admin-account": ADMIN_GAPS | {"section-missing: system admin"},
    "mgmt.netops-safeguard-leftover": {"visibility-unproven"},
    "management.address-unused": {"section-missing: firewall address"},
    "management.address-policy": {"section-missing: firewall address", "policy-not-configured"},
    "management.group-dangling": {"section-missing: firewall address"},
    "mgmt.password-policy": GLOBAL_MISSING | {"value-not-numeric", "value-not-recognized",
                                              "default-differs-by-release"},
    **dict.fromkeys(("logging.single-cpu-high", "mgmt.gui-display-hostname", "logging.faz-unencrypted",
                     "vpn.ssl-legacy-tls", "av.detection-disabled"), GLOBAL_MISSING | {"value-not-recognized"}),
    "mgmt.admin-no-trusthost": GLOBAL_MISSING | ADMIN_GAPS | {"section-missing: system admin", "value-not-recognized"},
    "policy.wan-missing-profile": POLICY_GAPS,
    "dnsfilter.log-all-domain-disabled": POLICY_GAPS | {"profile-not-in-config"},
    "appctrl.default-port-not-enforced": POLICY_GAPS | {"profile-not-in-config"},
    "mgmt.ssh-v1": {"visibility-unproven", "effective-ssh-state-unproven"},
    "aaa.external-login": ADMIN_GAPS | {"visibility-unproven", "effective-remote-auth-unproven"},
    "snmp.v3-auth-priv": {"visibility-unproven", "effective-snmp-state-unproven", "effective-snmp-user-state-unproven",
                         "effective-snmp-security-level-unproven"},
    "time.ntp-auth": {"visibility-unproven", "effective-ntp-mode-unproven", "effective-ntp-auth-unproven",
                      "section-missing: system ntp/ntpserver"},
    "logging.syslog-level": {"visibility-unproven", "effective-syslog-status-unproven",
                             "effective-syslog-severity-unproven"},
    "ports.unused-up": {"visibility-unproven", "effective-physical-port-state-unproven"},
}
# Fabric Engine distinguishes section-based checks, checks without sections and operational reads.
FABRIC_GAPS = {
    **dict.fromkeys(("mgmt.telnet-enabled", "mgmt.http-enabled", "mgmt.idle-timeout", "snmp.v1v2c-community",
                     "snmp.v3-auth-priv", "time.no-ntp-source", "time.ntp-auth", "logging.no-syslog-target",
                     "ports.protected-disabled", "ports.unused-up", "l2.static-pvid", "mgmt.management-vlan",
                     "l3.routing-disabled", "fabric.spbm-bvid", "fabric.isid-binding", "fabric.vist-smlt",
                     "aaa.lockout", "l2.mlt-membership", "l3.static-route-disabled"), {"section-incomplete"}),
    **dict.fromkeys(("mgmt.ssh-disabled", "aaa.login-role"), set()),
    **dict.fromkeys(("time.ntp-unsynchronized", "fabric.vist-down", "mgmt.access-acl"), READ_FAILURES),
}
DELEGATED_GAPS = {
    "fortios": {"fortios." + name: reasons | READ_FAILURES for name, reasons in FORTIOS_GAPS.items()},
    "fabric-engine": {"fabric-engine." + name: reasons | {"visibility-unproven", "truncated"}
                      for name, reasons in FABRIC_GAPS.items()},
}
# Without rule_status, only checks conditional on management policy or audit intent may
# lack a result without appearing in the gaps (Auditor _rule_status and check.applies).
OPTIONAL_AUDIT_RULES = {
    "fortios.aaa.external-login", "fortios.time.ntp-auth", "fortios.logging.syslog-level", "fortios.ports.unused-up",
    "fabric-engine.ports.protected-disabled", "fabric-engine.ports.unused-up", "fabric-engine.l2.static-pvid",
    "fabric-engine.mgmt.management-vlan", "fabric-engine.aaa.login-role", "fabric-engine.l3.routing-disabled",
    "fabric-engine.time.ntp-auth", "fabric-engine.time.ntp-unsynchronized", "fabric-engine.fabric.vist-down",
    "fabric-engine.aaa.lockout", "fabric-engine.l2.mlt-membership", "fabric-engine.l3.static-route-disabled",
    "fabric-engine.mgmt.access-acl",
}


def coverage_gaps(coverage, platform):
    """Index both lists together so that neither duplicates nor an overlap can hide a missing rule."""
    gaps = {}
    for name in ("inherent_gaps", "actionable_gaps"):
        group = coverage.get(name)
        require(isinstance(group, list), "coverage")
        for gap in group:
            require(isinstance(gap, dict), "coverage")
            rule, reason = gap.get("rule_id"), gap.get("reason")
            require(isinstance(rule, str) and rule.startswith(platform + ".") and rule not in gaps
                    and isinstance(reason, str) and reason.strip(), "coverage")
            factory = reason == FACTORY_REASON or reason.startswith(FACTORY_REASON + ":")
            require(not factory or (platform == "fortiadc" and rule == FACTORY_RULE), "coverage")
            require(factory == (name == "inherent_gaps"), "coverage")
            gaps[rule] = reason
    return gaps


def check_cli_gaps(report, platform, rules, gate, gaps):
    """Reconstruct the required gaps before discarding rule_status and findings from the CLI receipt."""
    statuses = report.get("rule_status")
    require(isinstance(statuses, dict) and statuses.keys() == rules.keys(), "coverage")
    marker = platform + ".snapshot.incomplete"
    findings = report.get("findings")
    require(isinstance(findings, list) and all(isinstance(item, dict) for item in findings), "coverage")
    incomplete = any(item.get("rule_id") == marker for item in findings)
    expected = {marker: "snapshot-incomplete"} if incomplete else {}
    for rule, item in statuses.items():
        require(isinstance(item, dict) and type(item.get("required")) is bool, "coverage")
        required, reason = item["required"], item.get("reason")
        require(isinstance(reason, str) and rule != marker, "coverage")
        blocked = gate is not None and rule not in SCOPE_GATES[platform]
        if rules[rule] in ("pass", "fail"):
            require(item.get("status") == "evaluated" and not blocked, "coverage")
            continue
        require(item.get("status") == ("unsupported" if blocked else "not-evaluated"), "coverage")
        require((reason.partition(":")[0] == "not-applicable") == (rules[rule] == "not_applicable"), "coverage")
        if blocked:
            require(reason == gate, "coverage")
        else:
            require(reason not in SCOPE_GATES.get(platform, ()) and (incomplete or reason != "snapshot-incomplete"),
                    "coverage")
        if required:
            require(rules[rule] == "not_evaluated", "coverage")
            expected[rule] = reason
    require(gaps == expected, "coverage")


def check_delegated_gaps(platform, rules, gate, gaps):
    allowed = DELEGATED_GAPS[platform]
    for rule, reason in gaps.items():
        if rule == platform + ".snapshot.incomplete" or rule == gate:
            # FortiOS also registers its VDOM scope finding as an incomplete snapshot marker.
            require(reason == "snapshot-incomplete" and (rule == gate or rule not in rules), "coverage")
            continue
        require(rules.get(rule) == "not_evaluated" and rule in allowed, "coverage")
        require(reason == gate if gate else reason in allowed[rule], "coverage")
    for rule, outcome in rules.items():
        if outcome == "not_evaluated" and rule not in gaps:
            require(rule in allowed and (rule in OPTIONAL_AUDIT_RULES or rule.startswith("fortios.management.")),
                    "coverage")


def check_coverage(data, platform):
    """The coverage of an Auditor collection agrees with itself and with evaluation_complete.

    The product counts a rule that the audit intent does not request, or that does not apply, in
    counts.not_evaluated also when the evaluation is complete; only a required rule is a gap. So a complete
    evaluation has no gap, and the number of rules without a result is kept in the protocol."""
    complete, coverage = data.get("evaluation_complete"), data.get("coverage")
    require(type(complete) is bool and isinstance(coverage, dict) and coverage.get("complete") is complete, "coverage")
    counts, rules = coverage.get("counts"), coverage.get("rule_outcomes")
    outcomes = coverage.get("outcomes")
    require(all(isinstance(value, dict) and value for value in (counts, rules, outcomes)), "coverage")
    require(counts.keys() == {"evaluated", "not_evaluated", "unsupported"}, "coverage")
    require(all(type(value) is int and value >= 0 for group in (counts, outcomes) for value in group.values()),
            "coverage")
    results = list(rules.values())
    require(all(result in ("pass", "fail", "not_evaluated", "not_applicable") for result in results), "coverage")
    require(set(results) <= outcomes.keys() and all(results.count(name) == n for name, n in outcomes.items()),
            "coverage")
    require(counts["evaluated"] == results.count("pass") + results.count("fail")
            and sum(counts.values()) == len(results), "coverage")
    gaps = coverage_gaps(coverage, platform)
    require(complete is not bool(gaps), "coverage")
    gates = SCOPE_GATES.get(platform, set())
    # evaluate() orders failed scope findings by rule ID and stops every non-gate check.
    gate = min((rule for rule in gates if rules.get(rule) == "fail"), default=None)
    if gate:
        require(all(rules[rule] in ("pass", "fail") for rule in rules.keys() & gates), "coverage")
    blocked = rules.keys() - gates if gate else set()
    require(counts["unsupported"] == len(blocked)
            and all(rules[rule] == "not_evaluated" for rule in blocked), "coverage")
    if platform in DELEGATED_GAPS:
        check_delegated_gaps(platform, rules, gate, gaps)
    else:
        check_cli_gaps(data, platform, rules, gate, gaps)
    return {"evaluation": "complete" if complete else "partial", "evaluation_complete": complete,
            "not_evaluated": results.count("not_evaluated")}


def check_extender_list(data, serials):
    require(field(data, "status") == "ok" and field(data, "untrusted_device_output") == ""
            and field(field(data, "firmware_support"), "status") == "tested"
            and sorted(field(data, "fortiextender_serials")) == serials, "extenders")


def check_extender_firmware(data, serial):
    unit = data.get("fortiextender_firmware")
    require(field(data, "status") == "ok" and field(data, "untrusted_device_output") == ""
            and field(field(data, "firmware_support"), "status") == "tested"
            and isinstance(unit, dict), "extender firmware")
    image = re.fullmatch(r"FXTE11F-v(\d+\.\d+\.\d+)-build(\d+)", str(unit.get("image")))
    require(unit.get("serial") == serial and unit.get("model_code") == "E11F"
            and unit.get("identity_check") == "model-matched" and image and image[1] == unit.get("version")
            and int(image[2]) == unit.get("build") and unit.get("hardware_version"), "extender firmware")


def rule_outcomes(data):
    """Outcome of each required port-role rule (None when the reply does not name it)."""
    rules = field(field(data, "coverage"), "rule_outcomes")
    require(isinstance(rules, dict), "rule outcomes")
    outcomes = {}
    for rule in PORT_ROLE_RULES:
        value = rules.get(rule, rules.get(rule.partition(".")[2]))
        outcomes[rule] = value if value is None or isinstance(value, str) else "findings"
    return outcomes


def check_rules(data):
    """1.0.25 must evaluate every required port-role rule."""
    outcomes = rule_outcomes(data)
    require(None not in outcomes.values(), "port-role rule missing")
    require(not set(outcomes.values()) & set(UNPROVEN), "port-role rule unproven")
    return outcomes


def port_row(data, port):
    rows = [row for row in field(data, "records") if str(row.get("name", "")).strip() == port]
    require(len(rows) == 1, "port row")
    return rows[0]


def table_rows(data):
    """A switch_read table answers its records, or in the strict disclosure mode an opaque view: no records, only
    the full list counts of page.counts (strict_coverage opaque, measured on Fabric Engine). Either form is compared
    between the versions as answered; an empty or uncounted table fails."""
    require(field(data, "status") == "ok" and field(data, "has_more") is False, "table")
    parsed = field(field(data, "coverage"), "parsed_records")
    if "records" not in data and data.get("strict_coverage") == "opaque":
        counts = field(field(data, "page"), "counts")
        require(isinstance(counts, dict) and type(counts.get("records")) is int and counts["records"] > 0
                and type(parsed) is int and parsed == counts["records"], "rows")
        return None
    require(isinstance(data.get("records"), list) and data["records"], "rows")
    require(type(parsed) is int and parsed == len(data["records"]), "rows")
    return data["records"]


def check_table(data, target, table, query=None):
    """One switch_read table of target: its scope, its rows and unique port names. query is the only source of an
    interface table of a FortiGate or a managed switch, whose rows all hold a link state."""
    require(data.get("ok") is True and data.get("target") == target and data.get("table") == table, "table scope")
    rows = table_rows(data)
    if table == "interface":
        # An opaque table (rows None) has no unparsed lines, only their count.
        coverage = data["coverage"]
        if rows is None:
            unparsed = field(data["page"]["counts"], "unparsed")
            require(type(unparsed) is int and unparsed == 0, "table coverage")
        else:
            require(field(data, "unparsed") == [], "table coverage")
        lines = field(coverage, "unparsed_lines")
        require(type(lines) is int and lines == 0
                and (field(coverage, "complete") is True or query and coverage["complete"] is False
                     and field(coverage, "missing_fields") == FORTIOS_MISSING), "table coverage")
    if query:
        sources = [(field(source, "query"), field(source, "status")) for source in field(data, "sources")]
        require(data.get("profile") == "fortinet" and sources == [(query, "ok")], "table sources")
        require(all(row.get("oper_status") in ("up", "down") for row in rows), "port state")
    if rows is not None and table in ("interface", "interface_errors"):
        names = [row.get("name" if table == "interface" else "port") for row in rows]
        require(all(isinstance(name, str) and name.strip() for name in names)
                and len({name.strip() for name in names}) == len(names), "port names")
    return rows


def plan_fields(data):
    """op, device and firmware_support of an Admin preview: Fabric Engine answers them in plan, the other
    families at the top level of the reply (execute.preview, _preview)."""
    plan = data.get("plan")
    return plan if isinstance(plan, dict) and "op" in plan else data


class NoReply(ValueError):
    """The Gateway answered with a tool error that names no outcome (its text is no error object)."""


def tool_error(result):
    """The JSON-RPC error object of a failed tools/call result, or None. The error is selected by its content: the
    Gateway adds the security data (strict_layer, strict_coverage, disclosure_summary, security_modes) as a second
    text block when the error has no structuredContent (gateway.with_security_modes). A refusal answered as
    structuredContent, for example a rejected Admin plan, has no error object."""
    if result.get("isError") is not True:
        return None
    errors = []
    for block in result.get("content") or []:
        try:
            value = json.loads(block["text"]) if block.get("type") == "text" else None
        except ValueError:
            continue
        if isinstance(value, dict) and type(value.get("code")) is int:
            errors.append(value)
    if not errors and isinstance(result.get("structuredContent"), dict):
        return None
    if len(errors) != 1:
        raise NoReply("error reply")
    return errors[0]


def object_block(text, key):
    """The lines of the edit block of key in a FortiOS/FortiADC configuration text, or None. A repeated object or
    one that next does not close proves nothing."""
    lines = [line.strip() for line in text.splitlines()]
    starts = [index for index, line in enumerate(lines) if line in (f'edit "{key}"', f"edit {key}")]
    if not starts:
        return None
    require(len(starts) == 1 and "next" in lines[starts[0]:], "readback object")
    block = lines[starts[0] + 1:lines.index("next", starts[0])]
    require(not any(line.split()[:1] in (["edit"], ["end"]) for line in block), "readback object")
    return block


def has_values(block, changes):
    """Every requested attribute of changes has its value as the only one in the edit block (quoted or not);
    None = unset."""
    for name, value in changes.items():
        # Every command on the attribute counts, also unset or append after the right set.
        lines = [line for line in block if line.split()[1:2] == [name]]
        if value is None:
            if any(line.split()[0] != "unset" for line in lines):
                return False
            continue
        values = value if isinstance(value, list) else [value]
        words = " ".join(str(v) for v in values)
        quoted = " ".join(f'"{v}"' for v in values)
        if len(lines) != 1 or lines[0] not in (f"set {name} {words}", f"set {name} {quoted}"):
            return False
    return True


def fortios_changes(changes):
    """The requested values as FortiOS prints them: a subnet is the network address and the mask separated by a
    space (set subnet 192.0.2.248 255.255.255.252), also when the request names it with a prefix length."""
    values = dict(changes)
    if isinstance(values.get("subnet"), str):
        network = ipaddress.IPv4Network("/".join(values["subnet"].split()))
        values["subnet"] = f"{network.network_address} {network.netmask}"
    return values


def saved_line(request, sign):
    """The only line a save of the isolated VLAN may add to (+) or remove from (-) the startup configuration, as
    Admin prints it in diff: `+ vlan create 3991 name "NAME" type port-mstprstp 0`."""
    return f'{sign} vlan create {request["key"]} name "{request["changes"]["name"]}" type port-mstprstp 0'


class Scenario:
    def __init__(self, config, gateway, protocol, *, declaration=DECLARATION, prompt=input,
                 serial=None, group=None, collector=None, prober=None):
        self.config = config
        self.group = group
        self.collector = collector or instance_collect
        self.prober = prober or probe
        self.factory = gateway
        self.protocol = protocol
        self.prompt = prompt
        self.serial = serial or Serial()
        self.doc = read_declaration(declaration)
        self.baseline = {}
        self.reboots = {}
        self.version = None
        protocol.setdefault("steps", [])
        protocol.setdefault("differences", [])
        protocol.setdefault("declared_differences", [])
        protocol.setdefault("restoration", {})

    # --- plumbing -------------------------------------------------------------------------
    @contextmanager
    def step(self, name):
        record = {"version": self.version, "step": name, "status": "FAIL"}
        self.protocol["steps"].append(record)
        yield record
        record["status"] = "PASS"

    def device(self, role):
        return self.config["devices"][role]

    def call(self, role, tool, arguments):
        guard(role, tool, arguments)
        physical = DEVICES.get(role, {}).get("via", role)
        route = self.device(physical).get("route", "default")
        result = self.serial(physical, self.gateways[route], tool, arguments)
        return self.payload(result)

    def sender(self, role, tool, arguments):
        """The checked request as a function that sends it once and returns the raw tools/call result."""
        guard(role, tool, arguments)
        physical = DEVICES.get(role, {}).get("via", role)
        route = self.device(physical).get("route", "default")
        result = getattr(self.gateways[route], "result", None)
        require(callable(result), "gateway without tool error results")
        return lambda: self.serial(physical, result, tool, arguments)

    def outcome(self, reply):
        """(structuredContent, None) or (None, the JSON-RPC error object) of a raw tools/call result."""
        raw = json.dumps(reply, ensure_ascii=False)
        require(not any(token in raw for token in self.tokens), "token in reply")
        require(not SENSITIVE.search(raw), "secret in reply")
        error = tool_error(reply)
        if error is not None:
            return None, error
        return self.payload(reply), None

    def call_result(self, role, tool, arguments):
        """One call whose tool error is kept: (structuredContent, None) or (None, the JSON-RPC error object). An
        Admin refusal (isError with result rejected) is structuredContent. The Gateway transport must offer results
        (device_read.LiveGateway.result); a JSON-RPC protocol error or a failed HTTP request still raises."""
        return self.outcome(self.sender(role, tool, arguments)())

    def note_reasons(self, codes):
        """Reason codes of a refusal in the protocol of the current step: fixed labels only, never device text."""
        if isinstance(codes, list) and codes:
            self.protocol["steps"][-1]["reason_codes"] = [
                code if isinstance(code, str) and REASON_CODE.fullmatch(code) else "unknown" for code in codes]

    def refused(self, data, error):
        """Raise for an Admin refusal before any write, with its reason codes in the protocol."""
        if error is not None:
            detail = error.get("data")
            self.note_reasons([detail.get("category")] if isinstance(detail, dict) else [])
            raise ValueError("admin refused")
        if data.get("result") == "rejected":
            self.note_reasons(data.get("reason_codes"))
            raise ValueError("admin refused")

    def write(self, role, tool, arguments, request_id):
        """Send one Admin write exactly once: (its result, the problem of its reply or None).

        Without a usable reply (timeout, closed connection, an error without an outcome) the change may still be
        applied, so the operation is looked up by request_id. A reply that breaks a rule of the scenario is looked
        up too: its change must be undone although the step fails with the problem."""
        send = self.sender(role, tool, arguments)
        data = error = problem = None
        try:
            reply = send()
        except Exception:  # the outcome is unknown whatever broke the connection
            reply = None
        if reply is not None:
            try:
                data, error = self.outcome(reply)
            except NoReply:
                pass
            except Exception as exc:
                problem = exc
        if data is None and (error is None or error.get("code") != INVALID_PARAMS):
            print(f"No usable reply to {tool} ({role}). Looking it up with admin_status; the write is not repeated.")
            self.protocol["steps"][-1]["reply"] = "looked up by request_id"
            error = None
            try:
                data = self.find_operation(role, request_id)
            except ValueError:
                if problem is not None:
                    raise problem from None
                raise
        self.refused(data, error)
        if data.get("result") != "confirmed":
            self.note_reasons(data.get("reason_codes"))
        return data, problem

    def find_operation(self, role, request_id):
        """The finished journal record of request_id from admin_status, a read that may be repeated. Admin answers it
        after the running operation, because one worker serves both."""
        deadline = self.serial.clock() + STATUS_SECONDS
        while True:
            try:
                data, _ = self.call_result(role, "admin_status", {"request_id": request_id})
            except Exception:
                data = None
            if data is not None:
                if data.get("result") == "unknown-operation":
                    raise ValueError("operation not found")
                require(data.get("request_id") == request_id, "operation")
                if data.get("status") == "finished" or data.get("result") == "unknown":
                    return data
            if self.serial.clock() >= deadline:
                raise ValueError("operation outcome unknown")
            self.serial.sleep(STATUS_POLL)

    def in_group(self, role):
        return self.group is None or role in GROUPS[self.group]

    def payload(self, result):
        raw = json.dumps(result, ensure_ascii=False)
        require(not any(token in raw for token in self.tokens), "token in reply")
        require(not SENSITIVE.search(raw), "secret in reply")
        data = result["structuredContent"]
        blocks = result["content"]
        require(len(blocks) == 1 and blocks[0]["type"] == "text", "text block")
        require(canonical(json.loads(blocks[0]["text"])) == canonical(data), "text contradicts structuredContent")
        # Admin answers no ok; each read that has one requires it (read, check_table, config_reply, collect).
        require(data.get("ok", True) is True and not data.get("error_code"), "error reply")
        require(data.get("next_offset") is None and data.get("offset", 0) == 0, "paged reply")
        return data

    def verify(self, record, step, data):
        """Compare one result with 1.0.24. A difference needs a declaration."""
        value = normalized(data)
        record["sha256"] = hashlib.sha256(canonical(value).encode()).hexdigest()
        name = record["step"]
        if self.version == OLD:
            self.baseline[name] = value
            self.reboots[name] = last_reboot(data)
            return
        require(name in self.baseline, "no result of " + OLD)
        restarted = not same_reboots(self.reboots[name], last_reboot(data))
        if not restarted and canonical(self.baseline[name]) == canonical(value):
            return
        references = [] if restarted else declared(self.doc, step, self.baseline[name], value)
        if not references:
            self.protocol["differences"].append(name)
            raise ValueError("undeclared difference")
        self.protocol["declared_differences"].append({"step": name, "declarations": references})

    # --- reads on both versions -----------------------------------------------------------
    def read(self, role, name, tool, args, check=None, **step):
        spec = DEVICES.get(role) or OPTIONAL.get(role) or {}
        step = dict(tool=tool, family=spec["family"], **step)
        if spec["family"] == "fortiadc" and tool == "ssh_read":
            step.setdefault("operation", "firmware_support")
        if spec["family"] == "exos" and tool == "ssh_read":
            # The Helper names Switch Engine extreme_exos in 1.0.24 and exos in 1.0.25 (declared rename).
            step["points"] = (*step.get("points", ()), "platform")
        with self.step(f"{role}.{name}") as record:
            data = self.call(role, tool, args)
            if tool == "ssh_read":
                require(data.get("target") == args["target"] and data.get("query") == args["query"], "ssh target")
                # status is optional: FortiOS answers it only for some queries.
                require(field(data, "ok") is True and data.get("complete") is True and data.get("status", "ok") == "ok",
                        "ssh incomplete")
                require("--More--" not in field(data, "untrusted_device_output"), "pager")
                if spec["family"] != "exos":  # the declared rename of Switch Engine
                    require(data.get("platform") == args["platform"], "ssh platform")
                if spec["family"] == "fortios":
                    require(field(data, "rc") in (0, None), "ssh exit status")
                    require(not any(isinstance(warning, dict) and warning.get("code") == "firmware_untested"
                                    for warning in data.get("warnings") or ()), "firmware support")
            if check:
                extra = check(data)
                if extra:
                    record.update(extra)
            self.verify(record, step, data)
            return data

    def identity(self, role):
        spec = DEVICES.get(role) or OPTIONAL[role]
        target = self.device(role)["target"]
        args = dict(target=target, platform=spec["platform"], query=spec["query"])
        return self.read(role, "identity", "ssh_read", args,
                         lambda d: check_identity(role, d["untrusted_device_output"]),
                         points=(spec["query"],))

    def switch(self, role, table, **extra):
        spec = DEVICES[role]
        via = spec.get("via", role)
        args = dict(target=self.device(via)["target"], table=table, **extra)
        query = None
        if DEVICES[via]["family"] == "fortios":
            query = "managed_switch_port_stats" if "managed_switch" in extra else "physical_interfaces"

        def check(data):
            rows = check_table(data, args["target"], table, query)
            if query == "physical_interfaces":
                return dict(self.prober(self.config[self.version]["image"], self.version, role), rows=len(rows))
        return args, check

    def collect(self, role, rules=False):
        """Auditor collect. With rules, 1.0.24 only records the port-role outcomes that 1.0.25 must prove;
        a difference between the versions still needs a declaration (verify)."""
        if role in INSTANCE_COLLECT:
            return self.instance_collection(role, rules)
        device = self.device(role)["target"]

        def check(data):
            require(data.get("ok") is True and data.get("device") == device and type(data.get("run_id")) is int
                    and data["run_id"] > 0, "collect")
            return check_coverage(data, DEVICES[role]["family"].replace("_", "-"))
        return self.read(role, "collect", "audit_collect", dict(device=device), check)

    def audit_target(self, role):
        """Auditor device and imported policy of an instance collection: the 108E is its own Auditor device of
        platform fortiswitch (devices.fortiswitch.audit), FortiADC and Switch Engine are their Helper alias."""
        if role == "fortiswitch":
            audit = self.device(role)["audit"]
            return audit["device"], audit["policy"]
        return self.device(role)["target"], None

    def instance_collection(self, role, rules=False):
        endpoint = self.config[self.version]
        spec = DEVICES[role]
        device, policy = self.audit_target(role)
        points = ("collect", "port_role_rules") if rules else ("collect",)
        step = dict(tool="auditor_collect", family=spec["family"], points=points)

        def collect(tool, arguments):
            return self.collector(self.version, endpoint, arguments["device"], policy=arguments.get("policy"))
        physical = spec.get("via", role)
        with self.step(f"{role}.collect") as record:
            arguments = dict(device=device, **({"policy": policy} if policy else {}))
            report = self.serial(physical, collect, "auditor_collect", arguments)
            raw = json.dumps(report, ensure_ascii=False)
            require(not any(token in raw for token in self.tokens), "token in reply")
            require(not SENSITIVE.search(raw), "secret in reply")
            require(report.get("device") == device and isinstance(report.get("coverage"), dict), "collect")
            record.update(check_coverage(report, spec["family"]))
            receipt = {key: report.get(key) for key in RECEIPT}
            if rules:
                record["port_role_rules"] = check_rules(receipt) if self.version == RC else rule_outcomes(receipt)
            self.verify(record, step, receipt)
            return receipt

    def reads(self):
        for group, read in (("fortios-60f", self.reads_60f), ("fortios-kit", self.reads_kit),
                            ("fortiadc", self.reads_adc), ("switch-engine", self.reads_switch_engine),
                            ("fabric-engine", self.reads_fabric_engine)):
            if self.group in (None, group):
                read()
        for role in OPTIONAL:
            if role in self.config["devices"]:
                self.identity(role)

    def reads_60f(self):
        """FG-60F + FortiSwitch 108E."""
        fg, fsw = self.device("firewall"), self.device("fortiswitch")
        self.identity("firewall")
        args, check = self.switch("firewall", "interface")
        self.read("firewall", "interfaces", "switch_read", args, check, points=("interface",))
        self.read("firewall", "dhcp_reservations", "ssh_read",
                  dict(target=fg["target"], platform="fortinet", query="dhcp_reservations"), points=("dhcp_reservations",))
        port = self.one_shot_port("fortiswitch")
        args, check = self.switch("fortiswitch", "interface", managed_switch=fsw["serial"])
        self.read("fortiswitch", "fortilink", "switch_read", args, lambda d: (check(d), port_row(d, port)) and None,
                  points=("interface",))
        self.collect("firewall")
        self.collect("fortiswitch", rules=True)

    def reads_kit(self):
        """IT kit: FortiGate HA pair, extenders, AP and FortiSwitch 224E."""
        kit, sw224 = self.device("kit-ha"), self.device("kit-fortiswitch")
        self.identity("kit-ha")
        args, check = self.switch("kit-ha", "interface")
        self.read("kit-ha", "interfaces", "switch_read", args, check, points=("interface",))
        self.read("kit-ha", "ha", "ssh_read", dict(target=kit["target"], platform="fortinet", query="ha_status"),
                  lambda d: check_ha(d["untrusted_device_output"]), points=("ha_status",))
        serials = sorted(kit["extender_serials"])
        listed = self.read("kit-ha", "extender_list", "ssh_read",
                           dict(target=kit["target"], platform="fortinet", query="extender_list"),
                           lambda d: check_extender_list(d, serials),
                           points=("extender_list",))
        for index, serial in enumerate(sorted(listed["fortiextender_serials"]), 1):
            for query, parameters, check in (
                    ("extender_firmware", {"serial": serial}, lambda d, s=serial: check_extender_firmware(d, s)),
                    ("extender_modem_status", {"serial": serial, "modem": "1"}, None)):
                args = dict(target=kit["target"], platform="fortinet", query=query, parameters=parameters)
                self.read("kit-ha", f"{query}.{index}", "ssh_read", args, check, points=(query,))
        self.read("kit-ha", "ap", "ssh_read", dict(target=kit["target"], platform="fortinet", query="wifi_ap_status"),
                  points=("wifi_ap_status",))
        port = self.one_shot_port("kit-fortiswitch")
        args, check = self.switch("kit-fortiswitch", "interface", managed_switch=sw224["serial"])
        self.read("kit-fortiswitch", "ports", "switch_read", args, lambda d: (check(d), port_row(d, port)) and None,
                  points=("interface",))
        self.collect("kit-ha")

    def reads_adc(self):
        self.identity("adc")
        self.read("adc", "interfaces", "ssh_read",
                  dict(target=self.device("adc")["target"], platform="fortiadc", query="interface_list"),
                  points=("interface_list",))
        self.collect("adc")

    def reads_switch_engine(self):
        """X440G2: N1 is the declared interface_errors difference."""
        self.identity("switch-engine")
        args, check = self.switch("switch-engine", "interface_errors")
        self.read("switch-engine", "interface_errors", "switch_read", args, check, points=("interface_errors",))
        self.read("switch-engine", "history", "history_capture", dict(targets=[self.device("switch-engine")["target"]]),
                  lambda d: require(d.get("ok") is True and d.get("status") == "complete", "history"),
                  points=("counters",))
        self.collect("switch-engine")

    def reads_fabric_engine(self):
        self.identity("fabric-engine")
        args, check = self.switch("fabric-engine", "interface")
        self.read("fabric-engine", "interfaces", "switch_read", args, check, points=("interface",))
        self.collect("fabric-engine")
        self.identity("fabric-4220")
        args, check = self.switch("fabric-4220", "interface")
        self.read("fabric-4220", "interfaces", "switch_read", args, check, points=("interface",))

    # --- candidate only -------------------------------------------------------------------
    def approve(self, word, text):
        print(text)
        require(self.prompt(f"Type {word} to continue: ") == word, "operator declined")

    def preview(self, role, tool, request, op, subject=None):
        """A ready plan of op for the object of subject (default: the request itself)."""
        data, error = self.call_result(role, tool, request)
        self.refused(data, error)
        require(data.get("result") == "ready" and re.fullmatch(HEX, str(data.get("plan_sha256"))), "plan")
        fields = plan_fields(data)
        device = fields.get("device", data.get("device"))
        # A Fabric Engine plan may leave the device to the request; a named device must be the requested one.
        require(fields.get("op") == op and (device is None and fields is not data
                                            or device is not None and device == request.get("device", device)),
                "plan object")
        subject = request if subject is None else subject
        require(all(field(fields, k) == subject[k] for k in ("table", "key"))
                and (device is None or device == subject.get("device", device)), "plan object")
        require(fields.get("firmware_support", {}).get("status") == "tested", "firmware support")
        if role in PROTECTED_PORTS and port_refs(canonical(data)) & set(PROTECTED_PORTS[role]):
            raise Refused("protected port in plan")
        return data

    def confirmed(self, data, op, request, request_id):
        """The finished operation request_id with op on the object of request."""
        require(self.names(data, request, request_id), "apply object")
        require(data.get("op") == op and data.get("result") == "confirmed" and data.get("status") == "finished", "apply")
        require(data.get("differences_total") == 0 and data.get("differences") == [], "apply differences")
        require(CHANGE_ID.fullmatch(str(data.get("change_id"))), "change id")

    @staticmethod
    def names(data, request, request_id):
        """An Admin result names the object of request and the operation request_id."""
        return (all(k in data and data[k] == request[k] for k in ("device", "table", "key"))
                and data.get("request_id") == request_id)

    def firmware_plan(self, role, plan):
        """The plan was made for the platform and build that the identity read proved."""
        require(all(plan.get(k) == v for k, v in DEVICES[role].get("plan", {}).items()), "plan object")

    @staticmethod
    def config_reply(data, args):
        """A complete config_read of exactly the requested scope."""
        require(data.get("ok") is True and all(data.get(k) == args[k] for k in ("target", "platform", "section",
                                                                                "redaction")), "readback scope")
        require(data.get("capture_complete") is True, "readback incomplete")

    def config_text(self, role):
        spec = self.device(role)["readback"]
        require(spec.get("redaction") == "full", "readback redaction")
        args = dict(target=self.device(role)["target"], **spec)
        data = self.call(role, "config_read", args)
        self.config_reply(data, args)
        text = field(data, "untrusted_device_output")
        # Without the header of the section the text proves neither presence nor absence of an object. The reply has
        # no matched_lines: the product counts them only for a read with the filter contains.
        require(f"config {spec['section']}" in map(str.strip, text.splitlines()), "readback section")
        return text

    def restoration_state(self, role, request, expect):
        """The state of the object of a reversible operation. Before the plan the object must be absent
        (expect "absent"), after the apply it exists with the requested values ("present"), and after the undo the
        state is compared with the state before (expect "any"): equal to a state without the object, it proves
        that the object is absent again."""
        kind = READBACK[role]
        present = expect == "present"
        if kind == "config_read":
            text = self.config_text(role)
            block = object_block(text, request["key"])
            require(expect != "absent" or block is None, "object present")
            if present:
                require(block is not None and has_values(block, fortios_changes(request["changes"])), "readback")
            return text
        if kind == "config_object":
            spec = self.device(role)["readback"]
            args = dict(target=self.device(role)["target"], platform=spec["platform"],
                        section=f"{spec['section']} {request['key']}", redaction=spec["redaction"])
            data, error = self.call_result(role, "config_read", args)
            if error is not None:
                # Only this refusal proves absence; any other error (transport, redaction, scope) fails the step.
                reason = error.get("data", {}).get("reason") if isinstance(error.get("data"), dict) else None
                require(error.get("code") == -32602 and reason == OBJECT_NOT_FOUND, "readback error")
                require(not present, "readback")
                return {"object": "absent"}
            self.config_reply(data, args)
            require(expect != "absent", "object present")
            if not present:
                return {"object": "present"}
            block = object_block(field(data, "untrusted_device_output"), request["key"])
            require(block is not None and has_values(block, request.get("changes", {})), "readback")
            return {"object": "present"}
        args = dict(target=self.device(role)["target"], table="vlan")
        data = self.call(role, "switch_read", args)
        rows = check_table(data, args["target"], "vlan")
        require(rows is not None, "readback opaque")
        if role == "fabric-engine":
            rows = [row for row in rows if row.get("vlan_id") == int(request["key"])]
            expected = {"name": request["changes"]["name"]}
        else:
            rows = [row for row in rows if row.get("name") == request["key"]]
            expected = {"vlan_id": request["changes"]["tag"]}
        if not present:
            require(expect != "absent" or not rows, "object present")
            return normalized(data)
        require(len(rows) == 1 and all(rows[0].get(k) == v for k, v in expected.items()), "readback")
        return normalized(data)

    def admin_plan(self, role, request, record):
        """The checked plan of the reversible request. The plan of the standalone FortiGate equals the 1.0.24 plan."""
        plan = self.preview(role, "admin_preview", request, "create")
        self.firmware_plan(role, plan)
        self.approvable(plan)
        if role in BASELINE_STEPS:
            self.verify(record, dict(tool="admin_preview", family=DEVICES[role]["family"]), plan)
        record["plan_sha256"] = plan["plan_sha256"]
        return plan

    def baseline_plans(self):
        """The 1.0.24 side of the compared plans: a preview, never an approval or a write."""
        for role in BASELINE_STEPS:
            if self.in_group(role):
                with self.step(f"{role}.plan") as record:
                    self.admin_plan(role, dict(self.device(role)["request"]), record)

    @staticmethod
    def attempt(problem, action, *args):
        """Run one step of the restoration also after an earlier problem; the first problem is kept."""
        try:
            action(*args)
        except BaseException as exc:  # an interrupt must not leave the object behind either
            return problem or exc
        return problem

    def reversible(self, role):
        """plan -> approval -> apply -> read -> undo; PASS only when the configuration before equals after. Fabric
        Engine saves between the read and the undo and again after the undo. A failed read or save never skips the
        undo; the run then fails with the first problem."""
        request = dict(self.device(role)["request"])
        require(request.get("op") == "create" and request.get("key"), "reversible create")
        if role == "fabric-engine":
            require(request.get("table") == "vlan" and not any("port" in k for k in request.get("changes", {})),
                    "isolated VLAN")
        restoration = self.protocol["restoration"]
        with self.step(f"{role}.before") as record:
            before = self.restoration_state(role, request, "absent")
            record["sha256"] = hashlib.sha256(canonical(before).encode()).hexdigest()
        with self.step(f"{role}.plan") as record:
            plan = self.admin_plan(role, request, record)
            if role == "switch-engine":
                require(plan_fields(plan).get("exos_save_mode"), "exos_save_mode")
                record["exos_save_mode"] = plan_fields(plan)["exos_save_mode"]
        with self.step(f"{role}.approval"):
            self.approve("approved", f"Approve with {APPROVE}<preview id> on the Admin host ({role}).")
        change = failure = None
        try:
            with self.step(f"{role}.apply"):
                restoration[role] = "unverified"
                applied, problem = self.write(role, "admin_apply", dict(request, expected_plan_sha256=plan["plan_sha256"]),
                                              request["request_id"])
                # Admin undoes only a confirmed operation; a reply about another one names nothing to undo.
                if (applied.get("result") == "confirmed" and applied.get("op") == "create"
                        and self.names(applied, request, request["request_id"])
                        and CHANGE_ID.fullmatch(str(applied.get("change_id")))):
                    change = applied["change_id"]
                if problem is not None:
                    raise problem
                self.confirmed(applied, "create", request, request["request_id"])
            with self.step(f"{role}.readback"):
                self.restoration_state(role, request, "present")
        except BaseException as exc:
            failure = exc
        if change:
            if role == "fabric-engine":
                # Admin refuses the undo itself while the VLAN is not saved; that refusal is the proof, not our guess.
                failure = self.attempt(failure, self.save, role, request, "save", "+")
            failure = self.attempt(failure, self.undo, role, change, before, request)
        if failure is not None:
            raise failure

    def approvable(self, plan):
        approval = plan.get("approval", {})
        preview_id = str(approval.get("preview_id"))
        require(approval.get("status") == "required" and CHANGE_ID.fullmatch(preview_id)
                and approval.get("approve_command") == APPROVE + preview_id, "approval command")

    def save(self, role, request, name, sign):
        """Save the running configuration of Fabric Engine through Admin: an own plan, approval and request_id. The
        plan may change only the requested VLAN in the startup configuration."""
        save = dict({k: request[k] for k in ("device", "reason", "user_request") if k in request},
                    table=STARTUP, op="save", key=STARTUP, changes={},
                    request_id=request["request_id"] + SAVE_SUFFIXES[name])
        with self.step(f"{role}.{name}-plan") as record:
            plan = self.preview(role, "admin_preview", save, "save")
            fields = plan_fields(plan)
            require(fields.get("changed_lines") == 1 and fields.get("diff") == [saved_line(request, sign)], "save diff")
            self.approvable(plan)
            record["plan_sha256"] = plan["plan_sha256"]
        with self.step(f"{role}.{name}-approval"):
            self.approve("approved", f"Approve the {name} with {APPROVE}<preview id> on the Admin host ({role}).")
        with self.step(f"{role}.{name}"):
            saved, problem = self.write(role, "admin_apply", dict(save, expected_plan_sha256=plan["plan_sha256"]),
                                        save["request_id"])
            if problem is not None:
                raise problem
            self.confirmed(saved, "save", save, save["request_id"])

    def undo(self, role, change, before, request):
        """Undo the change and compare the state with before. config_match needs a confirmed undo, on Fabric Engine also
        a confirmed save after it; without them an equal state stays unverified and a different one is a mismatch."""
        restoration = self.protocol["restoration"]
        args = dict(change_id=change, reason="Remove the acceptance object")
        with self.step(f"{role}.undo-plan") as record:
            inverse = self.preview(role, "admin_undo_preview", args, "delete", request)
            self.firmware_plan(role, inverse)
            record["plan_sha256"] = inverse["plan_sha256"]

        def send():
            with self.step(f"{role}.undo"):
                self.approve("undo", f"Undo {role} with plan SHA-256 {inverse['plan_sha256']}.")
                undone, problem = self.write(
                    role, "admin_undo", dict(args, expected_plan_sha256=inverse["plan_sha256"]), "undo-" + change)
                if problem is not None:
                    raise problem
                self.confirmed(undone, "delete", request, "undo-" + change)
                require(undone["change_id"] != change, "undo change")
                restoration[role] = "service_confirmed"

        def compare_after():
            with self.step(f"{role}.after") as record:
                after = self.restoration_state(role, request, "any")
                record["sha256"] = hashlib.sha256(canonical(after).encode()).hexdigest()
                if canonical(after) != canonical(before):
                    restoration[role] = "mismatch"
                    raise ValueError("configuration after undo differs")
                if failure is None:
                    restoration[role] = "config_match"
        failure = None
        if role == "fabric-engine":
            # An undo without a usable result may be done: its save and the read are tried too. The plan of the save
            # accepts only the removal of the VLAN.
            failure = self.attempt(failure, send)
            failure = self.attempt(failure, self.save, role, request, "undo-save", "-")
            if failure is not None:
                restoration[role] = "unverified"
        else:
            send()
        failure = self.attempt(failure, compare_after)
        if failure is not None:
            raise failure

    def one_shot_port(self, role):
        """The port of the one-shot action of role: devices.<role>.port or the default, never a protected port,
        and the port the Admin request names (<serial>:<port>)."""
        table, port = ONE_SHOT[role]
        device = self.device(role)
        port = device.get("port", port)
        require(isinstance(port, str) and SWITCH_PORT.fullmatch(port), "action port")
        if port in PROTECTED_PORTS.get(role, ()):
            raise Refused("protected port on " + role)
        request = device.get("request")
        require(isinstance(request, dict) and request.get("table") == table
                and request.get("key") == f"{device['serial']}:{port}", "action port")
        return port

    def one_shot(self, role):
        """FortiLink bounce or PoE cycle: the port state before equals the state after."""
        table, port = ONE_SHOT[role][0], self.one_shot_port(role)
        device = self.device(role)
        request = dict(device["request"])
        args, check = self.switch(role, "interface", managed_switch=device["serial"])

        def state():
            data = self.call(role, "switch_read", args)
            check(data)
            row = port_row(data, port)
            # Two reads without the state would be equal and prove nothing.
            require(all(row.get(k) in ("up", "down") for k in ("admin_status", "oper_status")), "port state")
            return {k: row.get(k) for k in ("admin_status", "oper_status", "poe_status") if k in row}

        def names_port(reply):
            """The Admin reply is about the requested action on the requested port of the requested switch."""
            return all(k in reply and reply[k] == request[k] for k in ("table", "op", "key"))
        gateway_role = DEVICES[role]["via"]
        with self.step(f"{role}.before") as record:
            before = state()
            record["sha256"] = hashlib.sha256(canonical(before).encode()).hexdigest()
        with self.step(f"{role}.plan") as record:
            plan = self.preview(gateway_role, "admin_preview", request, "update")
            require(names_port(plan), "plan object")
            record["plan_sha256"] = plan["plan_sha256"]
        with self.step(f"{role}.approval"):
            self.approve("approved", f"Approve the {table} of {port} on the Admin host.")
        with self.step(f"{role}.apply"):
            self.protocol["restoration"][role] = "unverified"
            done, problem = self.write(gateway_role, "admin_apply",
                                       dict(request, expected_plan_sha256=plan["plan_sha256"]), request["request_id"])
            if problem is not None:
                raise problem
            require(done.get("result") == "confirmed" and done.get("status") == "finished" and names_port(done),
                    "action")
        with self.step(f"{role}.after") as record:
            deadline = self.serial.clock() + PORT_RECOVERY_SECONDS
            after = state()
            while after != before and self.serial.clock() + PORT_POLL <= deadline:
                self.serial.sleep(PORT_POLL)
                if self.serial.clock() > deadline:
                    break
                after = state()
            record["sha256"] = hashlib.sha256(canonical(after).encode()).hexdigest()
            if after != before:
                self.protocol["restoration"][role] = "mismatch"
                raise ValueError("port state after the action differs")
            self.protocol["restoration"][role] = "config_match"

    def plan_only(self, role):
        request = dict(self.device(role)["request"])
        with self.step(f"{role}.plan") as record:
            plan = self.preview(role, "admin_preview", request, request.get("op"))
            record["plan_sha256"] = plan["plan_sha256"]

    def candidate(self):
        for role, operation in (("firewall", self.reversible), ("fortiswitch", self.one_shot),
                                ("kit-fortiswitch", self.one_shot), ("adc", self.reversible),
                                ("switch-engine", self.reversible), ("fabric-engine", self.reversible),
                                ("fabric-4220", self.plan_only)):
            if self.in_group(role):
                operation(role)

    # --- entry ----------------------------------------------------------------------------
    def required(self):
        return tuple(role for role in REQUIRED if self.in_group(role))

    def preflight(self):
        config = self.config
        require(config.get("serial", True) is True, "serial run only")
        require(self.group is None or self.group in GROUPS, "unknown group")
        self.protocol["group"] = self.group or "all"
        devices = config.get("devices")
        require(isinstance(devices, dict), "devices")
        for role, device in devices.items():
            if role.lower() in FORBIDDEN_ROLES or FORBIDDEN.search(canonical(device)):
                raise Refused("device switched off for this release")
            require(role in DEVICES or role in OPTIONAL, "unknown device " + role)
            require(self.in_group(role), "device outside group " + role)
        missing = [role for role in self.required() if role not in devices]
        if missing:
            self.protocol["missing"] = missing
            raise ValueError("required device missing")
        for role in (*self.required(), *[r for r in OPTIONAL if r in devices]):
            require(isinstance(devices[role], dict), "device " + role)
            if "via" not in DEVICES.get(role, {}):
                require(isinstance(devices[role].get("target"), str) and devices[role]["target"], "target " + role)
        targets = [device["target"] for device in devices.values() if "target" in device]
        require(len(targets) == len(set(targets)), "one device in two roles")
        for role in ONE_SHOT:
            if self.in_group(role):
                require(re.fullmatch(r"S[A-Z0-9]{11,15}", str(devices[role].get("serial"))), "switch serial " + role)
                self.one_shot_port(role)
        if self.in_group("kit-ha"):
            serials = devices["kit-ha"].get("extender_serials", [])
            require(len(serials) == len(set(serials)) == 2
                    and all(re.fullmatch("FXE11F[A-Z0-9]{8,10}", str(serial)) for serial in serials), "two extenders")
        if self.in_group("fortiswitch"):
            audit = devices["fortiswitch"].get("audit")
            require(isinstance(audit, dict) and set(audit) == {"device", "policy"}
                    and AUDIT_DEVICE.fullmatch(str(audit["device"])) and AUDIT_POLICY.fullmatch(str(audit["policy"])),
                    "fortiswitch audit device and policy")
        for role in REVERSIBLE:
            if self.in_group(role):
                self.check_readback(role, devices[role])
        for role in PROTECTED_PORTS:
            if self.in_group(role):
                guard(role, "admin_preview", devices[role].get("request", {}))
        require(re.fullmatch("[0-9a-f]{40}", str(config.get("candidate_commit"))), "candidate commit")
        if any(self.in_group(role) for role in INSTANCE_COLLECT):
            for version in (OLD, RC):
                compose = config.get(version, {}).get("compose")
                require(isinstance(compose, dict) and all(isinstance(compose.get(k), str) and compose[k]
                                                          for k in ("project", "directory")),
                        "compose instance " + version)
        self.tokens = set()
        for version in (OLD, RC):
            endpoint = config[version]
            require(re.fullmatch(r"[^\s@]+@sha256:" + HEX, endpoint["image"]), "image digest")
            for route in (endpoint, *endpoint.get("routes", {}).values()):
                for key in ("token_file", "auditor_token_file"):
                    if key in route:
                        token = Path(route[key]).read_text().strip()
                        require(token, "token")
                        self.tokens.add(token)

    def check_readback(self, role, device):
        """The private input of the restoration proof of role, checked before the first call."""
        request, readback = device.get("request"), device.get("readback")
        require(isinstance(request, dict) and isinstance(readback, dict), "readback " + role)
        kind = READBACK[role]
        if kind == "vlan_table":
            changes = request.get("changes")
            require(readback == {"table": "vlan"} and request.get("table") == "vlan" and isinstance(changes, dict),
                    "readback " + role)
            if role == "fabric-engine":
                require(re.fullmatch(r"[1-9][0-9]{0,3}", str(request.get("key")))
                        and FABRIC_ENGINE_VLAN_NAME.fullmatch(str(changes.get("name"))), "readback " + role)
                # The two saves derive their own request_id from the request_id of the change.
                require(SAVE_REQUEST.fullmatch(str(request.get("request_id"))), "save request id")
            else:
                require(type(changes.get("tag")) is int and 1 <= changes["tag"] <= 4094, "readback " + role)
            return
        require(readback.get("redaction") == "full" and isinstance(readback.get("section"), str), "readback " + role)
        if kind == "config_object":
            # The named object of the request table: config_read refuses the table without a name.
            require(set(readback) == {"platform", "section", "redaction"} and readback["platform"] == "fortiadc"
                    and readback["section"] == request.get("table") and isinstance(request.get("changes"), dict),
                    "readback " + role)
            return
        # The section read is the table the request writes, and the requested values can be compared with its text.
        require(set(readback) == {"platform", "section", "redaction"} and readback["platform"] == "fortios"
                and readback["section"] == request.get("table") == FORTIOS_TABLE
                and isinstance(request.get("changes"), dict) and request["changes"], "readback " + role)
        try:
            fortios_changes(request["changes"])
        except ValueError:
            raise ValueError("readback " + role) from None

    def run(self):
        self.preflight()
        identity = {"candidate_commit": self.config["candidate_commit"],
                    "candidate_image": self.config[RC]["image"].split("@")[1]}
        self.protocol.update(identity)
        for version in (OLD, RC):
            self.version = version
            endpoint = self.config[version]
            self.gateways = {"default": self.factory(version, endpoint)}
            for name, route in endpoint.get("routes", {}).items():
                self.gateways[name] = self.factory(version, dict(endpoint, **route))
            self.reads()
            if version == OLD:
                self.baseline_plans()
            else:
                self.candidate()
        self.complete()
        return identity

    def complete(self):
        """Every device has passed all its steps on both versions and no difference is undeclared."""
        passed = {}
        for record in self.protocol["steps"]:
            if record["status"] == "PASS":
                role, _, name = record["step"].partition(".")
                passed.setdefault((record["version"], role), []).append(name)
        required = REQUIRED if getattr(self, "group", None) is None else GROUPS[self.group]
        required = [role for role in REQUIRED if role in required]
        configured = getattr(self, "config", {}).get("devices", {})
        missing = []
        for role in (*required, *(role for role in OPTIONAL if role in configured)):
            steps = READ_STEPS.get(role, ("identity",))
            for version, more in ((OLD, BASELINE_STEPS), (RC, CANDIDATE_STEPS)):
                expected = steps + more.get(role, ())
                if tuple(passed.get((version, role), ())) != expected:
                    missing.append(role)
        if missing:
            self.protocol["missing"] = sorted(set(missing))
            raise ValueError("required device without result")
        require(not self.protocol["differences"], "undeclared difference")
        require(all(self.protocol["restoration"].get(role) == "config_match"
                    for role in (*REVERSIBLE, *ONE_SHOT) if role in required), "restoration")


def compare(config, gateway, protocol, **options):
    return Scenario(config, gateway, protocol, **options).run()


def collect_argv(device, policy=None):
    """The Auditor CLI arguments of one instance collection (netops auditor collect)."""
    return ["auditor", "collect", "--device", device, *(("--policy", policy) if policy else ()), "--json"]


def instance_collect(version, endpoint, device, *, policy=None, run=subprocess.run):
    """The Auditor CLI collection of device in the compose instance of version; its JSON report."""
    compose = endpoint["compose"]
    argv = ["docker", "compose", "-p", compose["project"], "exec", "-T", "netops", "netops",
            *collect_argv(device, policy)]
    done = run(argv, cwd=compose["directory"], capture_output=True, text=True, timeout=COLLECT_SECONDS)
    # Only actionable gaps produce exit code 3. Findings and inherent gaps alone leave it at 0.
    if done.returncode not in (0, 3):
        raise ValueError("auditor collect failed")
    try:
        report = json.loads(done.stdout)
    except ValueError:
        raise ValueError("auditor collect report") from None
    require(isinstance(report, dict) and isinstance(report.get("coverage"), dict), "auditor collect report")
    gaps = report["coverage"].get("actionable_gaps")
    require(isinstance(gaps, list) and done.returncode == (3 if gaps else 0), "auditor collect report")
    return report


def operator_hints(protocol):
    """What the operator must do after a failed run; fixed texts only."""
    hints = []
    if any("enrollment_required" in step.get("reason_codes", ()) for step in protocol.get("steps", ())):
        hints.append("Admin requires a new enrollment on this version: run admin enroll for every device of the "
                     "group on the Admin host (import does not transfer enrollments), then repeat the run.")
    if any(state in ("unverified", "service_confirmed", "mismatch")
           for state in protocol.get("restoration", {}).values()):
        hints.append("Restoration is not confirmed. Check the Admin journal and the device configuration "
                     "before any retry.")
    return hints


# --- report ------------------------------------------------------------------------------
def private_values(config):
    """Aliases, serials, object keys, routes and tokens that must never appear in a report."""
    values = set()
    for device in config.get("devices", {}).values():
        if not isinstance(device, dict):
            continue
        values.update(str(device[k]) for k in ("target", "serial") if k in device)
        values.update(map(str, device.get("extender_serials", [])))
        audit = device.get("audit", {})
        if isinstance(audit, dict):
            values.update(str(audit[k]) for k in ("device", "policy") if k in audit)
        request = device.get("request", {})
        values.update(str(request[k]) for k in ("device", "key", "request_id", "endpoint_impact") if k in request)
    for version in (OLD, RC):
        endpoint = config.get(version, {})
        for route in (endpoint, *endpoint.get("routes", {}).values()):
            values.update(str(route[k]) for k in ("url", "ca", "token_file", "auditor_token_file") if k in route)
            for key in ("token_file", "auditor_token_file"):
                if key in route and Path(route[key]).is_file():
                    values.add(Path(route[key]).read_text().strip())
        compose = endpoint.get("compose", {})
        if isinstance(compose, dict):
            values.update(str(compose[k]) for k in ("project", "directory") if k in compose)
    return {value for value in values if value}


def mask(report, config):
    """Replace every private value by a fixed label."""
    text = json.dumps(report, indent=2, sort_keys=True)
    for value in sorted(private_values(config), key=len, reverse=True):
        text = text.replace(json.dumps(value)[1:-1], "<masked>")
    return text + "\n"


def check_masking(path, config):
    """Independent check of a written report. Returns the problems found (empty = masked)."""
    raw = Path(path).read_text(encoding="utf-8")
    problems = []
    if any(value in raw for value in private_values(config)):
        problems.append("private value")
    if SENSITIVE.search(raw):
        problems.append("secret pattern")
    if re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", raw):
        problems.append("address")
    if re.search(r"\b(?:FGT|FG|FDV|FXE|S1|S2)[A-Z0-9]{10,}\b", raw):
        problems.append("serial number")
    return problems


def output_problem(directory):
    """Why a report directory cannot be used, or None: it must be new, outside the tree, in an existing parent."""
    directory = Path(directory).resolve()
    if directory.is_relative_to(ROOT):
        return "output in candidate tree"
    if directory.exists():
        return "output exists"
    if not directory.parent.is_dir():
        return "output parent missing"
    return None


def write_report(directory, protocol, config):
    problem = output_problem(directory)
    if problem:
        raise ValueError(problem)
    directory = Path(directory).resolve()
    directory.mkdir(mode=0o700)
    data = mask(protocol, config).encode()
    path = directory / "protocol.json"
    with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb") as stream:
        stream.write(data)
    return path, hashlib.sha256(data).hexdigest()


def main(argv=None):
    import argparse
    parser = argparse.ArgumentParser(description="Serial live parity 1.0.24 / 1.0.25")
    sub = parser.add_subparsers(dest="command", required=True)
    run = sub.add_parser("run")
    run.add_argument("--group", choices=sorted(GROUPS), help="one OS task of the release plan; default: all devices")
    run.add_argument("--config", required=True)
    run.add_argument("--output", required=True, help="new directory outside the candidate tree")
    check = sub.add_parser("check-report")
    check.add_argument("--config", required=True)
    check.add_argument("--report", required=True)
    args = parser.parse_args(argv)
    config = json.loads(Path(args.config).read_text())
    if args.command == "check-report":
        problems = check_masking(args.report, config)
        print("masking", "FAIL " + ", ".join(problems) if problems else "PASS")
        return 1 if problems else 0
    # Checked before any device operation: a report that cannot be written would lose a finished run.
    problem = output_problem(args.output)
    if problem:
        parser.error("--output: " + problem)
    sys.path.insert(0, str(HERE.parent))
    import device_read
    protocol = {"status": "FAIL", "group": args.group or "all"}
    try:
        compare(config, device_read.LiveGateway, protocol, group=args.group)
        protocol["status"] = "PASS"
    except (Exception, KeyboardInterrupt):
        # Never serialize device text, arguments, exceptions or raw RPC messages.
        protocol["failed"] = [s["version"] + "/" + s["step"] for s in protocol.get("steps", [])
                              if s["status"] == "FAIL"] or ["scenario"]
        print("Failed steps", *protocol["failed"], file=sys.stderr)
        for hint in operator_hints(protocol):
            print(hint, file=sys.stderr)
    path, digest = write_report(args.output, protocol, config)
    print(f"report {path.name} sha256 {digest}; run check-report before sharing it")
    print("live-scenario-1.0.25", protocol["status"])
    return 0 if protocol["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
