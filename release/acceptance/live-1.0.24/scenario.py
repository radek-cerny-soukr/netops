"""One ordered comparison. Only fixed labels, counts and digests enter the protocol."""
from contextlib import contextmanager
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re
import secrets
import subprocess

OLD, RC = "1.0.23", "1.0.24"
SYSTEMS = {
    "standalone": ("FortiGate-60F", "7.6.9", "3752", "standalone"),
    "pair": ("FortiGate-80F", "8.0.3", "0253", "a-p, primary"),
}
COMMON = ("standalone.status", "standalone.interfaces", "pair.status", "pair.interfaces",
          "pair.ha", "pair.firmware.1", "pair.firmware.2", "standalone.collect", "standalone.plan")
CANDIDATE = (*COMMON[:5], "pair.list", *COMMON[5:], "approval", "apply", "readback", "undo-plan", "undo", "restore-readback")
TABLE = "firewall address"
APPROVE = "docker compose exec netops netops admin approve "
HEX = r"[0-9a-f]{64}"

# switch_read exposes the parsed rows but not the selected function. Resolve the
# registered parser for the same verified identity in each pinned offline image.
PROBE = """
import json, sys
from netops import __version__
from netops_core import platforms, tested
from netops_helper import tables
model, version, build = sys.argv[1:]
parser = tables.QUERY_PARSERS["fortinet", "interface", "physical_interfaces"]
if hasattr(parser, "select"):
    identity = None
    if hasattr(platforms, "device_identity"):
        identity = platforms.device_identity("fortios", version, model, build=build)
    parser = parser.select(identity)
support = tested.device_firmware("fortios", version + " build" + build, model)
print(json.dumps(dict(version=__version__, parser=parser.__name__, support=support["status"])))
"""


def require(condition):
    if not condition:
        raise ValueError("scenario expectation failed")


def probe(image, version, role):
    result = subprocess.run(
        ["docker", "run", "--rm", "--pull=never", "--network=none", "--read-only",
         "--cap-drop=ALL", "--user=51000:51000", "--entrypoint=python", image,
         "-IBc", PROBE, *SYSTEMS[role][:3]], check=True, capture_output=True, text=True, timeout=90)
    observed = json.loads(result.stdout)
    require(observed == {"version": version, "parser": "physical", "support": "tested"})
    return {"parser": "physical", "support": "tested"}


# Explicit substitutions keep member identities, errors, checksums and link state.
STATUS_VARIABLES = (
    (r"(?m)^(System time|Cluster uptime|Cluster state change time): [^\r\n]+", r"\1: *"),
    (r"(?m)^([A-Za-z][A-Za-z0-9 /-]*): \d+\.\d+\(\d{4}-\d{2}-\d{2} \d{2}:\d{2}\)(?=\r?$)", r"\1: *"),
)
HA_VARIABLES = (
    (r"(?m)^(Cluster Uptime: )[^\r\n]+", r"\1*"),
    (r"\(updated \d+ seconds? ago\)", "(updated *)"),
    (r"\bsessions=\d+, average-cpu-user/nice/system/idle=(?:\d+%/){3}\d+%, memory=\d+%", "usage=*"),
    (r"(rx-bytes/packets/dropped/errors=)\d+/\d+/(\d+/\d+), tx=\d+/\d+/(\d+/\d+)", r"\1*/*/\2, tx=*/*/\3"),
)


def normalized(step, data):
    # Work on a copy. Keep even the presence of volatile fields significant.
    value = deepcopy(data)
    volatile = []
    if step.endswith(".status") or step == "pair.ha":
        text = value["untrusted_device_output"]
        substitutions = HA_VARIABLES if step == "pair.ha" else STATUS_VARIABLES
        for pattern, replacement in substitutions:
            text = re.sub(pattern, replacement, text)
        value["untrusted_device_output"] = text
        volatile = ["content_sha256", "total_bytes", "returned_bytes"]
    elif step.endswith(".interfaces"):
        volatile = ["captured_at"]
    elif step.startswith("pair.firmware."):
        fields = value["fortiextender_firmware"]["fields"]
        for key in ("cpu_usage", "mem_usage", "temperature"):
            if key in fields:
                fields[key] = "*"
    elif step == "standalone.collect":
        volatile = ["run_id"]
    elif step == "standalone.plan":
        approval = value["approval"]
        preview_id = approval.pop("preview_id")
        require(approval["approve_command"] == APPROVE + preview_id)
        approval["approve_command"] = APPROVE
    for key in volatile:
        if key in value:
            value[key] = "*"
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def check_status(text, role):
    model, version, build, mode = SYSTEMS[role]
    prefix = f"Version: {model} v{version},build{build}"
    lines = text.splitlines()
    require([line.partition(",build")[0] for line in lines if line.startswith("Version: ")]
            == [f"Version: {model} v{version}"])
    require(any(line == prefix or line.startswith(prefix + ",") for line in lines))
    require_field(lines, "Current HA mode", mode)
    require(re.search(r"(?m)^Serial-Number: \S+", text))


def require_field(lines, name, expected):
    values = [line.partition(":")[2].strip() for line in lines if line.partition(":")[0].strip() == name]
    require(values == [expected])


def check_ha(text):
    lines = [line.strip() for line in text.splitlines()]
    require_field(lines, "HA Health Status", "OK")
    require_field(lines, "Model", "FortiGate-80F")
    require_field(lines, "Mode", "HA A-P")
    require_field(lines, "number of member", "2")
    roles = {}
    members = set()
    synced = []
    for line in lines:
        field, _, value = line.partition(":")
        role = field.strip()
        if role in ("Primary", "Secondary") and re.fullmatch(r"\s*\w+,\s*HA operating index = \d+", value):
            require(role not in roles)
            roles[role] = value.partition(",")[0].strip()
        # Usage and link statistics repeat member headers without a sync state.
        if "(updated " in line:
            match = re.fullmatch(r"(\w+)\(updated [^)]+\):\s*(.*)", line)
            require(match and match[2] in ("", "in-sync"))
            members.add(match[1])
            if match[2]:
                synced.append(match[1])
    require(len(synced) == len(members) == 2 and set(synced) == members == set(roles.values()))


def check_interfaces(data):
    require(data["profile"] == "fortinet" and data["table"] == "interface" and data["status"] == "ok")
    require(data["has_more"] is False and data["unparsed"] == [] and data["coverage"]["complete"] is True)
    count = data["coverage"]["parsed_records"]
    require(type(count) is int and count == len(data["records"]) and count > 0)
    names = set()
    for row in data["records"]:
        require(isinstance(row["name"], str) and row["oper_status"] in ("up", "down"))
        name = row["name"].strip()
        require(name and name not in names)
        names.add(name)
    require([(source["query"], source["status"]) for source in data["sources"]] == [("physical_interfaces", "ok")])


def check_plan(data, request, op):
    require(data["result"] == "ready" and data["platform"] == "fortios" and data["firmware"] == "7.6.9 build3752")
    require(data["firmware_support"]["status"] == "tested" and re.fullmatch(HEX, data["plan_sha256"]))
    check_object(data, request, op)


def check_object(data, request, op):
    require(data["op"] == op and all(data[k] == request[k] for k in ("key", "table", "device")))


def check_confirmation(data, request, op):
    check_object(data, request, op)
    require(data["status"] == "finished" and data["result"] == "confirmed")
    require(data["differences_total"] == 0 and data["differences"] == [])
    require(re.fullmatch("[0-9a-f]{32}", data["change_id"]))


def check_readback(data, request):
    require(data["target"] == request["device"] and data["platform"] == "fortios" and data["section"] == TABLE)
    require(data["capture_complete"] is True and data["redaction"] == "full" and data["matched_lines"] == 1)
    lines = [line.strip() for line in data["untrusted_device_output"].splitlines()]
    key = request["key"]
    start, = (i for i, line in enumerate(lines) if line in (f'edit "{key}"', "edit " + key))
    body = lines[start + 1:lines.index("next", start + 1)]
    commands = [line.split() for line in body if line]
    require(not any(parts[0] in ("edit", "end") for parts in commands))
    subnets = [parts for parts in commands if parts[1:2] == ["subnet"]]
    require(subnets == [["set", "subnet", "192.0.2.248", "255.255.255.252"]])


def check_coverage(data):
    complete = data["evaluation_complete"]
    coverage = data["coverage"]
    require(type(complete) is bool and coverage["complete"] is complete)
    counts = coverage["counts"]
    outcomes = coverage.get("outcomes", {})
    require(isinstance(counts, dict) and {"evaluated", "not_evaluated"} <= counts.keys())
    require(isinstance(outcomes, dict))
    for counters in (counts, outcomes):
        require(all(type(value) is int and value >= 0 for value in counters.values()))
    gaps = [coverage.get(key, []) for key in ("inherent_gaps", "actionable_gaps")]
    require(all(isinstance(group, list) for group in gaps))
    rules = coverage.get("rule_outcomes", {})
    require(isinstance(rules, dict))
    partial = (any(gaps) or counts["not_evaluated"] > 0 or outcomes.get("not_evaluated", 0) > 0
               or "not_evaluated" in rules.values())
    require(complete is not partial)
    return "complete" if complete else "partial"


class Comparison:
    def __init__(self, config, protocol):
        self.config = config
        self.protocol = protocol
        self.baseline = {}
        self.tokens = set()

    @contextmanager
    def step(self, name):
        record = {"version": self.version, "step": name, "status": "FAIL"}
        self.protocol["steps"].append(record)
        yield record
        record["status"] = "PASS"

    def verify(self, record, data):
        step = record["step"]
        digest = hashlib.sha256(normalized(step, data)).hexdigest()
        record["sha256"] = digest
        if self.version == OLD:
            self.baseline[step] = digest
        elif step in COMMON and self.baseline[step] != digest:
            self.protocol["differences"].append(step)
            raise ValueError("parity mismatch")

    def payload(self, result):
        # Also inspect text blocks, _meta and fields omitted from parity.
        raw = json.dumps(result, ensure_ascii=False)
        require(not any(token in raw for token in self.tokens))
        sensitive = r"(?:login-password|password|psk(?:secret)?|community|secret|token|api[_-]?key)"
        require(not re.search(r"\bENC\s+\S|\bBearer\s+\S|-----BEGIN [^-]*PRIVATE KEY|"
                              rf'\bset\s+{sensitive}\s+\S|"{sensitive}"\s*:', raw, re.I))
        data = result["structuredContent"]
        # Gateway text mirrors the authoritative object. Preserve JSON types
        # (in particular true vs 1) while ignoring formatting and key order.
        blocks = result["content"]
        require(len(blocks) == 1 and blocks[0]["type"] == "text")
        mirror = json.loads(blocks[0]["text"])
        require(json.dumps(mirror, sort_keys=True, allow_nan=False) ==
                json.dumps(data, sort_keys=True, allow_nan=False))
        require(data.get("ok", True) is True and not data.get("error_code"))
        require(data.get("next_offset") is None and data.get("offset", 0) == 0)
        return data

    def ssh(self, role, query, **parameters):
        target = self.config[role]
        args = dict(target=target, platform="fortinet", query=query)
        if parameters:
            args["parameters"] = parameters
        data = self.payload(self.gateways[role]("ssh_read", args))
        require(data["ok"] is True and data["target"] == target and data["query"] == query)
        require(data["platform"] == "fortinet" and data["complete"] is True and data["rc"] in (0, None))
        require(data.get("status", "ok") == "ok" and "--More--" not in data["untrusted_device_output"])
        return data

    def helper(self):
        for role, identity in SYSTEMS.items():
            with self.step(role + ".status") as record:
                data = self.ssh(role, "system_status")
                check_status(data["untrusted_device_output"], role)
                record.update(model=identity[0], firmware=identity[1], build=identity[2])
                self.verify(record, data)
            with self.step(role + ".interfaces") as record:
                target = self.config[role]
                data = self.payload(self.gateways[role]("switch_read", dict(target=target, table="interface")))
                require(data["ok"] is True and data["target"] == target)
                check_interfaces(data)
                evidence = probe(self.config[self.version]["image"], self.version, role)
                record.update(evidence, rows=len(data["records"]))
                self.verify(record, data)
        with self.step("pair.ha") as record:
            data = self.ssh("pair", "ha_status")
            check_ha(data["untrusted_device_output"])
            self.verify(record, data)
        serials = sorted(self.config["serials"])
        if self.version == RC:
            with self.step("pair.list") as record:
                data = self.ssh("pair", "extender_list")
                require(data["status"] == "ok" and not data["untrusted_device_output"])
                require(data["firmware_support"]["status"] == "tested")
                listed = sorted(data["fortiextender_serials"])
                require(listed == serials)
                serials = listed
                record["units"] = len(serials)
                self.verify(record, data)
        for index, serial in enumerate(serials, 1):
            with self.step(f"pair.firmware.{index}") as record:
                data = self.ssh("pair", "extender_firmware", serial=serial)
                require(data["status"] == "ok" and not data["untrusted_device_output"])
                require(data["firmware_support"]["status"] == "tested")
                unit = data["fortiextender_firmware"]
                require(unit["serial"] == serial and unit["model_code"] == "E11F" and unit["identity_check"] == "model-matched")
                image = re.fullmatch(r"FXTE11F-v(\d+\.\d+\.\d+)-build(\d+)", unit["image"])
                require(image and image[1] == unit["version"] and int(image[2]) == unit["build"] and unit["hardware_version"])
                record.update(model="101F", support="tested", firmware=image[1], build=int(image[2]))
                self.verify(record, data)

    def collect(self):
        with self.step("standalone.collect") as record:
            device = self.config["standalone"]
            data = self.payload(self.gateways["standalone"]("audit_collect", dict(device=device)))
            require(data["ok"] is True and data["device"] == device and type(data["run_id"]) is int and data["run_id"] > 0)
            record["evaluation"] = check_coverage(data)
            record["evaluation_complete"] = data["evaluation_complete"]
            self.verify(record, data)

    def admin(self, request):
        call = self.gateways["standalone"]
        with self.step("standalone.plan") as record:
            preview = self.payload(call("admin_preview", request))
            check_plan(preview, request, "create")
            approval = preview["approval"]
            require(approval["status"] == "required" and re.fullmatch("[0-9a-f]{32}", approval["preview_id"]))
            self.verify(record, preview)
            record["plan_sha256"] = preview["plan_sha256"]
        if self.version == OLD:
            return

        with self.step("approval"):
            print("Review with docker compose exec netops netops admin approve --list")
            print("To approve, run", approval["approve_command"])
            require(input("After host approval and checking MCP undo is enabled, type approved: ") == "approved")
        change = None
        try:
            with self.step("apply") as record:
                self.protocol["restoration"] = "unverified"
                result = call("admin_apply", dict(request, expected_plan_sha256=preview["plan_sha256"]))
                applied = result["structuredContent"]
                check_object(applied, request, "create")
                require(applied["result"] == "confirmed" and applied["request_id"] == request["request_id"])
                require(re.fullmatch("[0-9a-f]{32}", applied["change_id"]))
                change = applied["change_id"]
                check_confirmation(self.payload(result), request, "create")
                self.verify(record, applied)
            with self.step("readback") as record:
                readback = self.payload(call("config_read", dict(
                    target=request["device"], platform="fortios", section=TABLE, redaction="full",
                    contains=request["key"], context=6)))
                require(readback["ok"] is True)
                check_readback(readback, request)
                self.verify(record, readback)
        finally:
            if change:
                self.undo(call, change, request)

    def undo(self, call, change, request):
        args = dict(change_id=change, reason="Remove the acceptance address")
        with self.step("undo-plan") as record:
            inverse = self.payload(call("admin_undo_preview", args))
            check_plan(inverse, request, "delete")
            record["plan_sha256"] = inverse["plan_sha256"]
        with self.step("undo") as record:
            print("Delete temporary firewall address", request["key"], "with plan SHA-256", inverse["plan_sha256"])
            require(input("To approve the deletion, type undo: ") == "undo")
            undone = self.payload(call("admin_undo", dict(args, expected_plan_sha256=inverse["plan_sha256"])))
            check_confirmation(undone, request, "delete")
            require(undone["change_id"] != change and undone["request_id"] == "undo-" + change)
            self.verify(record, undone)
            self.protocol["restoration"] = "service_confirmed"
        with self.step("restore-readback") as record:
            data = self.payload(call("config_read", dict(
                target=request["device"], platform="fortios", section=TABLE, redaction="full",
                contains=request["key"], context=0)))
            require(data["ok"] is True and data["target"] == request["device"])
            require(data["platform"] == "fortios" and data["section"] == TABLE and data["redaction"] == "full")
            require(data["capture_complete"] is True and type(data["matched_lines"]) is int)
            require(data["matched_lines"] == 0 and data["untrusted_device_output"] == "")
            self.verify(record, data)
            self.protocol["restoration"] = "readback_confirmed"

    def run(self, gateway):
        config = self.config
        require(config["standalone"] and config["pair"] and config["standalone"] != config["pair"])
        require(len(config["serials"]) == len(set(config["serials"])) == 2)
        require(all(re.fullmatch("FXE11F[A-Z0-9]{8,10}", serial) for serial in config["serials"]))
        require(re.fullmatch("[0-9a-f]{40}", config["candidate_commit"]))
        for version in (OLD, RC):
            endpoint = config[version]
            require(re.fullmatch(r"[^\s@]+@sha256:" + HEX, endpoint["image"]))
            for filename in (endpoint["token_file"], endpoint["auditor_token_file"],
                             endpoint.get("ha", endpoint)["token_file"]):
                token = Path(filename).read_text().strip()
                require(token)
                self.tokens.add(token)
        identity = {"candidate_commit": config["candidate_commit"], "candidate_image": config[RC]["image"].split("@")[1]}
        self.protocol.update(identity)
        request = dict(device=config["standalone"], table=TABLE, op="create",
                       key="accept-" + secrets.token_hex(8), changes={"subnet": "192.0.2.248/30"},
                       request_id=secrets.token_hex(16), reason="Release acceptance",
                       user_request="Create the temporary address for readback and undo.")
        for version, expected in ((OLD, COMMON), (RC, CANDIDATE)):
            self.version = version
            endpoint = config[version]
            default = gateway(version, endpoint)
            self.gateways = {"standalone": default, "pair": gateway(version, endpoint["ha"]) if "ha" in endpoint else default}
            self.helper()
            self.collect()
            self.admin(request)
            steps = tuple(r["step"] for r in self.protocol["steps"] if r["version"] == version and r["status"] == "PASS")
            require(steps == expected)
        require(not self.protocol["differences"])
        return identity


def compare(config, gateway, protocol):
    return Comparison(config, protocol).run(gateway)
