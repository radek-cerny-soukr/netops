"""Generate the schema 2 overview and per-measurement support detail.

Run python -B -m release.support_records from the repository root. The release
tools read the role catalogs. No product module reads release evidence at runtime.
"""
from __future__ import annotations

import argparse
import ast
from datetime import date
from functools import cache
from hashlib import sha256
from html import escape
from importlib.resources import files
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys

from release import check_source, support_matrix as matrix

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
CURRENT = matrix.current_release(ROOT)
# Pin the ordered 1.0.23 snapshot in support-records.json independently of Core.
FIRMWARE_1_0_23_SHA256 = "0917466c60567099f8e9cf3eed9060724e38bdba58aba25ab0b98260a516e36a"
MISSING = "not recorded"
SUPPORTED = "Verified live and supported"
UNAVAILABLE = "Verified live as unavailable"
LIMITED = "Limited support"
UNKNOWN = "Not yet verified"


def core_firmware():
    """Preserve the order and exact spelling used by Core for connection warnings."""
    tested = runpy.run_path(str(ROOT / "components/netops-core/src/netops_core/tested.py"))
    systems = {os: [list(item) if isinstance(item, tuple) else item for item in entries]
               for os, entries in tested["VERIFIED_FIRMWARE"].items()}
    return {"release": CURRENT, "systems": systems}


def historical_rows(data):
    """Retain aggregate scopes, intervals and nulls. Never infer an action from prose."""
    if data["schema_version"] != 2 or "measurements" in data:
        raise ValueError("expected schema 2 history")
    rows = []
    for row in data["evidence"]:
        if matrix._release_key(row["release"]) >= matrix._release_key(CURRENT):
            raise ValueError("new evidence must have a public receipt")
        record = dict(origin="schema 2", role=matrix.evidence_role(row) or MISSING,
                      device=MISSING, controller=MISSING, operation=MISSING, scope=MISSING,
                      link=MISSING, sha256=MISSING, result=MISSING, cause=MISSING, digest=MISSING)
        rows.append(dict(row, record=record))
    return rows


def load(path=HERE / "support-records.json"):
    return json.loads(path.read_text(encoding="utf-8"))


def frozen_firmware(source):
    snapshot = source.get("core_firmware")
    if sha256(json.dumps(snapshot).encode()).hexdigest() != FIRMWARE_1_0_23_SHA256:
        raise ValueError("historical Core firmware snapshot changed")
    return snapshot


def import_history(data):
    return dict(data, evidence=historical_rows(data), core_firmware=frozen_firmware(load()),
                current_core_firmware=core_firmware(), measurements=[], admin_decisions=[])


def schema_two(source):
    # A scoped measurement cannot be represented by an unqualified schema 2
    # kind. Keep these in the detail, outside the legacy role/build roll-up.
    internal = ("core_firmware", "current_core_firmware", "measurements", "admin_decisions")
    data = {k: v for k, v in source.items() if k not in internal}
    data["evidence"] = [{k: v for k, v in row.items() if k != "record"} for row in data["evidence"]]
    frozen_firmware(source)
    if source.get("current_core_firmware") != core_firmware():
        raise ValueError("Core firmware scope differs from tested.py")
    for original, row in zip(historical_rows(data), source["evidence"], strict=True):
        # Provenance may be recovered later without revising the historical claim.
        record = row.get("record") or {}
        origin, fingerprint = record.get("origin"), record.get("sha256")
        if (not isinstance(origin, str) or not origin.strip()
                or fingerprint != MISSING and not re.fullmatch(r"[0-9a-f]{64}", fingerprint or "")
                or record != dict(original["record"], origin=origin, sha256=fingerprint)):
            raise ValueError("historical metadata changed")
    findings = matrix.Findings()
    matrix.check_evidence(data, findings)
    if findings:
        raise ValueError(findings[0])
    return data


def format_json(value, path=()):
    """Keep the original schema 2 layout, with one evidence item per line."""
    level = len(path)
    name = path[-1] if path else None
    if isinstance(value, dict) and (level < 2 or (level == 2 and path[0] == "live_role_scope")
                                    or path in (("matrix", "rows", "*"), ("core_firmware", "systems"),
                                                ("current_core_firmware", "systems"))):
        brackets = "{}"
        items = [json.dumps(k) + ": " + format_json(v, (*path, k)) for k, v in value.items()]
    elif isinstance(value, list) and value and name in (
            "evidence", "rows", "columns", "cells", "notes", "groups", "measurements", "admin_decisions"):
        brackets = "[]"
        items = [format_json(item, (*path, "*")) for item in value]
    else:
        return json.dumps(value, ensure_ascii=False)
    pad = "\n" + " " * level
    return brackets[0] + pad + " " + ("," + pad + " ").join(items) + pad + brackets[1]


# Only the structured, anonymous observation is published. No transport
# output, target, account, session identifier or file supplied by the device.
FIELDS = set("id origin date release commit digest run kind result limits cause device controller "
             "role function operation scope".split())
IMAGE_FIELDS = ("digest_kind", "architecture", "os", "index_digest")
LIVE_FIELDS = FIELDS.union(IMAGE_FIELDS)
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
IDENTITY = {"os", "model", "version", "build"}
SCOPE = ("permissions", "vdom", "ha", "access")
SCOPE_VALUES = {
    "permissions": r"read-only|admin|insufficient",
    "vdom": r"root|global|all|vdom-[0-9]+|none",
    "ha": r"standalone|primary|secondary|cluster|none",
    "access": r"direct|managed",
}
PRIVATE = re.compile(
    r"(?i)\b(?:password|passwd|secret|token|community|psk|serial|hostname|username|imsi|iccid|msisdn|enc)\b"
    r"|@|[/\\]|\b[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b|\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b"
)


@cache
def privacy_rules():
    return check_source.legacy(ROOT)


def validate_image(row):
    """Check the image identity recorded by the live measurement runner."""
    if not isinstance(row["commit"], str) or not re.fullmatch(r"[0-9a-f]{40}", row["commit"]):
        raise ValueError("expected full measured commit")
    run = row["run"]
    if not isinstance(run, str) or run != run.strip() or run.lower() in ("", "unknown", MISSING):
        raise ValueError("expected measurement run ID")
    if row["os"] != "linux" or row["architecture"] not in ("amd64", "arm64"):
        raise ValueError("unsupported image platform")
    if row["digest"] is None:
        raise ValueError("missing image digest")
    index = row["index_digest"]
    if row["digest_kind"] == "config":
        if index is not None:
            raise ValueError("local configuration cannot have an index digest")
    elif row["digest_kind"] == "manifest":
        if not isinstance(index, str) or not DIGEST.fullmatch(index) or index == row["digest"]:
            raise ValueError("expected distinct platform manifest and index digests")
    else:
        raise ValueError("unknown image digest kind")


def receipt(row):
    """Validate before storage and hash exactly the public UTF-8 bytes."""
    # A later withdrawal belongs to the review history, outside the measured bytes.
    if "invalidated" in row:
        row = row.copy()
        if row.pop("invalidated") not in ("selection changed", "command changed", "parser changed",
                                          "permissions changed", "scope changed", "superseded"):
            raise ValueError("invalid withdrawal reason")
    if not isinstance(row.get("release"), str) or not matrix.RELEASE.fullmatch(row["release"]):
        raise ValueError("invalid evidence release")
    live = row.get("origin") == "device" and matrix._release_key(row["release"]) >= (1, 0, 29)
    if set(row) != (LIVE_FIELDS if live else FIELDS) or set(row["scope"]) != set(SCOPE):
        raise ValueError("unexpected evidence fields")
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", row["id"]):
        raise ValueError("invalid evidence identifier")
    if row["date"]:
        date.fromisoformat(row["date"])
    if row["digest"] is not None and (not isinstance(row["digest"], str) or not DIGEST.fullmatch(row["digest"])):
        raise ValueError("invalid image digest")
    if live:
        validate_image(row)
    elif row["commit"] and not matrix.COMMIT.fullmatch(row["commit"]):
        raise ValueError("invalid commit")
    kind = row["kind"]
    if kind not in ("synthetic", "archive", "read", "preview", "write", "readback", "return"):
        raise ValueError("unknown measurement kind")
    if row["origin"] != (kind if kind in ("archive", "synthetic") else "device"):
        raise ValueError("inconsistent evidence origin")
    for identity in (row["device"], row["controller"]):
        if identity is None:
            continue
        if set(identity) != IDENTITY or any(v is not None and not re.fullmatch(
                r"[A-Za-z0-9_.:+() -]+", v) for v in identity.values()):
            raise ValueError("expected product type and firmware")
        if PRIVATE.search(identity["model"] or "") or re.search(r"(?i)\b(?:FX|FSW)[A-Z0-9]{10,}", identity["model"] or ""):
            raise ValueError("private device identifier")
    for field in FIELDS - {"device", "controller", "scope", "digest", "release", "date", "commit"}:
        value = row[field]
        if value is None:
            continue
        if field == "function" and row["role"] == "Admin" and "/" in value:
            if not re.fullmatch(r"[a-z0-9_-]+(?: [a-z0-9_-]+)+(?:/[a-z0-9_-]+)+", value):
                raise ValueError("invalid Admin subtable")
            continue
        # Dots separate ID components. Keep the checks for sensitive words
        # and run the release privacy rules over the original receipt below.
        checked = value.replace(".", " ") if field == "id" else value
        if (not re.fullmatch(r"[A-Za-z0-9_.(),+ -]+", value)
                or PRIVATE.search(checked) and field not in ("function", "operation")):
            raise ValueError("private or invalid measurement field")
    for field, value in row["scope"].items():
        if value not in (None, "unknown") and not re.fullmatch(SCOPE_VALUES[field], value):
            raise ValueError("expected anonymous scope")
    text = json.dumps(row, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    if check_source.lab_identifier_types(text) or check_source.privacy_text(privacy_rules(), "receipt.json", text):
        raise ValueError("private identifier")
    return text.encode()


def verify_receipt(row, directory):
    observation = {k: v for k, v in row.items() if k not in ("link", "sha256")}
    expected = receipt(observation)
    link = f"evidence/{row['release']}/{row['id']}.json"
    path = directory / link
    if row.get("link") != link or path.resolve() != directory.resolve() / link or not path.is_file():
        raise ValueError("missing public evidence file")
    data = path.read_bytes()
    if data != expected or sha256(data).hexdigest() != row.get("sha256"):
        raise ValueError("public receipt or fingerprint mismatch")


@cache
def platforms():
    # Release checks can run on a source archive without installing the product.
    # Core uses package-relative imports and reads the version from netops.
    roots = [str(ROOT / "components/netops-core/src"), str(ROOT / "src")]
    sys.path[:0] = roots
    try:
        from netops_core import platforms as api
        return api
    finally:
        del sys.path[:len(roots)]


def identity(fields):
    if not fields or any((fields.get(k) or "").strip().lower() in ("", "unknown", MISSING)
                         for k in ("os", "version", "model")):
        return None
    api = platforms()
    try:
        device = api.device_identity(fields["os"], fields["version"], fields["model"], build=fields["build"])
    except (ValueError, api.PlatformError):
        return None
    if not all(device.key) or device.build in ("unknown", MISSING):
        return None
    if device.os in ("fortios", "fortiadc", "fortiswitch", "fortiextender"):
        if not re.fullmatch(r"\d+\.\d+\.\d+", device.version) or not device.build.isdigit():
            return None
    return device.key


def support_key(row):
    scope = row["scope"]
    device = identity(row["device"])
    controller = identity(row["controller"])
    if (not device or any(scope.get(k) in (None, "unknown") for k in SCOPE)
            or not all(row.get(k) for k in ("role", "function", "operation"))):
        return None
    if device[1] in ("fortiextender", "fortiswitch"):
        if scope["access"] != "managed" or not controller or controller[1] != "fortios":
            return None
    elif scope["access"] != "direct" or row["controller"] is not None:
        return None
    return (controller, device, row["role"], row["function"], row["operation"], *(scope[k] for k in SCOPE))


@cache
def helper():
    # Read the slot types in the same isolated catalog probe as the schema 2
    # tables. Query names alone do not identify a managed target.
    probe = matrix.REGISTRY_PROBE + """
print(json.dumps({name: [s.kind for s in query.slots.values()]
                  for name, query in READ_QUERIES["fortinet"].items()}))
"""
    catalog, slots = subprocess.check_output(
        [sys.executable, "-I", "-B", "-c", probe, str(ROOT)], text=True, timeout=120
    ).splitlines()
    return json.loads(catalog), json.loads(slots)


@cache
def profiles():
    return matrix.admin_profiles(ROOT)


@cache
def fortiadc_reads():
    """The FortiADC reads outside the query catalog as (function, operation), from the declared tested builds."""
    declared = runpy.run_path(str(ROOT / "components/netops-core/src/netops_core/plugins/ft/identity/tested_builds.py"))
    policy = ROOT / "components/netops-core/src/netops_core/plugins/ft/disclosure/config_fortiadc.py"
    names = {node.targets[0].id: node.value for node in ast.parse(policy.read_text(encoding="utf-8")).body
             if isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)}
    sections = {node.value for name in ("DEFAULT_OBJECT_SECTIONS", "OBJECT_SECTIONS") for node in ast.walk(names[name])
                if isinstance(node, ast.Constant)}
    reads = {("config_read", operation) for operation in ("full export", "full export with defaults", *sections)}
    for os, function in declared["FUNCTIONS"]:
        recipe = re.fullmatch(r"fortios_diagnostics (\w+) for FortiADC", function)
        if os == "fortiadc" and recipe:
            reads.add(("fortios_diagnostics", recipe[1]))
        elif os == "fortiadc" and function == "triage_slb":
            reads.add((function, "virtual server"))
    return reads


@cache
def fortinet_audit_resources():
    # Tooling runs from an unpacked tree without the product or its dependencies installed.
    # Anchor resources to that tree without executing the plugin's package initializer.
    package = ROOT / "components/netops-core/src/netops_core/plugins/ft/audit"
    spec = spec_from_file_location("netops_core.plugins.ft.audit", package / "__init__.py")
    return files(module_from_spec(spec))


@cache
def audit_rules(catalog):
    if catalog == "fortios":
        path = fortinet_audit_resources() / "fortios.json"
    elif catalog in ("fortiadc", "fortiswitch"):
        path = fortinet_audit_resources() / "catalog" / (catalog + ".json")
    elif catalog in ("exos", "fabric-engine"):
        # the audit layer of the Extreme plugin (1025-p-xt-u2, 1025-p-xt-u4)
        path = ROOT / "components/netops-core/src/netops_core/plugins/xt/audit/catalog" / (catalog + ".json")
    elif catalog in ("cisco-ios", "cisco-nxos"):
        path = ROOT / "components/netops-core/src/netops_core/plugins/cs/audit/catalog" / (catalog + ".json")
    elif catalog in ("arista-eos", "juniper-junos"):
        family = "ar" if catalog == "arista-eos" else "ju"
        path = ROOT / f"components/netops-core/src/netops_core/plugins/{family}/audit/catalog" / (catalog + ".json")
    elif catalog == "linux":
        # the audit layer of the Linux plugin
        path = ROOT / "components/netops-core/src/netops_core/plugins/lx/audit/catalog/linux.json"
    elif catalog == "ruckus":
        # the audit layer of the Ruckus plugin
        path = ROOT / "components/netops-core/src/netops_core/plugins/ru/audit/catalog/ruckus.json"
    else:
        path = ROOT / "components/netops-auditor/src/netops_auditor/catalog" / (catalog + ".json")
    return {(r["id"], r["check"]) for r in load(path)["rules"]}


def implemented(key):
    _, device, role, function, operation, *_ = key
    os = device[1]
    spec = platforms().MANIFEST.get(os)
    if role == "Helper":
        if os in ("fortiextender", "fortiswitch"):
            profile = "fortinet"
        elif spec and spec.helper:
            profile = spec.helper
        else:
            return False
        catalog, slots = helper()
        if profile == "fortinet":
            kinds = slots.get(operation, ())
            target = ("fortiextender" if "fortios_extender_serial" in kinds else
                      "fortiswitch" if "managed_switch_serial" in kinds else "fortios")
            if target != os:
                return False
        if function == "ssh_read":
            return operation in catalog["queries"].get(profile, ())
        if profile == "fortiadc" and function in catalog["tools"] and (function, operation) in fortiadc_reads():
            return True
        if os == "fortiswitch":
            profile = "fortinet:managed_switch"
        return operation in catalog["tables"].get(profile, {}).get(function, ())
    if role == "Admin" and spec and spec.admin:
        return operation in profiles().get((spec.admin, function), {}).get("ops", ())
    if role == "Auditor" and spec and spec.auditor:
        return (function, operation) in audit_rules(spec.auditor)
    return False


def outcome(row, key):
    if (not key or row.get("invalidated") or row["release"] != CURRENT or row["origin"] != "device"
            or row["cause"] in ("environment", "account")
            or not row["commit"] or not row["date"] or not row["run"] or not implemented(key)):
        return UNKNOWN
    if row["role"] == "Admin":
        if row["kind"] not in ("write", "readback", "return") or row["scope"]["permissions"] != "admin":
            return UNKNOWN
    elif row["kind"] != "read" or row["scope"]["permissions"] not in ("read-only", "admin"):
        return UNKNOWN
    if row["result"] == "unavailable" and row["cause"] in ("syntax", "unsupported"):
        return UNAVAILABLE
    if row["result"] == "limited" and row["limits"]:
        return LIMITED
    if row["result"] == "success" and not row["limits"] and not row["cause"]:
        return SUPPORTED
    return UNKNOWN


def evaluate(rows, decisions, directory=HERE):
    """Resolve current claims. A write, its readback and its return are distinct observations."""
    by_id, states, runs, claims = {}, {}, {}, {}
    run_images, digest_kinds, image_identities = {}, {}, {}
    for row in rows:
        verify_receipt(row, directory)
        rid = row["id"]
        if rid in by_id:
            raise ValueError(f"duplicate measurement {rid}")
        by_id[rid] = row
        key = support_key(row)
        image = (row["release"], row["commit"], row["digest"])
        if "digest_kind" in row:
            image += tuple(row[field] for field in IMAGE_FIELDS)
            if run_images.setdefault(row["run"], image) != image:
                raise ValueError(f"inconsistent image for measurement {rid}")
            # The same index may select different platforms, but its digest
            # cannot also identify a platform manifest or a configuration.
            for digest, kind in ((row["digest"], row["digest_kind"]), (row["index_digest"], "index")):
                if digest is not None and digest_kinds.setdefault(digest, kind) != kind:
                    raise ValueError(f"inconsistent digest kind for measurement {rid}")
            identity = (row["os"], row["architecture"], row["commit"])
            if image_identities.setdefault(row["digest"], identity) != identity:
                raise ValueError(f"inconsistent image identity for measurement {rid}")
        runs[rid] = (key, image, row["run"])
        states[rid] = outcome(row, key)
    verified = {runs[rid] for rid, r in by_id.items()
                if r["kind"] == "readback" and states[rid] == SUPPORTED}
    limited = {(runs[rid], r["limits"]) for rid, r in by_id.items()
               if r["kind"] == "readback" and states[rid] == LIMITED}
    for rid, row in by_id.items():
        if row["kind"] == "write" and states[rid] in (SUPPORTED, LIMITED) and runs[rid] not in verified:
            if states[rid] != LIMITED or (runs[rid], row["limits"]) not in limited:
                states[rid] = UNKNOWN
        if states[rid] != UNKNOWN:
            claim = (runs[rid][0], row["kind"])
            if claims.setdefault(claim, states[rid]) != states[rid]:
                raise ValueError(f"conflict for {claim} at {rid}")

    # Only an explicit independent decision naming the three receipts may
    # supply a candidate to the Admin list generator. This never updates roles.
    additions = []
    for decision in decisions:
        ids = [decision.get(k) for k in ("write", "readback", "undo")]
        if (not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", decision.get("approval", ""))
                or any(states.get(i) != SUPPORTED for i in ids)
                or [by_id[i]["kind"] for i in ids] != ["write", "readback", "return"]
                or len({runs[i] for i in ids}) != 1):
            raise ValueError("incomplete or mismatched Admin decision")
        additions.append(runs[ids[0]][0])
    return states, additions


def cell(value):
    return escape(str(value) if value is not None else MISSING, quote=False).replace("|", r"\|").replace("\n", " ")


def firmware_table(core):
    yield "| OS | Required model | Firmware |"
    yield "|---|---|---|"
    for os, entries in core["systems"].items():
        for entry in entries:
            model, firmware = ("—", entry) if isinstance(entry, str) else entry
            yield f"| {cell(os)} | {cell(model)} | {cell(firmware)} |"


def details(source, states):
    history = source["matrix"]
    lines = ["# Support by measurement", "",
             "The historical cells below describe only the releases, builds and limits in their linked records. "
             "See the [original qualifications](../docs/verified-support.md) and [schema 2 data](support-evidence.json). "
             f"Only new live evidence can verify NetOps {CURRENT}. A read or preview cannot establish write support.",
             "", "## Core firmware checks", ""]
    core = source["core_firmware"]
    lines.extend([f"NetOps {core['release']} compared the exact firmware string for each OS. "
                  "A dash means the check did not require a model. These checks do not grant permission "
                  "to run an operation or establish live verification for a role.", ""])
    lines.extend(firmware_table(core))
    current = source["current_core_firmware"]
    if current != core:
        lines.extend(["", "### Current firmware checks", "",
                      f"NetOps {current['release']} compares the exact firmware string for each OS.", ""])
        lines.extend(firmware_table(current))
    for row in source["devices"]["rows"]:
        for item in row.get("firmware") or ():
            if isinstance(item, dict) and item.get("previously_verified"):
                lines.extend(["", f"{matrix.firmware_name(item)} was {matrix.build_status(item)}."])
    lines.extend(["", "## Historical observations", "", history["legend"], ""])
    titles = ["OS (profile)", "Verified live on", *(c["title"] for c in history["columns"])]
    lines.extend(["| " + " | ".join(titles) + " |", "|" + "---|" * len(titles)])
    for row in history["rows"]:
        cells = [row["label"], row["verified_on"]]
        for item in row["cells"]:
            links = " ".join(f"[{n}](#{rid})" for n, rid in enumerate(item.get("evidence", ()), 1))
            cells.append((item["text"] + " " + links).rstrip())
        lines.append("| " + " | ".join(cells) + " |")
    lines.extend(["", "## Historical evidence by ID", "",
                  "Each row preserves the recorded scope. A missing build is shown as “not recorded”. "
                  "Several devices or operations can share a historical observation.", "",
                  f"| ID | Platform and build | Role and function | Kind | NetOps | Date | Commit | Limits | {CURRENT} |",
                  "|---|---|---|---|---|---|---|---|---|"])
    for row in source["evidence"]:
        rid = row["id"]
        builds = ", ".join(f"{p} {build or MISSING}" for p, versions in row["build"].items() for build in versions)
        function = " / ".join(f"{k}={', '.join(v) if isinstance(v, list) else v}" for k, v in row["function"].items())
        cells = [builds, row["record"]["role"] + " · " + function, ", ".join(row["kind"]),
                 row["release"], row["date"], row["commit"], row["limits"], UNKNOWN]
        lines.append(f'| <a id="{rid}"></a>`{rid}` | ' + " | ".join(map(cell, cells)) + " |")
    if states:
        lines.extend(["", "## Measurements by exact scope", "",
                      f"| Evidence | Controller → device | Role / function / operation | Scope | Kind | NetOps | "
                      f"Date | Commit | Limits and cause | {CURRENT} | SHA-256 |",
                      "|---|---|---|---|---|---|---|---|---|---|---|"])
        for row in source["measurements"]:
            devices = " → ".join(" ".join(d[k] or MISSING for k in ("os", "model", "version", "build"))
                                 for d in (row["controller"], row["device"]) if d)
            values = [devices, " / ".join(row[k] for k in ("role", "function", "operation")),
                      ", ".join(f"{k}={row['scope'][k] or MISSING}" for k in SCOPE), row["kind"], row["release"],
                      row["date"], row["commit"], row.get("invalidated") or row["limits"] or row["cause"],
                      states[row["id"]], row["sha256"]]
            lines.append(f"| [{row['id']}]({row['link']}) | " + " | ".join(map(cell, values)) + " |")
    return "\n".join(lines) + "\n"


def migrate_history_keys(source):
    """Translate legacy schema 2 identifiers only during the one-time import."""
    manifest = platforms().MANIFEST
    keys = {}
    for os, prefix, models in (("exos", "", ("4220", "5320")),
                               ("fabric_engine", "fabric-engine-", ("4220", "5320", "vm"))):
        for model in models:
            keys[prefix + model] = f"{manifest[os].os}.{model}"

    def rekey(mapping):
        result = {keys.get(key, key): value for key, value in mapping.items()}
        if len(result) != len(mapping):
            raise ValueError("duplicate matrix platform")
        return result

    source["platforms"] = rekey(source["platforms"])
    for row in source["evidence"] + source["devices"]["rows"]:
        row["platforms"] = [keys.get(key, key) for key in row["platforms"]]
        if "build" in row:
            row["build"] = rekey(row["build"])
        for item in row.get("firmware") or ():
            if isinstance(item, dict):
                item["builds"] = rekey(item["builds"])


def generate(source, directory=HERE, *, receipts=None):
    public = schema_two(source)
    if receipts is None:
        receipts = directory
    states, additions = evaluate(source["measurements"], source["admin_decisions"], receipts)
    if any(row["id"] in states for row in public["evidence"]):
        raise ValueError("duplicate historical evidence ID")
    text = details(source, states)
    (directory / "support-evidence.json").write_text(format_json(public) + "\n", encoding="utf-8", newline="\n")
    (directory / "support-details.md").write_text(text, encoding="utf-8", newline="\n")
    return additions


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=HERE)
    parser.add_argument("--import-history", type=Path, help="one-time import from the original schema 2 file")
    args = parser.parse_args()
    if args.import_history:
        source = import_history(matrix.load_evidence(args.import_history))
        migrate_history_keys(source)
        with (args.output / "support-records.json").open("x", encoding="utf-8", newline="\n") as f:
            f.write(format_json(source) + "\n")
    else:
        source = load()
    generate(source, args.output, receipts=HERE)
    if not args.import_history and args.output == HERE:
        verified = matrix.render_documents(ROOT, source)[matrix.VERIFIED]
        (ROOT / matrix.VERIFIED).write_text(verified, encoding="utf-8", newline="\n")
    print(f"{len(source['platforms'])} platforms, {len(source['evidence'])} historical records, "
          f"{len(source['measurements'])} new measurements")


if __name__ == "__main__":
    main()
