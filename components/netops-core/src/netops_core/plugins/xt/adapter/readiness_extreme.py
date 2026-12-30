"""What the Extreme platforms add to the Admin's doctor, enrollment, audit gate and one-shot actions.

The shared steps are in the role (netops_admin readiness, enrollment, audit_gate and oneshot), which asks here at the
same places. `platform` is the Admin platform: exos or fabric_engine. A refusal is a :class:`netops_core.api.Rejected`,
which the role converts; what a step needs from the role comes from the host or as an argument."""
from __future__ import annotations

import hashlib
import re
from dataclasses import asdict

from netops_core.api import ACTION_UNSUPPORTED, OBJECT_PROTECTED, Rejected
from netops_core.domain import Role
from netops_core.host import current_host, role_callback
from netops_core.rules import POLICY_NOT_CONFIGURED

from .. import plan as plans
from ..audit import checks_fabric_engine, l1_fabric_engine
from ..plan import exos, exos_vlan_vr, fabric_engine_enrollment
from ..plan.fabric_engine_fabric import PAIR_PROFILES
from . import fabric_engine_save

EXOS = "exos"
FABRIC_ENGINE = "fabric_engine"
OWN_PROFILE_PREFIX = "fabric-engine-"
import_state__OWN_ENROLLMENT = {"fabric_engine": ("--fabric-engine", ("fabric-engine-",))}


# CLI word without spaces, quotes, backslash, help, comments or script expansion.
profiles__SECRET_ALPHABETS = {"exos-word": re.compile(r'[A-Za-z0-9_.,:;@%+=~^*!-]+')}
profiles__KEY_ONLY_TABLES = {EXOS: ("ntp-server", "dns-server", "dns-suffix", "virtual-router",
                                    "dhcp-trusted-port", "netlogin-port")}
profiles__MAINTENANCE = {EXOS: {"exos-restore": ("restore",),
                                "exos-maintenance": ("status", "download", "select-image", "restart")}}
readiness__IDENTITY_PROBES = {EXOS: ("vlan", "Default")}


def default_probe(key, probe):
    return "vlan", "create", {"tag": probe}


enrollment__PROBES = {EXOS: default_probe}

# The doctor and the enrollment of the platform are its own.
own_doctor = frozenset({FABRIC_ENGINE})
own_enrollment = frozenset({FABRIC_ENGINE})
# The live evidence depends on the System Type that the reads of the call observed.
observed_system_type = frozenset({EXOS})
# The snapshot names no image: the firmware is the one of the configuration.
configured_firmware = frozenset({EXOS})
# The administrative state of a port has a firmware support of its own.
port_actions = frozenset({EXOS})
# The rules read the snapshot with the defaults of a verified identity.
identity_context = frozenset({FABRIC_ENGINE})
# The rule catalogue reports the coverage of each rule itself.
rule_coverage = frozenset({FABRIC_ENGINE})
# The rule catalogues whose name is not the name of the platform.
catalogs = {FABRIC_ENGINE: "fabric-engine"}
# The module of the plugin that holds the one-shot actions.
action_layers = {EXOS: "plan.exos_poe"}


# Audit gate --------------------------------------------------------------------------------------------------------

def fabric_engine_snapshot(text, identity):
    """Bind the defaults of a verified identity to this exact ACLI read or prediction."""
    audit_gate = current_host(Role.ADMIN).audit_gate
    return audit_gate.FabricEngineSnapshot(audit_gate.sha256(text), identity.model, identity.build)


def _fabric_engine_tree(text, context):
    audit_gate = current_host(Role.ADMIN).audit_gate
    if not isinstance(context, audit_gate.FabricEngineSnapshot) or context.sha256 != audit_gate.sha256(text):
        raise Rejected(["The Fabric Engine audit snapshot has no matching identity context"],
                       reason_codes=["fabric_engine_audit_unreadable"])
    defaults = (l1_fabric_engine.VM_DEFAULTS
                if (context.model, context.build) in l1_fabric_engine.DEFAULT_BUILDS else {})
    tree = l1_fabric_engine.parse(text, verified=True, defaults=defaults)
    if not tree.snapshot.complete:
        raise audit_gate.Incomplete(["The Fabric Engine audit snapshot is incomplete"], {"configuration": "truncated"})
    return tree


def unknown_default(rule, reason, item):
    """Whether a Fabric Engine rule waits for a default that no verified identity gives and no policy requires it."""
    return (rule.startswith("fabric-engine.") and reason == checks_fabric_engine.UNKNOWN
            and not item.get("required_by_policy"))


def snapshot_gap(platform, tree):
    """The gap of a parsed snapshot that the rules must know."""
    return "unterminated-upm-profile" if platform == EXOS and getattr(tree, "unterminated_upm", False) else None


def rule_requirement(rule, reason, policy):
    """The requirement of a Fabric Engine rule: optional without its policy."""
    return {"required": reason != POLICY_NOT_CONFIGURED,
            "required_by_policy": bool(
                (policy or {}).get({"fabric-engine.ports.protected-disabled": "protected_ports",
                                    "fabric-engine.mgmt.management-vlan": "management_vlans"}.get(rule)))}


def bounces_port(platform, table):
    """Whether the key of this action table is a port."""
    return platform == EXOS and table == exos.BOUNCE_TABLE


def check_policy(plan, policy, text):
    """The objects that the audit policy protects against a change of a Switch Engine VLAN or VRRP router."""
    if plan["platform"] != EXOS:
        return
    table, key = plan["table"], plan["key"]
    if table == "vrrp" and key.split(":", 1)[0].casefold() in {
            v.casefold() for v in policy.get("management_vlans", [])}:
        # switch ip routing: VRRP on a management VLAN is a change of the management VLAN
        raise Rejected(["the requested object is protected by the audit policy"], reason_codes=[OBJECT_PROTECTED])
    if table == "vrrp" and policy.get("protected_ports"):
        # switch ip routing: VRRP changes its VLAN; a protected member port of that VLAN protects it
        vlan = key.split(":", 1)[0]
        snapshot = exos.Snapshot(text, plan["firmware"])
        members = exos.vlan_ports(snapshot, vlan)
        ports = set(" ".join(members.values()).split())
        if ports.intersection(policy.get("protected_ports", [])):
            raise Rejected(["the requested object is protected by the audit policy"], reason_codes=[OBJECT_PROTECTED])
    if table == "vlan-tag" and policy.get("protected_ports"):
        # a new tag changes the traffic of every port of the VLAN and of their link aggregations
        snapshot = exos.Snapshot(text, plan["firmware"])
        ports = exos_vlan_vr.affected_ports(snapshot, exos_vlan_vr.vlan_ports(snapshot, key))
        if ports.intersection(policy.get("protected_ports", [])):
            raise Rejected(["the requested object is protected by the audit policy"], reason_codes=["port_protected"])
    if table == "vlan":
        before, after = plan["predicted"]["before"], plan["predicted"]["after"]
        if exos.changed_vlan_ports(before, after).intersection(policy.get("protected_ports", [])):
            raise Rejected(["the requested object is protected by the audit policy"], reason_codes=[OBJECT_PROTECTED])


# Enrollment --------------------------------------------------------------------------------------------------------

def fabric_engine_evidence(runtime, device, writer, checker, *, enrolled=True, files):
    """`files` is importlib.resources.files, or the replacement that the role supplies."""
    directory = files(plans) / "profiles"
    profiles = {entry.name: hashlib.sha256(entry.read_bytes()).hexdigest()
                for entry in directory.iterdir()
                if entry.name.startswith("fabric-engine-") and entry.name.endswith(".json")}
    fields = asdict(device)
    if not fields["fabric_engine_isolated"]:
        fields.pop("fabric_engine_isolated")
    target = fabric_engine_save.digest({"device": fields, "profiles": profiles})
    proof = fabric_engine_enrollment.enroll(writer, target=target, firmware=device.firmware, checker=checker)
    if enrolled and runtime.store.enrollment(device.name) != {
        "protocol": fabric_engine_enrollment.PROTOCOL, "binding": proof.binding,
    }:
        raise Rejected(["Fabric Engine requires enrollment for this device, build and configuration"],
                       reason_codes=["enrollment_required"])
    return proof


def _fabric_engine(runtime, device):
    host = current_host(Role.ADMIN)
    execute = host.execute

    with runtime.store.lock(device.name), execute.device_lock(device):
        execute.write_preflight(runtime, device)
        with execute.fabric_engine_session(runtime, device) as (writer, checker):
            proof = host.enrollment.fabric_engine_evidence(runtime, device, writer, checker, enrolled=False)
        runtime.audit.event("administrative", device=device.name, action="enrollment",
                            reason_characters=0)
        runtime.store.save_enrollment(device.name, {"protocol": fabric_engine_enrollment.PROTOCOL,
                                                   "binding": proof.binding})
    support = proof.firmware_support()
    return {"result": "confirmed", "enrollment": "valid", "device": device.name,
            "firmware_support": support}


def enroll(runtime, device, probe, *, oneshot, fabric_engine, family=None):
    """The enrollment of Fabric Engine; also the refusal of its scope on another platform."""
    if device.platform != FABRIC_ENGINE or probe is not None or oneshot:
        raise Rejected(["Fabric Engine enrollment requires its own read-only scope"],
                       reason_codes=[ACTION_UNSUPPORTED])
    return _fabric_engine(runtime, device)


# Doctor ------------------------------------------------------------------------------------------------------------

def _fabric_engine_doctor(runtime, device, report):
    host = current_host(Role.ADMIN)
    enrollment, execute, readiness = host.enrollment, host.execute, host.readiness

    def inspect():
        with execute.fabric_engine_session(runtime, device) as (writer, checker):
            proof = enrollment.fabric_engine_evidence(runtime, device, writer, checker, enrolled=False)
            report.attempt("enrollment", lambda: enrollment.fabric_engine_evidence(runtime, device, writer, checker))
            configs = fabric_engine_save.snapshot(writer)
            if execute.fabric_engine_status(writer) is not None or execute.fabric_engine_status(checker) is not None:
                raise Rejected(["Fabric Engine already has a scheduled reset"],
                               reason_codes=["fabric_engine_foreign_timer"])
            if configs.running_sha256 != configs.startup_sha256:
                report.add("guarded baseline", readiness.REFUSED, "running and startup differ; review the separate save preview")
            else:
                report.add("guarded baseline", readiness.OK)
            if device.audit_policy is not None:
                report.attempt("audit policy", lambda: execute.fabric_engine_audit(
                    device, proof.identity, configs.running_text, configs.running_text))
            return proof

    reached, proof = report.attempt("Fabric Engine identity, roles and reset status", inspect)
    if not reached and device.audit_policy is not None:
        report.skip("audit policy")
    return readiness.result(report, device, proof.identity.version if reached else None)


def doctor(runtime, device, report, family=None):
    """The doctor of Fabric Engine."""
    return _fabric_engine_doctor(runtime, device, report)


def enabled_operations(platform, tables):
    """The operations of the Fabric Engine tables with live evidence; the tables of Switch Engine stay unchanged."""
    if platform != FABRIC_ENGINE:
        return tables
    fabric_engine_domain = current_host(Role.ADMIN).profiles.fabric_engine_domain

    for table in tables:
        if table == "startup-config":
            tables[table] = "save (separate approval)"
        else:
            domain = fabric_engine_domain(table)
            enabled = getattr(domain, "ADMIN_LIVE_OPERATIONS", {}).get(table, ())
            tables[table] = " ".join(enabled) if enabled else "automated tests only"
            if enabled and table in PAIR_PROFILES:
                tables[table] += " (paired approval)"
    tables["fabric-engine-restore"] = "guarded running restore or maintenance preview (operator CLI)"
    return tables


def clear_versions(platform):
    """The tested versions of the scoped clear."""
    return {"clear": exos.CLEAR_FIRMWARE} if platform == EXOS else {}


def port_action_support(firmware, table, model):
    """The firmware support of the administrative state of a Switch Engine port."""
    return exos.port_action_support(firmware, table, model)


def report_result(device, firmware, operations, versions, model):
    """The operations and versions of the report; `model` is the observed System Type or None."""
    if device.platform == EXOS and model is not None:
        # the profiles name no model (show version names none): the System Type of show switch that this doctor read,
        # as in the preview, apply and undo replies (execute._support_model)
        versions = {table: dict(support, model=model) if isinstance(support, dict) and support.get("model") is None
                    else support for table, support in versions.items()}
    return operations, versions


# One-shot actions --------------------------------------------------------------------------------------------------

def oneshot_driver(plan, adapter, off_on, as_api):
    """The journal driver `off_on` of the role with the callbacks of this plugin, for one operation; `adapter` is the
    role's view of the action module, `as_api` its wrapper of the device access."""
    return off_on(
        lambda access, *args: adapter._action_state(as_api(access), *args),
        adapter._action_off, adapter._action_restored, adapter._action_ready,
        adapter._action_send, adapter.RECOVERY_INSTRUCTION,
        read_neighbors=lambda query, port: adapter._read_neighbors(role_callback(query), port),
        read_link=lambda access, *args: adapter._action_link(as_api(access), *args),
        neighbor_ages=adapter._neighbor_ages,
    )
