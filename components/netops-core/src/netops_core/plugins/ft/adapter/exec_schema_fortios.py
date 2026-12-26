"""FortiOS execution steps for schema transactions."""
from __future__ import annotations

from functools import partial

from netops_core.api import ANSWER_UNREADABLE, AuditSessionLost, DEVICE_STATE_CHANGED, Rejected
from netops_core.host import AdminHost

from ..identity import fortios as core_fortios
from ..plan import fortios, schema_runtime
from . import exec_fortios

prompt_spec = exec_fortios.prompt_spec
safeguard_label = exec_fortios.safeguard_label
clock = exec_fortios.clock
leftovers = exec_fortios.leftovers
foreign_sessions = exec_fortios.foreign_sessions
persist = exec_fortios.persist
ports = exec_fortios.ports
prechecks = exec_fortios.prechecks
FIRING_OBSERVED = exec_fortios.FIRING_OBSERVED
REVERT_NOW_KEEPS_SAFEGUARD = exec_fortios.REVERT_NOW_KEEPS_SAFEGUARD
REVERT_NOW_OBJECT_ONLY = exec_fortios.REVERT_NOW_OBJECT_ONLY
REVERT_NOW_SECONDS = exec_fortios.REVERT_NOW_SECONDS
revert_now = exec_fortios.revert_now


def hostname(access, text):
    return access.hostname


def accounts_check(access, device, text, *, tag_key=None, host: AdminHost):
    table, raw_table = exec_fortios.account_table(access, tag_key, host=host)
    visible = fortios.visible_admins(table)
    expected = sorted([*device.accounts, device.rescue_admin["name"]]) if getattr(
        device, "rescue_admin", None) else sorted(device.accounts)
    if visible != expected:
        raise Rejected(["schema write account sees an unexpected administrator inventory"],
                       reason_codes=[DEVICE_STATE_CHANGED])
    # Bind the tags too, so a password change is visible despite redaction of the public table.
    return exec_fortios.account_fingerprints(table, _fingerprint_text(access, text, host=host),
                                            tag_key=tag_key, raw_table=raw_table)


def _fingerprint_text(access, text, *, host: AdminHost):
    # the caller of the shared tree adds a section below
    tree = fortios.own_tree(fortios.shared_tree(text).section("global"))
    profiles = core_fortios.parse(access.query("show full-configuration system accprofile")).section("system accprofile")
    if profiles is None:
        raise Rejected(["the complete administrator profiles are not visible"], reason_codes=[ANSWER_UNREADABLE])
    tree.sub["system accprofile"] = profiles
    return schema_runtime._text(tree, host=host)


def legacy_accounts_match(access, device, text, known, *, host: AdminHost):
    """Compare the pre-1.0.14 baseline over the raw table only inside this call."""
    return exec_fortios.legacy_accounts_match(access, device, text, known, partial(_fingerprint_text, host=host))


def install_safeguard(access, record, plan, device, spec):
    change, fire_at = record["change_id"], record["safeguard"]["fire_at"]
    lines = fortios.render_safeguard(change, plan["inverse"], fire_at)
    access.apply(["config global"] + lines + ["end"], spec)
    return fortios.safeguard_state(change, exec_fortios._answers(access, change), plan["inverse"], fire_at)


def remove_safeguard(access, record, spec):
    try:
        access.apply(["config global"] + fortios.render_safeguard_removal(record["change_id"]) + ["end"], spec)
    except AuditSessionLost:
        raise
    except Exception:
        pass
    return safeguard_absent(access, record)


def safeguard_absent(access, record):
    try:
        names = fortios.safeguard_names(record["change_id"])
        for kind, table in schema_runtime.GUARD_TABLES.items():
            node = core_fortios.parse(access.query("show " + table)).section(table)
            if node is None or names[kind] in node.entries:
                return False
        return True
    except AuditSessionLost:
        raise
    except Exception:
        return False


def remove_remaining(access, record, spec):
    try:
        names = fortios.safeguard_names(record["change_id"])
        parts = []
        for part in fortios.SAFEGUARD_PARTS:
            table = schema_runtime.GUARD_TABLES[part]
            node = core_fortios.parse(access.query("show " + table)).section(table)
            if node is None or names[part] in node.entries:
                parts.append(part)
        if parts:
            lines = fortios.render_safeguard_removal(record["change_id"], parts)
            access.apply(["config global"] + lines + ["end"], spec)
    except AuditSessionLost:
        raise
    except Exception:
        pass
    return safeguard_absent(access, record)


def safeguard_disarmed(access, record):
    try:
        table = schema_runtime.GUARD_TABLES["stitch"]
        node = core_fortios.parse(access.query("show " + table)).section(table)
        return node is not None and fortios.safeguard_names(record["change_id"])["stitch"] not in node.entries
    except AuditSessionLost:
        raise
    except Exception:
        return False


def observe(access, plan):
    return access.observe(plan)


def plan_prechecks(access, device, plan, snapshot_text=""):
    fortios.check_cli_inverse(plan["inverse"])
    return []
