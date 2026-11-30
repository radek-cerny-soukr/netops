from __future__ import annotations

from netops_admin import exec_fortios, fortios, schema_runtime
from netops_core import fortios as core_fortios

prompt_spec=exec_fortios.prompt_spec
safeguard_label=exec_fortios.safeguard_label
clock=exec_fortios.clock
leftovers=exec_fortios.leftovers
foreign_sessions=exec_fortios.foreign_sessions
persist=exec_fortios.persist
ports=exec_fortios.ports
prechecks=exec_fortios.prechecks
FIRING_OBSERVED=exec_fortios.FIRING_OBSERVED

def hostname(access,text):
    return access.hostname

def accounts_check(access,device,text,*,tag_key=None):
    table, raw_table = exec_fortios.account_table(access, tag_key)
    visible=fortios.visible_admins(table)
    from netops_admin.errors import Rejected
    expected = sorted([*device.accounts, device.rescue_admin["name"]]) if getattr(device, "rescue_admin", None) else sorted(device.accounts)
    if visible!=expected:
        raise Rejected(["schema write account sees an unexpected administrator inventory"])
    # as the profile path, the fingerprint binds the tags of the administrator table, so a
    # changed password of an administrator changes it although the public table hides the password
    return exec_fortios.account_fingerprints(table, _fingerprint_text(access, text), tag_key=tag_key, raw_table=raw_table)

def _fingerprint_text(access,text):
    tree=core_fortios.parse(text).section("global")
    profiles=core_fortios.parse(access.query("show full-configuration system accprofile")).section("system accprofile")
    if profiles is None:
        from netops_admin.errors import Rejected
        raise Rejected(["the complete administrator profiles are not visible"])
    tree.sub["system accprofile"]=profiles
    return schema_runtime._text(tree)

def legacy_accounts_match(access,device,text,known):
    """The baseline of Admin 1.0.13 of a schema device (the fingerprint over the unredacted administrator table):
    compared over the raw table in this call only; a match lets execute upgrade the baseline (DK3), anything else
    keeps the refusal."""
    return exec_fortios.legacy_accounts_match(access,device,text,known,_fingerprint_text)

def install_safeguard(access,record,plan,device,spec):
    access.apply(["config global"]+fortios.render_safeguard(record["change_id"],plan["inverse"],record["safeguard"]["fire_at"])+["end"],spec)
    return fortios.safeguard_state(record["change_id"],exec_fortios._answers(access,record["change_id"]),plan["inverse"],record["safeguard"]["fire_at"])

def remove_safeguard(access,record,spec):
    try:
        access.apply(["config global"]+fortios.render_safeguard_removal(record["change_id"])+["end"],spec)
    except Exception:
        pass
    return safeguard_absent(access,record)

def safeguard_absent(access,record):
    try:
        names=fortios.safeguard_names(record["change_id"])
        for kind,table in schema_runtime.GUARD_TABLES.items():
            node=core_fortios.parse(access.query("show "+table)).section(table)
            if node is None or names[kind] in node.entries:
                return False
        return True
    except Exception:
        return False

def remove_remaining(access,record,spec):
    try:
        names=fortios.safeguard_names(record["change_id"]);parts=[]
        for part in fortios.SAFEGUARD_PARTS:
            table=schema_runtime.GUARD_TABLES[part]
            node=core_fortios.parse(access.query("show "+table)).section(table)
            if node is None or names[part] in node.entries:parts.append(part)
        if parts:
            access.apply(["config global"]+fortios.render_safeguard_removal(record["change_id"],parts)+["end"],spec)
    except Exception:
        pass
    return safeguard_absent(access,record)

def safeguard_disarmed(access,record):
    try:
        table=schema_runtime.GUARD_TABLES["stitch"]
        node=core_fortios.parse(access.query("show "+table)).section(table)
        return node is not None and fortios.safeguard_names(record["change_id"])["stitch"] not in node.entries
    except Exception:
        return False

def observe(access,plan):
    return access.observe(plan)


def plan_prechecks(access, device, plan, snapshot_text=""):
    fortios.check_cli_inverse(plan["inverse"])
    return []
