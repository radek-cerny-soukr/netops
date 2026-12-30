"""Fortinet account queries and rights checks. The caller binds the account used for each read."""
from __future__ import annotations

import re

from netops_core.api import ANSWER_UNREADABLE, OBJECT_MISSING, Rejected
from netops_core.host import HelperConfiguration

from ..disclosure import fortios_redact
from . import fortios, fortios_tab_admin, fortios_write_scope

OK = "ok"
WARNING = "warning"
UNVERIFIED = "cannot verify"
ADMINISTRATOR_PROFILES = ("super_admin", "prof_admin")
FORTIOS_FIELD = re.compile(r"accprofile|cli-[a-z-]+|[a-z]+grp|wifi")
FORTIADC_FIELD = re.compile(r"access-profile|is-system-admin")
NOTHING = re.compile(r"(?!)")
FORTIOS_WRITE_ROW = "Admin write, firewall policy (FortiOS 7.6.8, cli-script safeguard)"
SETTING = re.compile(r"^\s*set\s+([A-Za-z0-9_-]+)\s+(.*?)\s*$")
AREA_VALUE = re.compile(r"none|read|read-write")
REFUSAL = re.compile(r"not found|command fail|parse error|parsing error|unknown action|permission denied|"
                     r"not authori[sz]ed|return code", re.IGNORECASE)
TABLE = "Accounts and least privilege (components/netops-helper/docs/read-only-accounts.md)"
NOT_FOUND = re.compile(r"not found", re.IGNORECASE)
NO_SHOW = re.compile(r"unknown action", re.IGNORECASE)
REMOTE = " (a wildcard, RADIUS or TACACS+ login has no local entry to verify)"
CLI_SHOW = " (the account does not have cli-show in its access profile)"


def _row(platform, row):
    return 'see the %s row "%s" in %s' % (platform, row, TABLE)


def _shown(line, *, configuration: HelperConfiguration):
    return fortios_redact.mask_text(line.strip(), diagnostic=True, configuration=configuration)


def _refusal(command, text, entry, *, shown):
    found = [shown(line) for line in text.replace("\r", "").split("\n") if REFUSAL.search(line)]
    if found:
        joined = " | ".join(found)
        hint = (REMOTE if entry and NOT_FOUND.search(joined) else "") + (CLI_SHOW if NO_SHOW.search(joined) else "")
        reason = "the device refused %s: %s%s" % (command, joined, hint)
        if NOT_FOUND.search(joined):  # no local entry, which is no refused read
            raise Rejected([reason], reason_codes=[OBJECT_MISSING])
        raise Rejected([reason], reason_codes=["account_rights_unreadable"])


def _fields(text, allowed, areas=False):
    fields = {}
    for line in text.replace("\r", "").split("\n"):
        setting = SETTING.match(line)
        if setting is None:
            continue
        name, value = setting.group(1), setting.group(2).strip('"')
        if allowed.fullmatch(name) or (areas and AREA_VALUE.fullmatch(value)):
            fields[name] = value
    return fields


def _admin_command(login):
    return "show system admin %s" % fortios._quoted(login)


def _profile_command(profile):
    return "show system accprofile %s" % fortios._quoted(profile)


def _fortios_profile(fields, login):
    profile = fields.get("accprofile")
    if profile is None:
        raise Rejected(["the administrator entry of %s shows no local access profile (a wildcard, RADIUS, TACACS+"
                        " or VDOM administrator cannot be verified)" % login], reason_codes=[ANSWER_UNREADABLE])
    return profile


def fortios_write(login, profile, firmware, row):
    if profile not in ADMINISTRATOR_PROFILES:
        return OK, "access profile %s" % profile
    if not firmware:
        return UNVERIFIED, ("access profile %s; the firmware is unknown, so it cannot be told whether the webhook"
                            " safeguard of FortiOS 8.0.1 and later needs it" % profile)
    if fortios.webhook_firmware(firmware):
        return OK, "access profile %s; the webhook safeguard of FortiOS 8.0.1 and later needs super_admin" % profile
    return WARNING, ("the write account %s has access profile %s, more than Admin needs on FortiOS %s; %s"
                     % (login, profile, firmware.split()[0], row))


def oneshot_command(profile):
    if profile != "super_admin":
        return "show full-configuration system accprofile %s" % fortios._quoted(profile)


def fortios_oneshot_write(profile, rights):
    if profile == "super_admin":
        return
    if (rights.get("wifi"), rights.get("cli-config"), rights.get("cli-exec")) != ("read-write", "enable", "enable"):
        raise Rejected(["FortiSwitch one-shot enrollment needs WiFi & Switch Controller read/write, cli-config"
                        " and cli-exec"], reason_codes=["fortiswitch_write_permission_required"])


def fortios_check(login, profile, rights, row):
    if profile in ADMINISTRATOR_PROFILES:
        return WARNING, ("the check account %s has access profile %s; it only reads, %s"
                         % (login, profile, row))
    rights = dict(rights)
    rights.pop("accprofile", None)
    if not rights:
        raise Rejected(["the check account %s does not see its own access profile %s" % (login, profile)],
                       reason_codes=[ANSWER_UNREADABLE])
    extra = ["%s %s" % item for item in sorted(rights.items())
             if item[1] == "read-write" or item == ("cli-config", "enable")]
    if extra:
        return WARNING, ("the check account %s has access profile %s with %s; it only reads, %s"
                         % (login, profile, ", ".join(extra), row))
    custom = ["%s custom" % name for name, value in sorted(rights.items()) if value == "custom"]
    if custom:
        return UNVERIFIED, ("access profile %s has %s; the permissions inside a custom group are not read"
                            % (profile, ", ".join(custom)))
    return OK, "access profile %s: read only" % profile


def fortiadc_write(login, fields):
    if fields.get("is-system-admin") == "yes":
        return OK, "system administrator, which the pool member health precheck (vs_stat) and pool-member need"
    if "access-profile" not in fields:
        raise Rejected(["the administrator entry of %s shows no local access profile" % login],
                       reason_codes=[ANSWER_UNREADABLE])
    return OK, "access profile %s" % fields["access-profile"]


def fortiadc_check(login, fields, areas, row):
    if fields.get("is-system-admin") == "yes":
        return WARNING, ("the check account %s is a system administrator (is-system-admin yes); it only reads, %s"
                         % (login, row))
    profile = fields.get("access-profile")
    if profile is None:
        raise Rejected(["the administrator entry of %s shows no local access profile" % login],
                       reason_codes=[ANSWER_UNREADABLE])
    if not areas:
        raise Rejected(["the check account %s does not see its own access profile %s" % (login, profile)],
                       reason_codes=[ANSWER_UNREADABLE])
    extra = ["%s read-write" % name for name, value in sorted(areas.items()) if value == "read-write"]
    if extra:
        return WARNING, ("the check account %s has access profile %s with %s; it only reads, %s"
                         % (login, profile, ", ".join(extra), row))
    return OK, "access profile %s: read only" % profile


def _read_fortios_profile(login, read):
    fields = read(_admin_command(login), FORTIOS_FIELD, entry=True)
    return _fortios_profile(fields, login)


def read_fortios_write(login, firmware, read):
    return fortios_write(login, _read_fortios_profile(login, read), firmware, _row("FortiOS", FORTIOS_WRITE_ROW))


def read_fortios_oneshot_write(login, read):
    profile = _read_fortios_profile(login, read)
    command = oneshot_command(profile)
    rights = read(command, FORTIOS_FIELD) if command else {}
    return fortios_oneshot_write(profile, rights)


def read_fortios_check(login, read):
    profile = _read_fortios_profile(login, read)
    rights = {} if profile in ADMINISTRATOR_PROFILES else read(_profile_command(profile), FORTIOS_FIELD)
    return fortios_check(login, profile, rights, _row("FortiOS", "Admin check"))


def read_fortiadc_write(login, read):
    fields = read(_admin_command(login), FORTIADC_FIELD, entry=True)
    return fortiadc_write(login, fields)


def read_fortiadc_check(login, read):
    fields = read(_admin_command(login), FORTIADC_FIELD, entry=True)
    areas = {}
    if fields.get("is-system-admin") != "yes" and fields.get("access-profile") is not None:
        areas = read(_profile_command(fields["access-profile"]), NOTHING, areas=True)
    return fortiadc_check(login, fields, areas, _row("FortiADC", "Admin check"))


def is_plan(plan):
    return plan.get("platform") == "fortios" and plan.get("table") == fortios_tab_admin.TABLE


def bind_plan(text, device, plan, observed):
    """Return the table for path prechecks, pending plan fields and untracked names.

    Apply the fields only after the role has passed the path prechecks.
    """
    table = fortios._admin_table(text)
    fortios_tab_admin.check_accounts_table(table)
    entry = table.entries.get(plan["key"])
    if (entry is None or fortios_tab_admin.trust_digest(table) != observed.trust
            or fortios_tab_admin.clean(fortios_tab_admin.state(entry)) != plan["predicted"]["before"]):
        raise Rejected(["the administrator slots differ between the inventory and configuration readback"],
                       reason_codes=["plan_changed"])
    fields = dict(accounts_fp=observed.accounts, trust_before=observed.trust,
                  trust_after=fortios_tab_admin.trust_digest(table, plan["key"], plan["predicted"]["after"]),
                  host_key_fingerprint=device.host_key_fingerprint)
    return table, fields, sorted(table.entries.keys() - {*device.accounts, device.rescue_admin["name"]})


def require_device(device, plan):
    fortios_write_scope.require_plan(device, plan)
    # Journals written before trusthost approvals bound the SSH pin have no such field.
    pin = plan.get("host_key_fingerprint")
    if pin is not None and pin != device.host_key_fingerprint:
        raise Rejected(["the configured SSH host key fingerprint differs from the approved trusthost plan"],
                       reason_codes=["plan_changed"])


def audit_tolerance(plan):
    """For a trusthost plan, accept a changed fortios.mgmt.admin-no-trusthost finding of the target account when the
    finding before is the one of the approved slots before and the set of unrestricted families does not grow: a
    change of one family or of the number of slots keeps the other family as it was. A family that becomes
    unrestricted (reset to the default slots) stays a new blocking finding; other accounts are compared as before."""
    if not is_plan(plan):
        return None

    from netops_core.rules import signature

    key = plan["key"]
    expected = fortios_tab_admin.audit_evidence(key, plan["predicted"]["before"])

    def tolerated(before, after, evidence):
        return (after[0] == "fortios.mgmt.admin-no-trusthost" and evidence.get("admin") == key
                and before == (after[0], after[1], signature(expected))
                and set(evidence.get("unrestricted", "").split()) <= set(expected["unrestricted"].split()))

    return tolerated


def verify_fresh(answer, plan, side):
    """Check one fresh answer. The role obtains both answers in order."""
    if fortios_tab_admin.readback_parse(answer, plan) != plan["predicted"][side]:
        raise Rejected(["a new administrator SSH session did not see the expected slots"],
                       reason_codes=[fortios_tab_admin.SOURCE])
