from __future__ import annotations

import re

from netops_admin import plugin_host
from netops_admin.errors import OBJECT_MISSING, Rejected

_ft = plugin_host.exports("privileges")

OK = "ok"
WARNING = "warning"
UNVERIFIED = "cannot verify"
ADMINISTRATOR_PROFILES = ("super_admin", "prof_admin")
SETTING = re.compile(r"^\s*set\s+([A-Za-z0-9_-]+)\s+(.*?)\s*$")
FORTIOS_FIELD = re.compile(r"accprofile|cli-[a-z-]+|[a-z]+grp|wifi")
FORTIADC_FIELD = re.compile(r"access-profile|is-system-admin")
AREA_VALUE = re.compile(r"none|read|read-write")
NOTHING = re.compile(r"(?!)")
REFUSAL = re.compile(r"not found|command fail|parse error|parsing error|unknown action|permission denied|"
                     r"not authori[sz]ed|return code", re.IGNORECASE)
TABLE = "Accounts and least privilege (components/netops-helper/docs/read-only-accounts.md)"
NOT_FOUND = re.compile(r"not found", re.IGNORECASE)
NO_SHOW = re.compile(r"unknown action", re.IGNORECASE)
REMOTE = " (a wildcard, RADIUS or TACACS+ login has no local entry to verify)"
CLI_SHOW = " (the account does not have cli-show in its access profile)"
FORTIOS_WRITE_ROW = "Admin write, firewall policy (FortiOS 7.6.8, cli-script safeguard)"


def _row(platform, row):
    return 'see the %s row "%s" in %s' % (platform, row, TABLE)


def _shown(line):
    return _ft._shown(line, configuration=plugin_host.host().configuration)


def _refusal(command, text, entry):
    found = [_shown(line) for line in text.replace("\r", "").split("\n") if REFUSAL.search(line)]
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


def _read(access, command, check, allowed, areas=False, entry=False):
    text = access.own_query(command, check=check)
    _refusal(command, text, entry)
    return _fields(text, allowed, areas)


def _fortios_profile(access, login, check):
    fields = _read(access, _ft._admin_command(login), check, FORTIOS_FIELD, entry=True)
    return _ft._fortios_profile(fields, login)


def fortios_write(access, firmware):
    login = access.credential.login
    return _ft.fortios_write(login, _fortios_profile(access, login, False), firmware, _row("FortiOS", FORTIOS_WRITE_ROW))


def fortios_oneshot_write(access):
    profile = _fortios_profile(access, access.credential.login, False)
    command = _ft.oneshot_command(profile)
    rights = _read(access, command, False, FORTIOS_FIELD) if command else {}
    return _ft.fortios_oneshot_write(profile, rights)


def fortios_check(access):
    login = access.check_credential.login
    profile = _fortios_profile(access, login, True)
    rights = {} if profile in ADMINISTRATOR_PROFILES else _read(access, _ft._profile_command(profile), True, FORTIOS_FIELD)
    return _ft.fortios_check(login, profile, rights, _row("FortiOS", "Admin check"))


def fortiadc_write(access):
    login = access.credential.login
    fields = _read(access, _ft._admin_command(login), False, FORTIADC_FIELD, entry=True)
    return _ft.fortiadc_write(login, fields)


def fortiadc_check(access):
    login = access.check_credential.login
    fields = _read(access, _ft._admin_command(login), True, FORTIADC_FIELD, entry=True)
    areas = {}
    if fields.get("is-system-admin") != "yes" and fields.get("access-profile") is not None:
        areas = _read(access, _ft._profile_command(fields["access-profile"]), True, NOTHING, areas=True)
    return _ft.fortiadc_check(login, fields, areas, _row("FortiADC", "Admin check"))
