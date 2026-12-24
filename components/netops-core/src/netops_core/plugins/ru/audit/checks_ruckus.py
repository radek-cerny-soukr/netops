"""Ruckus baseline checks over projected sections."""
from __future__ import annotations

import ipaddress

from netops_core.rules import EVALUATED, NOT_EVALUATED, Check

from . import l1_ruckus

NOT_APPLICABLE = "not-applicable"
SSH_PROJECTION_UNAVAILABLE = "not-applicable: ssh-projection-unavailable"
UNPROVEN = "visibility-unproven"
UNKNOWN_ENCRYPTION = "unknown-wlan-encryption"
UNLEASHED = "ruckus_unleashed"
ZONEFLEX = "ruckus_zoneflex"
SSH_UNAVAILABLE = {
    UNLEASHED: {"http", "admin_account", "admin_policy", "guest_internal", "acl", "firmware_security"},
    ZONEFLEX: {"admin_credential", "admin_account", "admin_policy", "guest_clients", "guest_internal",
               "acl", "firmware_security"},
}


def _expected(facts, name, expected=True):
    return facts[name] == expected if name in facts else None


def _all(*values):
    return False if False in values else None if None in values else True


def _any(*values):
    return True if True in values else None if None in values else False


def _hit(section, code, identifier=None):
    return {
        "object_key": section if identifier is None else f"wlan/{identifier}",
        "section": section,
        "line": 0,
        "evidence": {"code": code},
    }


def _ssh_platform(context):
    if context.live and context.snapshot is not None:
        platform = context.snapshot.inventory_platform
        return UNLEASHED if platform == "ruckus" else platform
    return None


# The checks of this module in declaration order; the Auditor's rule engine takes them through checks() (registry
# layer "audit.checks_ruckus").
_recorded = []


def checks():
    return tuple(_recorded)


def _register(name, section, assess, fields, *, policy_flag=None):
    def status(tree, context):
        policy = context.management_policy or {}
        if policy_flag is not None and policy.get(policy_flag, False) is False:
            return NOT_EVALUATED, NOT_APPLICABLE
        ssh_platform = _ssh_platform(context)
        if name in SSH_UNAVAILABLE.get(ssh_platform, ()):
            return NOT_EVALUATED, SSH_PROJECTION_UNAVAILABLE
        facts = tree.section(section)
        outcome, _ = assess(facts, policy, ssh_platform)
        if outcome in (NOT_APPLICABLE, SSH_PROJECTION_UNAVAILABLE):
            return NOT_EVALUATED, outcome
        reason = UNKNOWN_ENCRYPTION if name == "encryption" and any(
            wlan.get("active") is True and wlan.get("encryption") == l1_ruckus.UNKNOWN_ENCRYPTION
            for wlan in (facts or {}).values()
        ) else ""
        if outcome is None:
            gap = tree.gaps.get(section) or next(
                (tree.gaps[f"{section}.{field}"] for field in fields if f"{section}.{field}" in tree.gaps),
                UNPROVEN,
            )
            return NOT_EVALUATED, reason or gap
        return EVALUATED, reason

    def hits(tree, context):
        outcome, rows = assess(tree.section(section), context.management_policy or {}, _ssh_platform(context))
        if outcome is False:
            yield from (_hit(section, code, identifier) for identifier, code in rows)

    # An offline projection can omit a section without proving the check passed.
    _recorded.append(Check("ruckus_" + name, hits, audit_context=True, status=status, offline_scope=lambda _tree: True))


def _device(name, section, code, predicate, *fields, policy_flag=None):
    def assess(facts, policy, _ssh_platform):
        verdict = predicate(facts or {}, policy)
        return verdict, ((None, code),)
    _register(name, section, assess, fields, policy_flag=policy_flag)


def _server(facts, policy, key):
    if not policy.get(key, True):
        return NOT_APPLICABLE
    return _all(_expected(facts, "enabled"), _expected(facts, "target_present"))


def _community(facts, policy, field, *, read_only=False):
    legacy = _expected(facts, "legacy_enabled")
    if legacy is False:
        return True
    if legacy is None:
        return None
    present = _expected(facts, field)
    if read_only:
        # The high-severity RW finding already covers agents with a verified RW community.
        rw = _expected(facts, "rw_present")
        if rw is True:
            return NOT_APPLICABLE
        if rw is None and present is True:
            return None
    return None if present is None else not present


def _v3(facts, policy):
    enabled = _expected(facts, "v3_enabled")
    if enabled is None:
        return None
    if not enabled:
        return False if policy.get("snmp_v3_required", False) else NOT_APPLICABLE
    return _expected(facts, "v3_auth_priv")


def _encryption(wlan, policy, ssh_platform):
    encryption = wlan.get("encryption")
    cipher = wlan.get("cipher")
    if encryption == "open":
        if not policy.get("allow_open_guest", False) or wlan.get("guest") is False:
            return False
        if ssh_platform == ZONEFLEX:
            per_ap = _expected(wlan, "isolation_per_ap")
            return SSH_PROJECTION_UNAVAILABLE if per_ap is True else per_ap
        guest_isolated = _all(_expected(wlan, "guest"), _client_isolation(wlan, policy, ssh_platform))
        internal = _internal_isolation(wlan, policy, ssh_platform)
        if guest_isolated is True and internal is None and ssh_platform == UNLEASHED:
            return SSH_PROJECTION_UNAVAILABLE
        return _all(guest_isolated, internal)
    if encryption in ("wep", "wpa", "wpa-mixed") or cipher in ("tkip", "tkip-capable"):
        return False
    if encryption == "wpa2":
        return None if cipher is None else cipher == "aes"
    if encryption in ("wpa3", "wpa2-wpa3", "owe"):
        return None if cipher is None else cipher in ("aes", "gcmp")
    return None


def _wpa3(wlan, _policy, _live):
    encryption = wlan.get("encryption")
    return None if encryption in (None, l1_ruckus.UNKNOWN_ENCRYPTION) else encryption == "wpa3"


def _pmf(wlan, _policy, _live):
    pmf = wlan.get("pmf")
    if pmf in ("enabled", None):
        return None  # The observed format does not distinguish capable and required when it says enabled.
    return pmf == "required"


def _client_isolation(wlan, _policy, _live):
    return _all(_expected(wlan, "isolation_per_ap"), _expected(wlan, "isolation_across_ap"))


def _internal_isolation(wlan, _policy, _live):
    return _expected(wlan, "internal_isolated")


def _wireless(name, code, predicate, *fields, guests=False, policy_flag=None):
    def assess(wlans, policy, ssh_platform):
        if wlans is None:
            return None, ()
        hits = []
        observed, uncertain = False, False
        unavailable = False
        for identifier, wlan in wlans.items():
            active = _expected(wlan, "active")
            scope = _all(active, _expected(wlan, "guest")) if guests else active
            if scope is False:
                continue
            result = predicate(wlan, policy, ssh_platform)
            if result == SSH_PROJECTION_UNAVAILABLE and scope is True:
                unavailable = True
                continue
            if scope is None or result is None:
                uncertain = True
                continue
            observed = True
            if not result:
                hits.append((identifier, code))
        if hits:
            return False, hits
        if uncertain:
            return None, hits
        if unavailable:
            return SSH_PROJECTION_UNAVAILABLE, hits
        return (True if observed else NOT_APPLICABLE), hits

    _register(name, "wlan", assess, ("active", *fields), policy_flag=policy_flag)


def _allowed_segments(policy, family):
    limit = (1 << (32 if family == 4 else 128)) - 1
    unmatched = [(0, limit)]
    for action, prefix in policy["ordered_rules"]:
        network = ipaddress.ip_network(prefix)
        first, last = int(network.network_address), int(network.broadcast_address)
        remaining = []
        for lower, upper in unmatched:
            if upper < first or lower > last:
                remaining.append((lower, upper))
                continue
            if action == "allow":
                yield max(first, lower), min(last, upper)
            if lower < first:
                remaining.append((lower, first - 1))
            if last < upper:
                remaining.append((last + 1, upper))
        unmatched = remaining
    if policy["default"] == "allow":
        yield from unmatched


def _acl(facts, policy):
    if "management_prefixes" not in policy:
        return NOT_APPLICABLE
    if not facts:
        return None
    active = False
    for family, name in ((4, "ipv4"), (6, "ipv6")):
        if facts[name] is False:
            continue
        active = True
        prefixes = (ipaddress.ip_network(value) for value in policy["management_prefixes"])
        ranges = [(int(net.network_address), int(net.broadcast_address))
                  for net in ipaddress.collapse_addresses([net for net in prefixes if net.version == family])]
        for lower, upper in _allowed_segments(facts[name], family):
            # collapse_addresses collapses adjacent sibling prefixes. Adjacent, differently aligned prefixes
            # can still jointly cover a range, so advance across all consecutive allowed addresses.
            for first, last in ranges:
                if first <= lower <= last:
                    lower = last + 1
                if lower > upper or first > lower:
                    break
            if lower <= upper:
                return False
    return True if active else NOT_APPLICABLE


def _firmware(facts, policy):
    if "minimum_firmware" not in policy:
        return NOT_APPLICABLE
    if "version" not in facts:
        return None
    installed = tuple(map(int, facts["version"].split(".")))
    minimum = tuple(map(int, policy["minimum_firmware"].split(".")))
    return installed >= minimum


_device("telnet", "management", "telnet-enabled", lambda f, p: _expected(f, "telnet", False), "telnet")
_device("http", "management", "http-enabled", lambda f, p: _expected(f, "http", False), "http")
_device("secure_management", "management", "https-and-ssh-disabled",
        lambda f, p: _any(_expected(f, "https"), _expected(f, "ssh")), "https", "ssh")
_device("admin_credential", "admin", "unprotected-admin", lambda f, p: _expected(f, "credential_present"))
_device("admin_account", "admin", "unauthorized-admin", lambda f, p: _expected(f, "unauthorized_account", False))
_device("admin_policy", "admin", "password-or-lockout-policy-missing",
        lambda f, p: _all(_expected(f, "password_policy"), _expected(f, "lockout_policy")))
_device("snmp_rw", "snmp", "legacy-read-write", lambda f, p: _community(f, p, "rw_present"),
        "legacy_enabled", "rw_present")
_device("snmp_ro", "snmp", "legacy-read-only", lambda f, p: _community(f, p, "ro_present", read_only=True),
        "legacy_enabled", "ro_present", "rw_present")
_device("snmp_v3", "snmp", "v3-authpriv-unavailable", _v3, "v3_enabled", "v3_auth_priv")
_device("syslog", "syslog", "remote-syslog-missing", lambda f, p: _server(f, p, "syslog_required"))
_device("ntp", "ntp", "ntp-source-missing", lambda f, p: _server(f, p, "ntp_required"))
_wireless("encryption", "weak-encryption", _encryption, "encryption", "cipher", "isolation_per_ap")
_wireless("wpa3", "wpa3-required", _wpa3, "encryption", policy_flag="wpa3_required")
_wireless("pmf", "pmf-required", _pmf, "pmf", policy_flag="pmf_required")
_wireless("guest_clients", "guest-client-isolation-disabled", _client_isolation, "isolation_per_ap", guests=True)
_wireless("guest_internal", "guest-internal-access", _internal_isolation, guests=True)
_device("acl", "acl", "management-source-outside-policy", _acl, policy_flag="management_prefixes")
_device("firmware", "identity", "below-minimum-firmware", _firmware)
_device("firmware_security", "identity", "security-support-ended-or-affected",
        lambda f, p: _expected(f, "security_maintained"))
