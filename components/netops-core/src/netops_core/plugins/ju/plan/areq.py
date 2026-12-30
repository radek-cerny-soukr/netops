"""Junos inventory, profile, readiness and request rules."""

import re

from netops_core.api import Rejected, VALUE_INVALID

config__JUNOS_OPT_IN = ("authentication-order", "radius-target", "tacplus-target", "system-reboot")
# Junos commits the change with "commit confirmed 10" (the timer of the safeguard restarts with every commit
# confirmed, so the change commit carries the same minutes); a commit took up to 150 s on the measured vJunos, so the
# confirmation needs a margin that covers one commit with a reserve (exec_junos.py)
config__JUNOS_SAFEGUARD_SECONDS = 600
config__JUNOS_MIN_CONFIRM_MARGIN_SECONDS = 240


def config__opt_in(data, name, table, _require):
    if table in config__JUNOS_OPT_IN:
        _require(data["platform"] == "junos", "device %s: %s is a Junos table" % (name, table),
                 field='config.devices[].opt_in', code='opt-in')
        return True
    return False


def config__timers(data, name, safeguard, margin, _require):
    _require(data["platform"] != "junos" or safeguard == config__JUNOS_SAFEGUARD_SECONDS,
             "device %s: Junos needs safeguard_seconds %d (commit confirmed %d)" % (name, config__JUNOS_SAFEGUARD_SECONDS, config__JUNOS_SAFEGUARD_SECONDS // 60),
             field="config.devices[].safeguard_seconds", code="integer")
    _require(data["platform"] != "junos" or margin >= config__JUNOS_MIN_CONFIRM_MARGIN_SECONDS,
             "device %s: Junos needs confirm_margin_seconds of at least %d (a commit took up to 150 s)" % (name, config__JUNOS_MIN_CONFIRM_MARGIN_SECONDS),
             field="config.devices[].confirm_margin_seconds", code="integer")


def config__device(data, accounts, _require):
    from ..adapter import junos_maintenance

    managed_users = data.get("junos_managed_login_users", [])
    if "junos_managed_login_users" in data:
        from .junos_management_profiles import LOGIN_NAME

        _require(data["platform"] == "junos" and isinstance(managed_users, list)
                 and all(isinstance(user, str) and LOGIN_NAME.fullmatch(user)
                         and user not in ("root", "remote") for user in managed_users)
                 and len(set(managed_users)) == len(managed_users)
                 and not {user.casefold() for user in accounts} & set(managed_users),
                 "junos_managed_login_users requires distinct Junos read-only users outside accounts",
                 field="config.devices[].junos_managed_login_users")
    reboot_window_field = "config.devices[]." + junos_maintenance.WINDOW
    _require(junos_maintenance.WINDOW not in data or data["platform"] == "junos",
             "junos_reboot_return_seconds is only available for Junos", field=reboot_window_field, code="platform")
    return managed_users, reboot_window_field


def config__reboot_return(data, reboot_window_field, _integer):
    from ..adapter import junos_maintenance

    return _integer(
        data.get(junos_maintenance.WINDOW, junos_maintenance.RETURN_SECONDS), junos_maintenance.WINDOW,
        junos_maintenance.MIN_RETURN_SECONDS, junos_maintenance.MAX_RETURN_SECONDS, field=reboot_window_field)


profiles__SECRET_ALPHABETS = {
    "junos-token": re.compile(r"[A-Za-z0-9][A-Za-z0-9._~+@!#%^&*:=/-]*"),
}


def profiles__parse_profile(data, family_answer):
    return family_answer(data["platform"], "aaa_target", data["platform"], data["table"])


def profiles__check_target(junos_target, attributes, SECRET_REF, _require):
    if junos_target:
        _require({item.writes for item in attributes.values() if item.type == SECRET_REF} == {"secret"},
                 "Junos AAA targets require one secret slot")


def profiles__check_secret_profiles(platform, table, writes, RegistryError):
    from . import junos_aaa

    if platform == "junos" and table in junos_aaa.TARGETS:
        if writes != ("secret",):
            raise RegistryError("Junos AAA targets require one secret slot")
        return True
    return False


def profiles__check_role_profiles(profiles, ProfileError):
    from . import junos, junos_aaa

    for table, obj in {**junos.ADMIN_PROFILES, junos.srx.VPN: junos.srx.VPN_OBJECT}.items():
        profile = profiles.get(("junos", table))
        expected = set(obj.leaves) | ({junos_aaa.REF} if table in junos_aaa.TARGETS else set())
        if profile is None or profile.attributes.keys() != expected or profile.implicit_keys != obj.implicit:
            raise ProfileError("Junos profile %s disagrees with its configuration leaves" % table)


readiness__IDENTITY_PROBES = {"junos": ("interface", "ge-0/0/0")}


def readiness__operations(platform, tables):
    if platform == "junos":
        from ..adapter import junos_maintenance

        tables[junos_maintenance.TABLE] = "reboot (without a safeguard)"


def readiness__remote_checks(device, firmware, check_query, remember_model):
    if device.platform == "junos" and firmware:
        from . import junos_platform_profiles

        version = check_query(junos_platform_profiles.VERSION)
        junos_model = junos_platform_profiles.running_model(version)
        remember_model(junos_model)
        return junos_platform_profiles.firmware_preflight(check_query, version=version)
    return None


def readiness__result(device, firmware, junos_model):
    if firmware is not None and device.platform == "junos" and junos_model.lower().startswith(("srx", "vsrx")):
        from .junos_srx import FAILOVER

        return FAILOVER
    return None


def request__endpoint_impact_scope(table, key):
    from .junos_access_profiles import DHCP as JUNOS_DHCP_SECURITY

    return key.partition("@")[0] if table == JUNOS_DHCP_SECURITY else key


def request__profile_undo_request(profile, impact, key):
    from .junos_access_profiles import DHCP as JUNOS_DHCP_SECURITY

    return profile.table == JUNOS_DHCP_SECURITY and impact == key


def request__parse_request(table):
    from .junos_access_profiles import DHCP as JUNOS_DHCP_SECURITY

    return "the entire VLAN (the VLAN part of VLAN@GROUP)" if table == JUNOS_DHCP_SECURITY else None


def request__address(platform, name, value):
    if platform == "junos" and name in ("name-servers", "ntp-source-address"):
        # junos port ownership: addresses in the form Junos shows them; name-servers is an ordered list
        from .junos import canonical_address, canonical_addresses
        return canonical_addresses(value) if name == "name-servers" else canonical_address(value)
    return None


def request__canonical_value(platform, name, value):
    if platform == "junos" and name == "members":
        from .junos import PHYSICAL
        if (not isinstance(value, list) or len(value) > 128
                or not all(isinstance(item, str) and PHYSICAL.fullmatch(item) for item in value)
                or len(value) != len(set(value))):
            raise Rejected(["Junos members must be a list of distinct physical Ethernet ports"],
                           reason_codes=[VALUE_INVALID])
        return True
    return False


def request__canonical_names(platform, name, value):
    if request__canonical_value(platform, name, value):
        return " ".join(sorted(value))
    return None


def request__description(attribute, platform, name):
    return attribute.type == "text" and platform == "junos" and name == "description"


def request__text_value(value):
    # junos vlan admin JP17: Junos stores a quoted description as UTF-8 text, diacritics included (measured)
    from .junos import text_value
    text_value(value)
