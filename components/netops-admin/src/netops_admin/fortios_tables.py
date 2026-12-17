"""Compatibility exports for Admin callers of the registered Fortinet adapter."""
from netops_admin import plugin_host

__getattr__ = plugin_host.shim("fortios_tables", "fortios", services={"plan_prechecks": "profiles"})


_ft = plugin_host.exports("fortios_tables")
RegistryError = _ft.RegistryError


def hooks(table):
    registered = _ft.hooks(table)
    return None if registered is None else plugin_host.ConvertingObject(registered, plugin_host.to_role)


def check_secret_profiles(profiles: dict) -> None:
    """Check secret-ref write slots against the owning platform's registry."""
    from netops_admin import cisco_accounts, cisco_port_settings, cisco_snmp_profile, eos_snmp_user, exos_aaa, junos_aaa
    from netops_admin.fortinet_execution import fortiadc_snmp

    for (platform, table), profile in profiles.items():
        if platform == "fortios":
            continue
        writes = _ft._secret_writes(profile)
        if platform == "exos":
            declared = tuple(sorted(exos_aaa.SECRET_TABLES.get(table, ())))
            if writes != declared:
                raise RegistryError("profile exos %r: its secret-ref attributes write %s, exos_aaa declares %s"
                                    % (table, ", ".join(writes) or "none", ", ".join(declared) or "none"))
            continue
        if platform in cisco_port_settings.PLATFORMS and table == cisco_snmp_profile.USER:
            if writes != tuple(sorted(cisco_snmp_profile.USER_SLOTS)):
                raise RegistryError("Cisco SNMPv3 users require both secret slots")
            continue
        if (platform, table) == ("fortiadc", fortiadc_snmp.TABLE):
            if writes != tuple(sorted(fortiadc_snmp.SLOTS)):
                raise RegistryError("FortiADC SNMPv3 users require both secret slots")
            continue
        if (platform, table) == ("eos", eos_snmp_user.TABLE):
            if writes != tuple(sorted(eos_snmp_user.SLOTS)):
                raise RegistryError("EOS SNMPv3 users require both secret slots")
            continue
        if cisco_accounts.supports(platform, table):
            slot = cisco_accounts.secret_slot(platform, table, "update")
            if writes != ((slot,) if slot else ()):
                raise RegistryError("local identity profile disagrees with its secret slots")
            continue
        if platform == "junos" and table in junos_aaa.TARGETS:
            if writes != ("secret",):
                raise RegistryError("Junos AAA targets require one secret slot")
            continue
        if writes:
            raise RegistryError("profile %s %r: a secret-ref attribute needs a registered FortiOS table"
                                % (platform, table))
    _ft.check_secret_profiles(profiles)
