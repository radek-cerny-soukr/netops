"""Tested Fortinet identities: the one declaration that Core reads through the plugin API (tested.identities).

Plain data without imports: the package turns it into TestedIdentity rows of the plugin declaration, and release
tooling that runs Core tested.py outside the package reads CONNECTION from this file.

An entry is a build string or a (model, build) pair, compared exactly (netops_core.tested).
"""

# Connection evidence (no function): the exact builds of the independent targets, in the order of the firmware
# warnings and release/support-evidence.json.
CONNECTION = {
    "fortios": ("7.6.8 build3744", "7.6.9 build3752", "8.0.2 build0251", "8.0.3 build0253"),
    "fortiadc": ("7.6.7 build0676", "7.6.8 build0711"),
}

# "admin_profile:<table>" supplements the profile versions for the listed FortiADC tables. Live records
# cover 7.6.7 build0676 (fortiadc.admin.*, 1.0.16) and 7.6.8 build0711 (fortiadc-0711.admin.*, 1.0.25 and 1.0.26).
# "admin_profile:<table>:<operation>": builds
# with live Admin evidence of one operation that its profile does not count as measured: the IPsec updates on
# FortiGate-60F 7.6.9 build3752 (cli-script safeguard) and on FortiGate-VM 8.0.3 build0253 (webhook safeguard,
# 1.0.21). Any other build stays untested.
_FORTIADC_LIVE = ("7.6.7 build0676", "7.6.8 build0711")
_IPSEC_LIVE = ("7.6.9 build3752", "8.0.3 build0253")
FUNCTIONS = {
    **{("fortiadc", "admin_profile:" + table): _FORTIADC_LIVE for table in (
        "load-balance pool", "load-balance real-server", "load-balance virtual-server/rollout",
        "log setting global_remote", "router static", "system dns", "system health-check",
        "system interface", "system snmp user", "system snmp user/lifecycle", "system time ntp")},
    ("fortios", "admin_profile:vpn ipsec phase2-interface:update"): _IPSEC_LIVE,
    ("fortios", "admin_profile:vpn ipsec phase1-interface:update"): _IPSEC_LIVE,
}
