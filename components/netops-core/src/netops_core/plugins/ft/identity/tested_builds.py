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
# "config_read": the FortiADC configuration read (full export and named objects) and the certificate inventory, live on
# both builds. "config_read:<section>" narrows it for the sections that had no object on 7.6.8 build0711.
# "triage_slb" and "fortios_diagnostics <recipe> for FortiADC" are the runs measured on both builds. Not run on
# 7.6.8 build0711 and without an entry (config_fortiadc.TESTED applies): the log and list recipes, which set a filter on
# the device, ping and traceroute with a source selector, and triage_slb of a virtual server with a schedule, content
# routing, a WAF profile or a DoS profile.
_FORTIADC_LIVE = ("7.6.7 build0676", "7.6.8 build0711")
_IPSEC_LIVE = ("7.6.9 build3752", "8.0.3 build0253")
FUNCTIONS = {
    **{("fortiadc", "admin_profile:" + table): _FORTIADC_LIVE for table in (
        "load-balance pool", "load-balance real-server", "load-balance virtual-server/rollout",
        "log setting global_remote", "router static", "system dns", "system health-check",
        "system interface", "system snmp user", "system snmp user/lifecycle", "system time ntp")},
    **{("fortiadc", function): tuple(("FortiADC-KVM", build) for build in _FORTIADC_LIVE) for function in (
        "config_read", "triage_slb", *("fortios_diagnostics " + recipe + " for FortiADC" for recipe in (
            "ping", "traceroute", "nslookup", "http_probe", "health_check_verify", "packet_capture", "disk_usage",
            "ntp_status", "admin_sessions")))},
    **{("fortiadc", "config_read:" + section): (("FortiADC-KVM", _FORTIADC_LIVE[0]),) for section in (
        "load-balance content-routing", "load-balance schedule-pool", "system schedule-group")},
    ("fortios", "admin_profile:vpn ipsec phase2-interface:update"): _IPSEC_LIVE,
    ("fortios", "admin_profile:vpn ipsec phase1-interface:update"): _IPSEC_LIVE,
}
