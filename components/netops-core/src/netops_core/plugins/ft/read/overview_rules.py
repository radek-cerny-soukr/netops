"""Fortinet identity queries and enrollment for overview monitors."""

IDENTITY_QUERIES = {"fortinet": "system_status", "fortiadc": "system_status"}

REST_TOOLS = {
    "switch_status": "fortiswitch_overview", "switch_health": "fortiswitch_overview",
    "managed_ap": "wifi_aps_live", "ap_status": "wifi_aps_live",
}


def https_enrolled(auth):
    return bool(auth.fortios_rest_token and (auth.fortios_rest_certificate_sha256 or auth.tls_ca_certificate))
