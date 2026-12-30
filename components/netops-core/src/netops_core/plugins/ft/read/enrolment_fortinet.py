"""FortiOS conditions of a device enrolment in the Helper: the REST fields, the platform name and the warnings.

The role keeps the order of the checks and calls these functions at the place of each condition. The error class of the
inventory, its account role and the queries that a read-only account is refused arrive as parameters.
"""

from __future__ import annotations

from collections.abc import Callable, Collection
import re
from typing import Any

# The Helper profile -> the platform name that the inventory section keeps.
INVENTORY_NAMES = {"fortinet": "fortios"}
auth__ADMIN_BOUNDED_PLATFORMS = ("fortinet", "fortiadc")
inventory__ADMIN_BOUNDED_PLATFORMS = ("fortios", "fortiadc")


def read_only_refused_queries(catalogue):
    return tuple(name for name, entry in catalogue["fortinet"].items() if entry.read_only_account == "refused")


def output_verified(where, item, *, field, error):
    verified = item.get("fortios_output_standard_verified", False)
    with field("helper.fortios_output_standard_verified"):
        if not isinstance(verified, bool):
            raise error(
                "%s: fortios_output_standard_verified must be true or false, got %s"
                % (where, type(verified).__name__)
            )
    return verified


def checked_rest_port(value, *, error):
    if type(value) is not int or not 1 <= value <= 65535:
        raise error("fortios_rest_port must be a whole number from 1 to 65535")
    return value


def rest_settings(item, platform, kinds, egress, *, field, error):
    with field("helper.fortios_rest_port"):
        port = checked_rest_port(item.get("fortios_rest_port", 443), error=error)
    credential = item.get("fortios_rest_credential")
    pin = item.get("fortios_rest_certificate_sha256")
    with field("helper.fortios_rest_certificate_sha256"):
        if pin is not None and (not isinstance(pin, str) or re.fullmatch(r"[0-9a-f]{64}", pin) is None):
            raise error("fortios_rest_certificate_sha256 must be a lowercase SHA-256 hex digest")
    with field("helper.fortios_rest_credential"):
        _checked_rest(credential, pin, platform, item, kinds, error=error)
    with field("helper.fortios_rest_port"):
        if credential is not None and not (port in egress["tcp_ports"] or any(
                a <= port <= b for a, b in egress["tcp_port_ranges"])):
            raise error("FortiOS REST requires fortios_rest_port in TCP egress")
    return port, credential, pin


def _checked_rest(rest_credential: Any, rest_pin: Any, platform: str | None, item: dict, kinds: dict | None, *,
                  error: type[Exception]) -> None:
    if rest_credential is not None:
        if not isinstance(rest_credential, str) or not rest_credential.strip():
            raise error("fortios_rest_credential must name an api-token credential")
        if kinds is not None and kinds.get(rest_credential) != "api-token":
            raise error("fortios_rest_credential must name an existing api-token credential; value withheld")
        if platform != "fortios":
            raise error("FortiOS REST requires the fortios platform")
        if rest_pin is None and item.get("tls_ca_certificate") is None:
            raise error("FortiOS REST requires a certificate SHA-256 pin or tls_ca_certificate")


def check_rest_context(rest_token: str | None, rest_pin: str | None, tls_ca: str | None, platform: str | None) -> None:
    """The same condition for the authentication context of one call."""
    if rest_token is not None and (platform != "fortinet" or (rest_pin is None and tls_ca is None)):
        raise ValueError("FortiOS REST requires a FortiOS target and certificate pin or CA")


_REST_ALTERNATIVE = {
    "wifi_clients": ("stations", "wifi_clients"), "wifi_client_detail": ("stations", "wifi_clients"),
    "wifi_access_points": ("access points", "wifi_aps_live"), "wifi_ap_detail": ("access points", "wifi_aps_live"),
    "wifi_ssid_mapping": ("access points and SSIDs", "wifi_aps_live"),
}


def section_warnings(name: str, section: Any, *, account_role: str,
                     refused_queries: Callable[[], Collection[str]]) -> list:
    if section.account_role != account_role or section.ssh_platform != "fortios":
        return []
    return [
        "device %s: query %s is enabled for a read-only FortiOS account, which the device refuses"
        " with 'Return code -61'; enroll an admin-bounded account (access profile 'wifi read-write'"
        " and 'cli-diagnose enable') or remove the SSH query. For live %s, use the REST tool"
        " %s with helper.fortios_rest_credential; see docs/fortios-wifi-rest.md"
        % ((name, query) + _REST_ALTERNATIVE.get(query, ("stations", "wifi_clients")))
        for query in section.enabled_queries
        if query in refused_queries()
    ]
