"""FortiOS syntax shared with the Core snapshot reader and SSH advice."""

from netops_core.fortios import (
    CONFIG_HEADER, MAX_DEPTH, SWITCH_PORT_HEADER, VDOM_SECTION, Attr, Node, ParseError,
    TruncatedError, _quote_state, logical_lines, parse, physical_lines, tokenize,
)
from netops_core.transport import transport_failure as generic_failure


# FortiOS 8.0.2 Administration Guide, "General configurations" (Create per-VDOM administrators): a per-VDOM
# administrator must log in through an interface that belongs to its VDOM; elsewhere FortiOS refuses the login
# (measured verification: `name_invalid` in VDOM root). Added only for a FortiOS target with diagnostic_vdoms.
_FORTIOS_VDOM_AUTH_ADVICE = ("; a per-VDOM administrator of a multi-VDOM FortiGate must log in through an interface "
                             "that belongs to its own VDOM, so check that the enrolled address is in that VDOM")


def transport_failure(code, auth):
    """Add target-specific advice without returning any target data."""
    result = generic_failure(code)
    if (code == "host_key_mismatch" and auth is not None and
            auth.ssh_platform in {"fortinet", "fortiadc"} and getattr(auth, "host_key", None) in (None, "")):
        result["error"] = "missing Fortinet public host key; add host_key at enrollment"
    if (code == "auth" and auth is not None and auth.ssh_platform == "fortinet"
            and auth.read_inventory.get("diagnostic_vdoms")):
        result["error"] += _FORTIOS_VDOM_AUTH_ADVICE
    return result
