"""Identity and scope for the FortiOS health, flow and VPN parsers."""

from netops_core import platforms, tested
from netops_core.api import UnsupportedPlatform

from . import fortios_diagnostics, fortios_vdom


IDENTITIES = frozenset({
    ("FortiGate-60F", "7.6.8", "3744"),
    ("FortiGate-60F", "7.6.9", "3752"),
    ("FortiGate-80F", "8.0.2", "0251"),
    ("FortiGate-80F", "8.0.3", "0253"),
})


def identity(text):
    """The FortiOS identity of the status read; only an unreadable identity or another product is refused."""
    try:
        found = tuple(platforms.version_record(text))
    except platforms.VersionRecordError:
        raise UnsupportedPlatform("config_platform_not_supported: one exact FortiOS identity is required") from None
    if not fortios_diagnostics.well_formed(found):
        raise UnsupportedPlatform("config_platform_not_supported: one exact FortiOS identity is required")
    if not found[0].startswith(platforms.PRODUCT_HARDWARE["fortios"]):
        raise UnsupportedPlatform("config_platform_not_supported: the target is not a FortiOS product")
    return {"product": found[0], "version": found[1], "build": found[2]}


def firmware_support(ident, identities, function):
    versions = sorted((model, version + " build" + build) for model, version, build in identities)
    return tested.support("FortiOS", ident["version"] + " build" + ident["build"], versions,
                          model=ident["product"], function=function)


def firmware_fields(support):
    """firmware_support only; outside the tested versions no warning is added."""
    return {"firmware_support": support}


def vdom_scope(status: str) -> dict:
    """Keep the known mode on refusal so VPN triage can report incomplete coverage."""
    try:
        return fortios_vdom.scope(status)
    except fortios_vdom.VdomRefused as exc:
        return exc.scope or {"vdom_mode": "unverified", "vdom": None}


def in_vdom(found, answer):
    """A read counts only for a verified scope; in multi-VDOM only when read in the session VDOM context."""
    if found is None or found.get("vdom") is None:
        return False
    return found["vdom_mode"] == "disable" or answer.get("vdom") == found["vdom"]


def vdom_fields(found):
    """Additive result fields: the VDOM mode and the VDOM the checked data belongs to (null when not known)."""
    return {"vdom_mode": found["vdom_mode"] if found else None, "vdom": found["vdom"] if found else None}
