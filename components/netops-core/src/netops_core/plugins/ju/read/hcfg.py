"""Junos snapshot, comparison, history and log rules."""

from __future__ import annotations

import re
from typing import Any

from netops_core import disclosure_strict
from netops_core.disclosure.config_strict import device_counts as _device_counts
from netops_core.disclosure.sanitize_rules import _LOG_CLI_VALUE
from netops_core.platforms import normalize as core_platform


def _rule_modules():
    from . import family_junos_config_rules
    return (family_junos_config_rules,)


_VERSION_MODULES = {
    'juniper_junos': ('config_junos_adapter',),
    'juniper_junos_els': ('config_junos_adapter',),
}
JUNOS_PLATFORMS = frozenset(("juniper_junos", "juniper_junos_els"))
_OTHER_LINE_DIFF_PLATFORMS = JUNOS_PLATFORMS
_IDENTITY_METADATA_PLATFORMS = JUNOS_PLATFORMS


def _OTHER_LOG_QUERIES(_LOG_MESSAGES):
    return {
        "juniper_junos": _LOG_MESSAGES | {"log_interactive_commands"},
        "juniper_junos_els": _LOG_MESSAGES | {"log_interactive_commands"},
    }


def _strict_comparison(stored, response):
    return stored in JUNOS_PLATFORMS and response.get("origin") == "device"


def _device_comparison(result: dict[str, Any], limit: int, *, DEVICE_COUNTS) -> dict[str, Any]:
    """A Junos comparison read from the device, projected with the comparison grammar; its counts are those of the
    projected lines (a reply without a projected text has none)."""
    from . import config_junos_adapter

    response = {key: value for key, value in result.items() if key not in DEVICE_COUNTS}
    text = result.get("untrusted_device_output")
    if not isinstance(text, str):
        return response
    projection = disclosure_strict.project(core_platform(result["platform"]), "diff", text)
    response["untrusted_device_output"] = projection.text
    missing = None
    if len(projection.text.encode("utf-8")) > min(limit, config_junos_adapter.DIFF_MAX_BYTES):
        response.pop("untrusted_device_output")
        missing = "difference_too_large"
    elif projection.refused is not None:
        # Every line is a marker without its sign: the projected lines do not say what changed.
        response["strict_refused"] = projection.refused
        missing = "difference_unverified"
    else:
        counts = _device_counts(projection)
        changed = bool(counts["added_lines"] or counts["removed_lines"])
        response.update(identical=not changed and not counts["unparsed_lines"],
                        content_changed=changed or bool(counts["unparsed_lines"]), **counts)
    if missing is not None:
        for key in ("identical", "content_changed"):
            response.pop(key, None)
        response.update(comparison_complete=False, missing=[*response.get("missing", ()), missing])
    return response


def admit(rows, platform, arguments, expected):
    if rows and (platform, arguments.get("table")) == ("juniper_junos_els", "mac_entry"):
        return (key for key, item in expected.items() if item["query"] == "vlans")
    return ()


_LOG_COMMAND = r"|\bUI_CMDLINE_READ_LINE: [^\r\n]*?\bcommand '(?P<junos>[^\r\n]*)'"
_LOG_JUNOS_CREDENTIAL = re.compile(
    rf"(?i)^[ \t]*set[ \t]+(?:snmp[ \t]+community"
    rf"|system[ \t]+(?:radius-server|tacplus-server)[ \t]+\S+[ \t]+secret"
    rf"|(?:{_LOG_CLI_VALUE}[ \t]+)+?(?:pre-shared-key[ \t]+(?:ascii-text|hexadecimal)"
    rf"|authentication[ \t]+md5[ \t]+\d+[ \t]+key|(?:hello-)?authentication-key|authentication-password"
    rf"|privacy-password|simple-password|encrypted-password|plain-text-password-value)"
    rf")[ \t]+(?P<value>{_LOG_CLI_VALUE})"
)


def _mask_logged_command(body, platform, *, _mask_log_values):
    if platform in {"juniper_junos", "juniper_junos_els"}:
        body = _mask_log_values(body, _LOG_JUNOS_CREDENTIAL)
    return body


_JUNOS_SA_KEY = re.compile(
    r"(?im)^([ \t]*(?:(?:authentication|auth|encryption|encrypt|integrity|session|inbound|outbound)"
    r"[ -]+)?(?:key(?:[ -]+(?:value|material))?|pre[ -]shared[ -]key|psk)[ \t]*[:=][ \t]*)[^\r\n]*"
)


def redact_junos_sa_keys(text: str) -> str:
    """Withhold any key-value labels before hashing or paging SRX SA output."""
    return _JUNOS_SA_KEY.sub(r"\g<1><REDACTED>", text)
