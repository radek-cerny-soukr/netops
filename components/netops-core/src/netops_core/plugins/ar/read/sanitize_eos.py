"""Value masking for Arista EOS management reads."""

from __future__ import annotations

import re

from netops_core.disclosure.sanitize_rules import URL_USERINFO, _LOG_VALUE, _replace_value


_EOS_TARGET_START = re.compile(r"(?im)(?=^[ \t]*Notification host[ \t]*:)")
_EOS_TARGET_MODEL = re.compile(r"(?i)\bsecurity model[ \t]*:[ \t]*(\w+)")
_EOS_TARGET_USER = re.compile(rf"(?i)(?<![\w-])user[ \t]*:[ \t]*(?P<value>{_LOG_VALUE})")
_EOS_AAA_KEY = re.compile(rf"(?im)^[ \t]*Shared[ \t]+key[ \t]*:[ \t]*(?P<value>{_LOG_VALUE})")


def eos_management_status(query: str, output: str, *, mask_log_values) -> str:
    """Preserve management output with only secret values masked."""
    if query == "snmp_targets":
        blocks = _EOS_TARGET_START.split(output)
        for index, block in enumerate(blocks):
            model = _EOS_TARGET_MODEL.search(block)
            if not model or model[1].lower() != "v3":
                blocks[index] = mask_log_values(block, _EOS_TARGET_USER)
        return "".join(blocks)
    if query == "dhcp_server":
        return URL_USERINFO.sub(_replace_value, output)
    if query in {"radius", "tacacs"}:
        return mask_log_values(output, _EOS_AAA_KEY)
    return output
