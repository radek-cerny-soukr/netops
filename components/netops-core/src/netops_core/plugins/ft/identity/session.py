"""Use the same framing as the host-owned interactive session."""

from netops_core.session import (
    FORTINET_COMMAND_MAX_BYTES, _FORTINET_CONTEXT, _FORTINET_HOST, _FORTINET_REFUSAL,
    _LINE_OVERLAP, _PAGER_ERASE, _PAGER_ERASE_PREFIX, _PAGER_TAIL, _PROMPT_WINDOW,
    _FortinetOutput, _fortinet_prompt,
)
