"""Preview and verify an irreversible EOS copy from running-config to startup-config.

The plan shows the whole running/startup diff. Every line is published as the device printed it; only the values
of the secret classes are masked by the shared Cisco dialect rules (``netops_core.plugins.cs.disclosure.secret_syntax_cisco``,
docs/security/secret-classes.md). ``snapshot_input`` names that public form (``redacted-v2``); ``diff_sha256``
is computed over the unredacted diff. The NX-OS save diff (exec_nxos) uses the same state shape.
"""
from __future__ import annotations

import hashlib
import re

from netops_core.api import Rejected
from netops_core.domain import Role
from netops_core.host import current_host
from netops_core.secret_classes import ADMIN_SNAPSHOT_INPUTS, SECRET_CLASS_REDACTION_VERSION

TABLE = "startup-config"
KIND = "eos-save"
COMMAND = "copy running-config startup-config"
DIFF_COMMAND = "show running-config diffs"
DIFF_HEADERS = ("--- flash:/startup-config", "+++ system:/running-config")
HUNK = re.compile(r"@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")
HASH = re.compile(r"[0-9a-f]{64}")
NO_UNDO = "Saving overwrites startup-config. Admin has no undo for this operation."
# The public form of the save diffs (docs/security/redaction-versions.md); a plan previewed with another form is
# refused before approval and previewed again.
SNAPSHOT_INPUT = ADMIN_SNAPSHOT_INPUTS[SECRET_CLASS_REDACTION_VERSION]
REPLAN = ("the save plan was previewed with an earlier redaction of its public diff; run a new preview and approve"
          " its plan_sha256")


def redaction_changed():
    return Rejected([REPLAN], reason_codes=["redaction_version_changed"])


def _sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _public_line(line, masker=None):
    """One diff line (sign + statement) with the values of the secret classes masked."""
    masker = current_host(Role.ADMIN).configuration.cisco_masker("eos") if masker is None else masker
    return line[:1] + masker.command(line[1:])[0]


def parse_diff(text, *, secrets=()):
    """Validate the full EOS diff before deriving its digest and a display-safe unified diff."""
    normalized = text.replace("\r\n", "\n").strip("\n")
    if not normalized:
        return {"diff_sha256": _sha(""), "diff": [], "snapshot_input": SNAPSHOT_INPUT}
    if re.search(r"[\x00-\x08\x0b-\x1f\x7f\ufffd]", normalized):
        raise unreadable()
    lines = normalized.split("\n")
    if tuple(lines[:2]) != DIFF_HEADERS:
        raise unreadable()
    public = list(DIFF_HEADERS)
    masker = current_host(Role.ADMIN).configuration.cisco_masker("eos", secrets)
    old = new = changes = 0
    saw_hunk = False
    for line in lines[2:]:
        hunk = HUNK.fullmatch(line)
        if hunk:
            if old != 0 or new != 0:
                raise unreadable()
            old, new = (int(count) if count is not None else 1 for count in hunk.groups())
            saw_hunk = True
            public.append(line)
        elif saw_hunk and line.startswith((" ", "-", "+")):
            sign = line[0]
            old -= sign != "+"
            new -= sign != "-"
            changes += sign != " "
            if old < 0 or new < 0:
                raise unreadable()
            public.append(_public_line(line, masker))
        else:
            raise unreadable()
    if old != 0 or new != 0 or not changes:
        raise unreadable()
    return {"diff_sha256": _sha(normalized), "diff": public, "snapshot_input": SNAPSHOT_INPUT}


def unreadable():
    return Rejected(["EOS did not return a complete running/startup diff"],
                    reason_codes=["eos_save_diff_unreadable"])


def read_diff(access, *, check=False):
    from netops_core.api import AccessError

    try:
        status, text = (access.check_query_status if check else access.query_status)(DIFF_COMMAND)
    except AccessError as exc:
        message = str(exc).lower()
        if any(marker in message for marker in ("timeout", "timed out", "did not finish within")):
            raise Rejected(["the EOS running/startup diff read timed out"],
                           reason_codes=["eos_save_read_timeout"]) from None
        raise unreadable() from None
    if check and "(privileged mode required)" in text:
        raise Rejected(["the independent check account must be permitted to run show running-config diffs"],
                       reason_codes=["eos_save_check_denied"])
    if status != 0:
        raise unreadable()
    credentials = (getattr(access, "credential", None), getattr(access, "check_credential", None))
    return parse_diff(text, secrets=tuple(item.use() for item in credentials
                                          if getattr(item, "kind", None) == "password"))


def compare_check(access, expected):
    if read_diff(access, check=True) != expected:
        raise Rejected(["the independent running/startup diff differs from the write account's view"],
                       reason_codes=["eos_save_diff_mismatch"])


def _valid_state(state):
    return (isinstance(state, dict) and set(state) == {"diff_sha256", "diff", "snapshot_input"}
            and isinstance(state["diff_sha256"], str) and HASH.fullmatch(state["diff_sha256"])
            and isinstance(state["diff"], list) and all(isinstance(line, str) for line in state["diff"])
            and (bool(state["diff"]) or state["diff_sha256"] == _sha("")))


def valid_plan(plan):
    before = plan["predicted"]["before"]
    if isinstance(before, dict) and before.get("snapshot_input") != SNAPSHOT_INPUT:
        raise redaction_changed()
    return (plan["platform"] in ("eos", "nxos") and plan["table"] == plan["key"] == TABLE
            and plan["commands"] == [COMMAND] and not plan["inverse"]
            and plan["safeguard_id"] is None and "endpoint_impact" not in plan
            and _valid_state(plan["predicted"]["before"]) and plan["predicted"]["after"] == parse_diff(""))
