"""Approval and readback for IOS running-config to startup-config saves.

The plan shows the whole running/startup diff. Its public text is the configuration as the device printed it,
with only the values of the secret classes masked by the shared Cisco dialect rules
(``netops_core.plugins.cs.disclosure.secret_syntax_cisco``, docs/security/secret-classes.md): banner text, macro bodies, crypto
stanzas, trustpoint names and the rest of every line stay. ``snapshot_input`` names that public form
(``redacted-v2``); the digests are computed over the unredacted lines.
"""
from __future__ import annotations

from difflib import SequenceMatcher
import hashlib
import re

from netops_core.api import Rejected
from netops_core.domain import Role
from netops_core.host import current_host
from netops_core.secret_classes import ADMIN_SNAPSHOT_INPUTS, SECRET_CLASS_REDACTION_VERSION

TABLE = "startup-config"
KIND = "ios-save"
COMMAND = "write memory"
STARTUP = "show startup-config"
NO_UNDO = "Saving overwrites startup-config. Admin has no undo for this operation."
UNREADABLE = "ios_save_diff_unreadable"
TIMEOUT = "ios_save_read_timeout"
STARTUP_HEADER = re.compile(r"Using [0-9]+ out of [0-9]+ bytes")
STARTUP_COMPRESSED = re.compile(r"Uncompressed configuration from [0-9]+ bytes to [0-9]+ bytes")
HASH = re.compile(r"[0-9a-f]{64}")
CONTROL = re.compile(r"[^\S \n\r\t]|[\x00-\x08\x0e-\x1f\x7f\ufffd]")
# The public form of the save diffs (docs/security/redaction-versions.md). A plan previewed with another form is
# refused before approval: it is previewed again, its hashes cannot be recomputed without the device.
SNAPSHOT_INPUT = ADMIN_SNAPSHOT_INPUTS[SECRET_CLASS_REDACTION_VERSION]
REPLAN = ("the save plan was previewed with an earlier redaction of its public diff; run a new preview and approve"
          " its plan_sha256")


def __getattr__(name):
    # The Admin configuration service still obtains its shared masker here.
    if name == "cisco":
        import netops_core.disclosure.secret_syntax_indented as cisco

        return cisco
    raise AttributeError(name)


def redaction_changed():
    return Rejected([REPLAN], reason_codes=["redaction_version_changed"])


def _sha(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _unreadable():
    return Rejected(["IOS did not return complete running and startup configurations"],
                    reason_codes=[UNREADABLE])


def _lines(text, firmware, *, startup=False, secrets=()):
    from netops_core.disclosure.secret_syntax_indented import Masker

    from ..plan import ios, ios_acl

    text = text.replace("\r\n", "\n")
    if CONTROL.search(text) or "\r" in text or "--More--" in text or ios.refused(text):
        raise _unreadable()
    lines = text.strip("\n").split("\n")
    if startup:
        if not STARTUP_HEADER.fullmatch(lines[0].strip()):
            raise _unreadable()
        lines = lines[1:]
        while lines and not lines[0].strip():
            lines.pop(0)
        if lines and STARTUP_COMPRESSED.fullmatch(lines[0].strip()):
            lines = lines[1:]
        framed = [ios.BUILDING, "Current configuration : 0 bytes", *lines]
    else:
        framed = lines
    try:
        snapshot = ios.load("\n".join(framed), firmware)
    except Rejected:
        raise _unreadable() from None
    masker = Masker("ios", secrets)
    private, public = [], []
    delimiter, macro = None, False
    for line in snapshot.source_lines:
        if delimiter is not None:
            private.append(line)
            public.append(masker.text(line)[0])
            if delimiter in line:
                delimiter = None
            continue
        if macro:
            private.append(line)
            public.append(masker.command(line)[0])
            if line.strip() == "@":
                macro = False
            continue
        if (not line.strip() or line.strip() == "!" or line.startswith(ios.VOLATILE_HEADER)
                or (not startup and (line == ios.VLAN_DATABASE or line.startswith(
                    ("! netops-vlan ", ios_acl.LISTING_MARK, ios_acl.MARK))))):
            continue
        banner = ios.BANNER.match(line)
        if banner:
            marker = banner.group(1)
            if marker not in line[banner.end():]:
                delimiter = marker
            safe = masker.text(line)[0]
        else:
            macro = line.startswith("macro name ")
            safe = masker.command(line)[0]
        private.append(line)
        public.append(safe)
    if delimiter is not None or macro or masker.open:
        raise _unreadable()
    return private, public


def _diff(old, new):
    old_lines, old_public = old
    new_lines, new_public = new
    result = []
    groups = SequenceMatcher(None, old_lines, new_lines, autojunk=False).get_grouped_opcodes(2)
    for group in groups:
        _, start_old, _, start_new, _ = group[0]
        _, _, end_old, _, end_new = group[-1]
        result.append(f"@@ -{start_old + 1},{end_old - start_old} +{start_new + 1},{end_new - start_new} @@")
        for tag, i, j, k, m in group:
            if tag == "equal":
                result.extend(" " + line for line in old_public[i:j])
            if tag in ("delete", "replace"):
                result.extend("-" + line for line in old_public[i:j])
            if tag in ("insert", "replace"):
                result.extend("+" + line for line in new_public[k:m])
    if result:
        result[:0] = ["--- startup-config", "+++ running-config"]
    return result


def read(access, firmware, running=None):
    AccessError = current_host(Role.ADMIN).access.AccessError

    try:
        status, startup = access.query_status(STARTUP)
        running = access.snapshot() if running is None else running
    except AccessError as exc:
        if re.search(r"timeout|timed out|within", str(exc), re.I):
            raise Rejected(["the IOS save read timed out"], reason_codes=[TIMEOUT]) from None
        raise _unreadable() from None
    if status != 0:
        raise _unreadable()
    credentials = (getattr(access, "credential", None), getattr(access, "check_credential", None))
    secrets = tuple(item.use() for item in credentials if getattr(item, "kind", None) == "password")
    old = _lines(startup, firmware, startup=True, secrets=secrets)
    new = _lines(running, firmware, secrets=secrets)
    return {"startup_sha256": _sha("\n".join(old[0])), "running_sha256": _sha("\n".join(new[0])),
            "diff": _diff(old, new), "snapshot_input": SNAPSHOT_INPUT}


def after(before):
    digest = before["running_sha256"]
    return {"startup_sha256": digest, "running_sha256": digest, "diff": [], "snapshot_input": SNAPSHOT_INPUT}


def valid_plan(plan):
    from ..plan import ios

    before = plan["predicted"]["before"]
    if isinstance(before, dict) and before.get("snapshot_input") != SNAPSHOT_INPUT:
        raise redaction_changed()
    return (plan["platform"] in ios.PLATFORMS and plan["table"] == plan["key"] == TABLE
            and plan["commands"] == [COMMAND] and not plan["inverse"] and plan["safeguard_id"] is None
            and "endpoint_impact" not in plan and isinstance(before, dict)
            and set(before) == {"startup_sha256", "running_sha256", "diff", "snapshot_input"}
            and all(isinstance(before[key], str) and HASH.fullmatch(before[key])
                    for key in ("startup_sha256", "running_sha256"))
            and isinstance(before["diff"], list) and all(isinstance(line, str) for line in before["diff"])
            and bool(before["diff"]) == (before["startup_sha256"] != before["running_sha256"])
            and plan["predicted"]["after"] == after(before))
