"""Plan and verify a separate, explicitly approved ExtremeXOS configuration save."""

import hashlib
import re

from netops_core import __version__, tested
from netops_core.api import AccessError, Rejected
from netops_core.domain import Role
from netops_core.host import current_host
from netops_core.plan_state import PLAN_FORMAT
from netops_core.secret_classes import ADMIN_SNAPSHOT_INPUTS, SECRET_CLASS_REDACTION_VERSION

from ..disclosure import secret_syntax_exos as exos_syntax
from ..identity import exos_config
from ..plan import exos
from .fabric_engine_save import reject as _reject

difference_lines = exos_config.difference_lines

TABLE = "startup-config"
KIND = "exos-save"
COMMAND = "save configuration"
VERSIONS = ("33.6.1.14", "33.7.1.6")
EVIDENCE = ("Switch Engine overwrites the selected startup configuration with the entire running configuration. "
            "The previous saved configuration cannot be restored by Admin undo.")
SELECTED = re.compile(r"^Config Selected:[^\S\n]+([A-Za-z0-9][A-Za-z0-9_.-]{0,63})\.cfg\s*$", re.MULTILINE)
PREVIEW_LIMIT = 100
RUNNING_HEADER = re.compile(r"^\+\+\+ Running Configuration\s+\w{3} \w{3} +\d{1,2} \d\d:\d\d:\d\d \d{4}\s*$")
# The public form of the save diff (docs/security/redaction-versions.md): every changed line as the switch printed
# it, with only the values of the secret classes masked by the ExtremeXOS dialect rules
# (secret_syntax_exos of the Extreme plugin, the rules of the Helper configuration capture); the user, engine id, algorithms,
# server, VR and every other word stay visible. A plan previewed with another form (1.0.17 and earlier replaced the
# whole line by "[redacted: KIND]") is refused before the write with redaction_version_changed and previewed again.
SNAPSHOT_INPUT = ADMIN_SNAPSHOT_INPUTS[SECRET_CLASS_REDACTION_VERSION]
REPLAN = ("the save plan was previewed with an earlier redaction of its public diff; run a new preview and approve"
          " its plan_sha256")


def redaction_changed():
    return Rejected([REPLAN], reason_codes=["redaction_version_changed"])


# The public form of 1.0.17 and earlier (no snapshot_input, a line with a secret replaced as a whole by
# "[redacted: KIND]"), kept only to recognise the plan_sha256 of a preview of that form at the apply
# (earlier_plan_sha256), never to mask an output.
EARLIER_SECRET_LINES = tuple((kind, re.compile(pattern, re.IGNORECASE)) for kind, pattern in (
    ("ssh user key", r"^create\s+sshd2\s+user-key\s+\S+\s+\S"),
    ("snmp community", r"^configure\s+snmp(?:v3)?\s+(?:add|delete)\s+"
                       r"(?:community\s+\S|trapreceiver\s+\S+\s+community\s+\S)"),
    ("snmpv3 key", r"^configure\s+snmpv3\s+add\s+user\s+.+?\s+authentication\s+(?:md5|sha\d*)\s+\S"),
    ("radius secret", r"^configure\s+radius(?:-accounting)?\s+(?:.+?\s+)?shared-secret\s+\S"),
    ("tacacs secret", r"^configure\s+tacacs(?:-accounting)?\s+(?:.+?\s+)?shared-secret\s+\S"),
    ("password", r"^(?:create\s+account\s+(?:admin|user|lawful-intercept)\s+\S+\s+\S"
                 r"|create\s+netlogin\s+local-user\s+\S+\s+\S"
                 r"|configure\s+account\s+\S+\s+encrypted\s+\S)"),
    ("password", r"^configure\s+(?:bgp|isis)\s+.+?\s+(?:password|(?:area|domain)-password)\s+(?!none\s*$)\S"),
    ("key", r"^(?:create\s+ntp\s+key\s+\S+\s+(?:md5|sha256)\s+\S"
            r"|(?:create|configure)\s+macsec\s+connectivity-association\s+.+?\s+cak\s+\S"
            r"|configure\s+ospf\s+.+?\s+authentication\s+(?:encrypted\s+)?(?:md5\s+\S+|simple-password)\s+\S)"),
    ("credential", r"^(?:create|configure)\s+\S+\s+(?:[^\"\s]+\s+|\"[^\"]*\"\s+)*?"
                   r"(?:shared-secret|pre-shared-key|passphrase|private-key|localized-key|encrypted)\s+\S"),
))


def _earlier_lines(diff, changes):
    """The preview lines of the earlier public form (EARLIER_SECRET_LINES)."""
    if changes is None:
        changes = (line for line in diff.splitlines() if line[:1] in ("+", "-"))
    lines = []
    for line in changes:
        if line.startswith(("--- ", "+++ ")):
            continue
        value = line[1:].strip()
        kind = next((kind for kind, pattern in EARLIER_SECRET_LINES if pattern.search(value)), None)
        lines.append(line[0] + " " + (f"[redacted: {kind}]" if kind else value))
    return lines[:PREVIEW_LIMIT]


def earlier_plan_sha256(plan, earlier_lines):
    """The plan_sha256 the same save plan had in the earlier public form: an apply with it is refused with
    redaction_version_changed (run a new preview) instead of plan_changed."""
    engine = current_host(Role.ADMIN).engine

    before = {name: value for name, value in plan["predicted"]["before"].items() if name != "snapshot_input"}
    before["diff"] = list(earlier_lines)
    return engine.plan_digest({**plan, "predicted": {"before": before, "after": plan["predicted"]["after"]}})


def validate(platform, request):
    if (platform != "exos" or request.table != TABLE or request.key != TABLE
            or request.endpoint_impact is not None or request.changes):
        raise _reject("action_unsupported", "Switch Engine save requires startup-config for both table and key, with empty changes")


def _digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def _read(access, command, *, check=False):
    reader = access.check_query_status if check else access.query_status
    try:
        status, text = reader(command)
    except AccessError as exc:
        if "timeout" in str(exc).casefold() or "timed out" in str(exc).casefold():
            raise _reject("exos_save_read_timeout", "Switch Engine save read timed out") from None
        code = "exos_save_check_denied" if check else "exos_save_diff_unreadable"
        raise _reject(code, "Switch Engine save state could not be read") from None
    if status or "\ufffd" in text or exos.cli_error(text) is not None:
        code = "exos_save_check_denied" if check else "exos_save_diff_unreadable"
        raise _reject(code, "Switch Engine save state could not be read")
    return text


def _selected(access, *, check=False):
    fields = SELECTED.findall(_read(access, "show switch", check=check))
    if len(fields) != 1:
        code = "exos_save_check_denied" if check else "exos_save_diff_unreadable"
        raise _reject(code, "The selected Switch Engine startup configuration is unclear")
    return fields[0]


def _diff(access, selected, *, check=False):
    def read(command):
        return _read(access, command, check=check)

    try:
        return comparison(read, selected)
    except IncompleteComparison:
        code = "exos_save_check_denied" if check else "exos_save_diff_unreadable"
        raise _reject(code, "The switch did not confirm the complete comparison with the selected Switch Engine "
                            "configuration (no matching Total lines of | count)") from None


# The one-shot (SSH exec) answer of show configuration difference is empty both when the files match and when the
# comparison is longer than about 8 KB (X440-G2, tests/fixtures/exos_live_1018/x440g2-33.7.1.6__difference-exec.txt).
# Admin reads only the form with the output filter | count and accepts it only with its last line Total lines: N and
# the matching number of lines (netops_core.exos_config.counted_body, shared with Helper and Auditor): an empty
# comparison is then a proven one, and an answer without it (a firmware without the filter, a cut answer) is refused
# instead of being taken as no difference.
COUNTED = exos_config.COUNTED
IncompleteComparison = exos_config.IncompleteComparison
counted_command = exos_config.counted_comparison_command
counted_body = exos_config.counted_body


def comparison(read, selected):
    # Each SSH query timestamps the running-file header independently. Keep all configuration and hunk lines.
    text = counted_body(read(counted_command(selected)))
    diff = "\n".join("+++ Running Configuration" if RUNNING_HEADER.fullmatch(line) else line
                     for line in text.strip("\r\n").splitlines())
    if not diff:
        return "", ()
    try:
        changes = difference_lines(text, selected + ".cfg", allow_untimed_header=True)
    except ValueError:
        # Older firmware also returns bare changed lines. Use the existing preview
        # rules for anything outside the verified unified diff format.
        changes = None
    return ("" if changes == () else diff), changes


def _preview_lines(diff, changes):
    if changes is None:
        changes = (line for line in diff.splitlines() if line[:1] in ("+", "-"))
    lines = []
    masker = exos_syntax.Masker()
    for line in changes:
        if line.startswith(("--- ", "+++ ")):
            continue
        lines.append(line[0] + " " + masker.line(line[1:].strip()))
    if diff.strip() and not lines:
        raise _reject("exos_save_diff_unreadable", "The selected Switch Engine configuration diff is unrecognized")
    return lines[:PREVIEW_LIMIT], len(lines)


def _read_pending(access, spec):
    selected = _selected(access)
    diff, changes = _diff(access, selected)
    lines, count = _preview_lines(diff, changes)
    earlier = _earlier_lines(diff, changes)
    try:
        dirty = b"*" in access.login_prefix(spec)
    except AccessError as exc:
        code = ("exos_save_read_timeout" if "timed out" in str(exc).casefold() or "timeout" in str(exc).casefold()
                else "exos_save_diff_unreadable")
        raise _reject(code, "The Switch Engine unsaved indicator could not be read") from None
    before = {"selected": selected + ".cfg", "prompt_dirty": dirty, "unsaved_changes": bool(diff.strip()),
              "changed_lines": count, "diff": lines, "snapshot_input": SNAPSHOT_INPUT}
    return selected, diff, before, earlier


def _independent(access, selected, diff):
    if _selected(access, check=True) != selected or _diff(access, selected, check=True)[0] != diff:
        raise _reject("exos_save_check_denied", "The check account could not independently confirm the selected file and its diff")


def prepare(access, device, request, snapshot, spec):
    engine = current_host(Role.ADMIN).engine

    selected, diff, before, earlier = _read_pending(access, spec)
    support = tested.support("exos", device.firmware, VERSIONS, function="standalone save")
    plan = {
        "format": PLAN_FORMAT, "admin_version": __version__, "platform": "exos",
        "device": device.name, "firmware": device.firmware, "firmware_support": support,
        "table": TABLE, "op": "save", "key": TABLE, "request_id": request.request_id,
        "request_sha256": request.fingerprint(), "reason_characters": len(request.reason),
        "user_request_characters": len(request.user_request), "snapshot_sha256": _digest(snapshot),
        "rest_sha256": _digest(diff), "prechecks": [EVIDENCE], "commands": [COMMAND], "inverse": [],
        "predicted": {"before": before, "after": {"selected": selected + ".cfg", "unsaved_changes": False}},
        "ignored_attributes": [], "inverse_identity_changes": [], "rollback_evidence": EVIDENCE,
        "safeguard_id": None,
    }
    plan["plan_sha256"] = engine.plan_digest(plan)
    earlier_sha256 = earlier_plan_sha256(plan, earlier)
    try:
        _independent(access, selected, diff)
    except Rejected as exc:
        return plan, exc, earlier_sha256
    return plan, None, earlier_sha256


def valid_plan(plan):
    """A save plan of the current public form; an earlier form (no snapshot_input) is refused to be previewed
    again (redaction_changed)."""
    before = plan["predicted"]["before"]
    if not isinstance(before, dict) or before.get("snapshot_input") != SNAPSHOT_INPUT:
        raise redaction_changed()
    return True


def prewrite(access, spec, plan):
    valid_plan(plan)
    selected, diff, before, _earlier = _read_pending(access, spec)
    if (before != plan["predicted"]["before"] or _digest(diff) != plan["rest_sha256"]
            or _digest(access.snapshot()) != plan["snapshot_sha256"]):
        raise _reject("plan_changed", "The Switch Engine running or saved configuration changed since the approved preview")
    _independent(access, selected, diff)


def readback(access, spec, plan):
    selected = plan["predicted"]["after"]["selected"].removesuffix(".cfg")
    _independent(access, selected, "")
    if (b"*" in access.login_prefix(spec) or _selected(access) != selected
            or _diff(access, selected)[0].strip() or _digest(access.snapshot()) != plan["snapshot_sha256"]):
        raise _reject("exos_save_diff_mismatch", "Switch Engine save did not produce the expected clean state")
    return plan["predicted"]["after"]
