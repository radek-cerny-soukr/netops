"""Common triage coverage and text conversions."""

from datetime import timezone
import re

from netops_core.api import Unparsed

FAULT_FOUND = "fault_found"
NO_FAULT = "no_fault_in_checked_data"
INCOMPLETE = "incomplete"
VERDICTS = frozenset({FAULT_FOUND, NO_FAULT, INCOMPLETE})


def _nonblank_lines(text):
    return [line for line in text.splitlines() if line.strip()]


def _keep_unparsed(coverage, query, lines):
    if lines:
        coverage[query] = {"unparsed_lines_text": lines}


def _once(pattern, text):
    found = re.findall(pattern, text, re.M)
    if len(found) != 1:
        raise Unparsed()
    return found[0]


def key(label):
    return re.sub(r"[^a-z0-9]+", "_", label.lower()).strip("_")


_key = key


REASONS = frozenset({"timeout", "truncated", "empty", "unsupported", "permission_denied",
                     "device_cli_error", "transport_error", "unparsed", "not_applicable", "vdom_unverified",
                     "vdom_membership_unverified", "vdom_admin_global_scope_unavailable"})


def missing_read(step, answer, reasons=REASONS):
    """The missing entry of a failed read; a transport failure and a read refused to a per-VDOM administrator
    keep their class and fixed advice."""
    reason = answer.get("reason") if isinstance(answer, dict) else None
    item = {"step": step, "reason": reason if reason in reasons else "device_cli_error"}
    if reason in ("timeout", "transport_error", "vdom_admin_global_scope_unavailable") and \
            isinstance(answer.get("error_code"), str):
        item.update(error_code=answer["error_code"], error=answer.get("error"))
    return item


def _lines(text):
    return [line.rstrip() for line in text.replace("\r\n", "\n").split("\n")]


def _utc(moment):
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
