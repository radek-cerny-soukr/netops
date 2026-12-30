"""Common triage coverage and text conversions."""

from collections.abc import Set
from dataclasses import dataclass
from datetime import timezone
import re

from netops_core import registry
from netops_core.api import Family, Unparsed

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


_COMMON = frozenset({"timeout", "truncated", "empty", "unsupported", "permission_denied",
                     "device_cli_error", "transport_error", "unparsed", "not_applicable"})


def _extensions():
    return registry.layer(Family.FORTINET, "read.health_parsers")


@dataclass(frozen=True, slots=True, eq=False)
class _Reasons(Set):
    """The shared, immutable set is imported before any plugin may be loaded."""

    base: frozenset[str] = _COMMON
    _from_iterable = frozenset

    def _all(self):
        return self.base | _extensions().EXTRA_REASONS

    def __or__(self, other):
        # A parser can extend the set at module scope, before the registry is ready.
        if not isinstance(other, Set):
            return NotImplemented
        return _Reasons(self.base.union(other))

    def __contains__(self, value):
        return value in self.base or value in _extensions().EXTRA_REASONS

    def __iter__(self):
        return iter(self._all())

    def __len__(self):
        return len(self._all())

    def __hash__(self):
        return hash(self._all())


REASONS = _Reasons()


def missing_read(step, answer, reasons=REASONS):
    """Keep fixed advice for transport failures and refusals designated by the plugin."""
    reason = answer.get("reason") if isinstance(answer, dict) else None
    item = {"step": step, "reason": reason if reason in reasons else "device_cli_error"}
    detail = reason in ("timeout", "transport_error") or (
        reason not in _COMMON and reason in _extensions().DETAIL_REASONS)
    if detail and isinstance(answer.get("error_code"), str):
        item.update(error_code=answer["error_code"], error=answer.get("error"))
    return item


def _lines(text):
    return [line.rstrip() for line in text.replace("\r\n", "\n").split("\n")]


def _utc(moment):
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
