"""Disclosure mode of one Helper call (security mode ``disclosure``).

The mode is decided by Core (``netops_core.security_modes``); the Helper process cannot read the private file of
the gateway. The gateway passes the validated document, the client header and the stricter tool parameter with
every Helper call (``security_modes`` of the worker message); the Helper resolves the mode of the target with the
Core function ``resolve``. Without that input the default (strict) mode applies.
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field

from netops_core import security_modes

AXIS = "disclosure"
STRICT, STANDARD = security_modes.AXES[AXIS]
_MISSING = "the security modes were not passed to the Helper; the default mode applies"


@dataclass(frozen=True)
class Input:
    """The security modes input of one Helper call: the validated document of security-modes.json (None when
    missing or unusable), the problem of an unusable file and the client header values (a stricter tool parameter
    is passed as the header value of its axis)."""
    document: dict | None = None
    error: str | None = None
    header: dict = field(default_factory=dict)

    def config(self):
        return security_modes.Config(self.document, None, self.error,
                                     self.document is not None or self.error is not None)


DEFAULT = Input(error=_MISSING)
_CURRENT: ContextVar[Input | None] = ContextVar("netops_helper_security_modes", default=None)


def parse(value) -> Input:
    """The input of a worker message; a missing or unusable value is the default input."""
    if value is None:
        return DEFAULT
    try:
        if not isinstance(value, dict) or set(value) - {"document", "error", "header"}:
            raise security_modes.ConfigError("the security modes input is malformed")
        document = value.get("document")
        if document is not None:
            document = security_modes.validate(document)
        error = value.get("error")
        if error is not None and not isinstance(error, str):
            raise security_modes.ConfigError("the security modes input is malformed")
        header = value.get("header") or {}
        if (not isinstance(header, dict) or set(header) - set(security_modes.AXES)
                or any(header.get(axis) not in (None, values[0]) for axis, values in security_modes.AXES.items())):
            raise security_modes.ConfigError("the security modes header is malformed")
        return Input(document, error[:512] if error else None, dict(header))
    except security_modes.ConfigError as problem:
        return Input(error=str(problem))


def current() -> Input:
    value = _CURRENT.get()
    return DEFAULT if value is None else value


@contextmanager
def use(value: Input):
    """Run one Helper call with this input."""
    token = _CURRENT.set(value)
    try:
        yield value
    finally:
        _CURRENT.reset(token)


def mode(target: str | None = None) -> str:
    """Effective disclosure mode for the target (strict or standard)."""
    value = current()
    return security_modes.resolve(value.config(), target if isinstance(target, str) else None, value.header)[AXIS]
