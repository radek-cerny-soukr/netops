"""Immutable keys shared by plugin declarations and their callers."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


def _require_text(field: str, value: str) -> None:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ValueError(f"{field} must be non-empty text without surrounding whitespace")


class Role(StrEnum):
    HELPER = "helper"
    AUDITOR = "auditor"
    ADMIN = "admin"


@dataclass(frozen=True, slots=True)
class RoleKeys:
    """Independent catalogue and profile keys. None leaves the role unavailable."""

    helper: str | None = None
    auditor: str | None = None
    admin: str | None = None

    def __post_init__(self) -> None:
        if self.helper is self.auditor is self.admin is None:
            raise ValueError("at least one role key is required")
        for role in Role:
            key = getattr(self, role.value)
            if key is not None:
                _require_text(role.value, key)


@dataclass(frozen=True, slots=True)
class Operation:
    """A request uses the canonical OS, even when two OSes share a role key."""

    role: Role
    os: str
    name: str

    def __post_init__(self) -> None:
        if not isinstance(self.role, Role):
            raise TypeError("role must be a Role")
        _require_text("os", self.os)
        _require_text("operation", self.name)


@dataclass(frozen=True, slots=True)
class Variant:
    """Exact restrictions on an operation. None leaves that attribute unrestricted."""

    name: str = "default"
    model: str | None = None
    version: str | None = None
    build: str | None = None

    def __post_init__(self) -> None:
        _require_text("variant", self.name)
        for field in ("model", "version", "build"):
            value = getattr(self, field)
            if value is not None:
                _require_text(field, value)
