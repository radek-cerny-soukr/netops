"""Core plugin contract. Declarations retain source order and never load implementations."""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from typing import TYPE_CHECKING, Any, Literal

from .domain import Operation, Role, RoleKeys, Variant, _require_text

if TYPE_CHECKING:
    from .registry import AuditContext, Request


class Family(StrEnum):
    FORTINET = "ft"
    EXTREME = "xt"
    CISCO = "cs"
    ARISTA = "ar"
    JUNIPER = "ju"
    RUCKUS = "ru"
    LINUX = "lx"

    @property
    def adapted(self) -> bool:
        """For these families each role supplies its own bindings at startup.

        A family is native when a plugin of the fixed list declares it, so the
        registry data decides, not this enum. Imported lazily: the registry
        imports this module.
        """
        from .registry import native_families

        return self not in native_families()


class CapabilityKind(StrEnum):
    IDENTITY = "identity"
    DIALOG = "dialog"
    QUERY = "query"
    PARSER = "parser"
    DISCLOSURE = "disclosure"
    RULE = "rule"
    PROFILE = "profile"
    STEP_ADAPTER = "step_adapter"


@dataclass(frozen=True, slots=True)
class PluginResources[DeviceT, SessionT, ServicesT]:
    """Host-owned resources bound to one target for the duration of a call.

    DeviceT and SessionT carry Core's DeviceIdentity and SessionIdentity intact,
    including NO_BUILD. Either identity may be unknown during discovery.
    ServicesT is the operation's host interface for bounded I/O and external
    libraries: an OperationContext with the calling role's services from
    netops_core.host. Pure operations need no services. The host retains cleanup.
    """

    target: str
    device: DeviceT | None = field(default=None, repr=False)
    session: SessionT | None = field(default=None, repr=False)
    services: ServicesT | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        _require_text("target", self.target)


@dataclass(frozen=True, slots=True)
class OperationContext[HostT]:
    """The calling role's services for one plugin call (PluginResources.services).

    HostT is the role's interface from netops_core.host. The role implements it, a
    plugin only calls it and never imports the role. Role and operation must agree.
    """

    operation: Operation
    host: HostT = field(repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.operation, Operation):
            raise TypeError("operation must be an Operation")
        if self.host is None:
            raise ValueError("a host interface is required")

    @property
    def role(self) -> Role:
        return self.operation.role


@dataclass(frozen=True, slots=True, repr=False)
class Slots:
    """Request the slot contract of a bound query."""


@dataclass(frozen=True, slots=True, repr=False)
class ReadDisclosure:
    query: str
    text: str


@dataclass(frozen=True, slots=True, repr=False)
class RuleRequest:
    """The rule engine chooses the argument before dispatch."""

    tree: object
    argument: AuditContext | dict | None = None


@dataclass(frozen=True, slots=True, repr=False)
class AuditDisclosure:
    finding: Mapping[str, object]
    field: str
    value: str


@dataclass(frozen=True, slots=True, repr=False)
class AdminDisclosure:
    document: object


@dataclass(frozen=True, slots=True, repr=False)
class Plan:
    snapshot: bytes
    request: Request
    options: Mapping[str, object] = field(default_factory=dict)


@dataclass(frozen=True, slots=True, repr=False)
class Preview:
    request: Request
    allow_lab: bool = False
    runtime: object = field(default=None, kw_only=True, repr=False, compare=False)


@dataclass(frozen=True, slots=True, repr=False)
class Apply:
    request: Request
    expected_plan_sha256: str | None = None
    allow_lab: bool = False
    runtime: object = field(default=None, kw_only=True, repr=False, compare=False)


@dataclass(frozen=True, slots=True, repr=False)
class Undo:
    """Return a journaled change through the operation that recorded it."""

    change_id: str
    reason: str
    apply: bool = False
    expected_plan_sha256: str | None = None
    endpoint_impact: str | None = None
    issue: bool = False
    allow_lab: bool = False
    runtime: object = field(default=None, kw_only=True, repr=False, compare=False)


def _require_names(field: str, names: tuple[str, ...]) -> None:
    if not isinstance(names, tuple):
        raise TypeError(f"{field} must be a tuple")
    for name in names:
        _require_text(field, name)


@dataclass(frozen=True, slots=True)
class Capability[ResourcesT: PluginResources, RequestT, ResultT]:
    """One operation variant. An adapter may declare it before its role binds a handler."""

    role: Role
    kind: CapabilityKind
    operation: str
    variant: Variant = Variant()
    slots: tuple[str, ...] = ()
    handler: Callable[[ResourcesT, RequestT], ResultT] | None = field(default=None, repr=False)
    requires_host: bool = field(default=False, kw_only=True)

    def __post_init__(self) -> None:
        if not isinstance(self.role, Role):
            raise TypeError("role must be a Role")
        if not isinstance(self.kind, CapabilityKind):
            raise TypeError("kind must be a CapabilityKind")
        _require_text("operation", self.operation)
        if not isinstance(self.variant, Variant):
            raise TypeError("variant must be a Variant")
        _require_names("slots", self.slots)
        if self.handler is not None and not callable(self.handler):
            raise TypeError("handler must be callable")


@dataclass(frozen=True, slots=True)
class OperatingSystem:
    """Inventory aliases are separate from role keys. Managed targets identify their controller OS."""

    name: str
    role_keys: RoleKeys
    capabilities: tuple[Capability, ...]
    aliases: tuple[str, ...] = ()
    controller_os: str | None = None

    def __post_init__(self) -> None:
        _require_text("os", self.name)
        _require_names("aliases", self.aliases)
        if self.controller_os is not None:
            _require_text("controller_os", self.controller_os)
        if not isinstance(self.role_keys, RoleKeys):
            raise TypeError("role_keys must be RoleKeys")
        if not isinstance(self.capabilities, tuple) or not self.capabilities:
            raise ValueError("a non-empty tuple of capabilities is required")
        for capability in self.capabilities:
            if not isinstance(capability, Capability):
                raise TypeError("expected a Capability")
            if getattr(self.role_keys, capability.role.value) is None:
                raise ValueError("capability requires an explicit key for its role")


@dataclass(frozen=True, slots=True)
class TestedIdentity:
    """Exact build evidence. A missing function denotes connection evidence."""

    os: str
    build: str
    model: str | None = None
    function: str | None = None

    def __post_init__(self) -> None:
        _require_text("os", self.os)
        _require_text("build", self.build)
        if self.model is not None:
            _require_text("model", self.model)
        if self.function is not None:
            _require_text("function", self.function)


@dataclass(frozen=True, slots=True)
class PluginV1:
    """One family with a separate declaration for each canonical OS."""

    id: Family
    version: str
    vendor: str
    systems: tuple[OperatingSystem, ...]
    api: Literal[1] = 1
    identities: tuple[TestedIdentity, ...] = ()

    def __post_init__(self) -> None:
        if type(self.api) is not int or self.api != 1:
            raise ValueError("PluginV1 requires API version 1")
        if not isinstance(self.id, Family):
            raise TypeError("id must be a Family")
        _require_text("version", self.version)
        _require_text("vendor", self.vendor)
        if not isinstance(self.systems, tuple) or not self.systems:
            raise ValueError("a non-empty tuple of operating systems is required")
        for system in self.systems:
            if not isinstance(system, OperatingSystem):
                raise TypeError("expected an OperatingSystem")
            if not self.id.adapted and any(cap.handler is None for cap in system.capabilities):
                raise ValueError("native capabilities require a handler")
        if not isinstance(self.identities, tuple):
            raise TypeError("identities must be a tuple")
        for identity in self.identities:
            if not isinstance(identity, TestedIdentity):
                raise TypeError("expected a TestedIdentity")
            if not any(system.name == identity.os for system in self.systems):
                raise ValueError("identity requires a declared OS")


class OperationError(LookupError):
    """Report only the requested key, keeping arguments and resources out of errors."""

    def __init__(self, operation: Operation):
        self.operation = operation
        super().__init__(operation)


class MissingOperation(OperationError):
    """No matching operation was supplied."""


class AmbiguousOperation(OperationError):
    """Multiple matching operations were supplied."""


def require_one[C: Capability](operation: Operation, matches: tuple[C, ...]) -> C:
    """Check cardinality after selection by the caller, without invoking any handler."""
    if not matches:
        raise MissingOperation(operation)
    if len(matches) != 1:
        raise AmbiguousOperation(operation)
    return matches[0]


# Typed errors of plugin code. A plugin raises and catches only these; a role
# service called through netops_core.host raises them (or subclasses) too. The role
# converts each at its boundary into its own error with the same text, codes and
# details, so refusals, reason codes and messages stay unchanged.

class PluginError(Exception):
    """Base of the errors that cross the plugin boundary."""


class SharedCode(str):
    """A reason code of the shared vocabulary, for a refusal whose check has no code of its own.

    It equals and serializes as its text. The type travels with the code when an error is raised again or converted
    between a plugin and Admin, so a caller can still replace such a refusal by its own (without_own_code)."""

    __slots__ = ()


# The shared vocabulary, sorted by what the operator does next (docs/admin-configuration.md has a row for each).
# A plugin imports the names from here, Admin from netops_admin.errors. Use the name, never the literal text: some of
# these codes are also the own code of a check, and only the name marks the shared use.
UNSPECIFIED = SharedCode("unspecified_refusal")
VALUE_INVALID = SharedCode("value_invalid")
ATTRIBUTE_UNSUPPORTED = SharedCode("attribute_unsupported")
OBJECT_MISSING = SharedCode("object_missing")
OBJECT_EXISTS = SharedCode("object_exists")
OBJECT_IN_USE = SharedCode("object_in_use")
OBJECT_PROTECTED = SharedCode("port_protected")
OUTSIDE_PROFILE = SharedCode("configuration_outside_profile")
ACTION_UNSUPPORTED = SharedCode("action_unsupported")
PRECONDITION_FAILED = SharedCode("precondition_failed")
ANSWER_UNREADABLE = SharedCode("device_answer_unreadable")
DEVICE_STATE_CHANGED = SharedCode("device_state_changed")
STATE_UNREADABLE = SharedCode("state_unreadable")
OPERATION_RUNNING = SharedCode("operation_running")
OPERATION_UNFINISHED = SharedCode("operation_unfinished")
ADMIN_CONFIGURATION_INVALID = SharedCode("admin_configuration_invalid")
SHARED_CODES = (
    VALUE_INVALID, ATTRIBUTE_UNSUPPORTED, OBJECT_MISSING, OBJECT_EXISTS, OBJECT_IN_USE, OBJECT_PROTECTED,
    OUTSIDE_PROFILE, ACTION_UNSUPPORTED, PRECONDITION_FAILED, ANSWER_UNREADABLE, DEVICE_STATE_CHANGED,
    STATE_UNREADABLE, OPERATION_RUNNING, OPERATION_UNFINISHED, ADMIN_CONFIGURATION_INVALID,
)


def is_shared_code(code: object) -> bool:
    """The code names no check of its own: a use of the shared vocabulary, or unspecified_refusal in any form."""
    return isinstance(code, SharedCode) or code == UNSPECIFIED


def without_own_code(error: Any) -> bool:
    """The refusal carries only shared codes, so a caller may replace it by a more specific one."""
    return bool(error.reason_codes) and all(is_shared_code(code) for code in error.reason_codes)


class Rejected(PluginError):
    """An Admin refusal: reasons are the public text, reason codes the stable keys."""

    default_code = UNSPECIFIED

    def __init__(self, reasons: Iterable[object], *, reason_codes: Iterable[str] | None = None,
                 reason_details: Iterable[Any] | None = None):
        self.reason_codes = list(reason_codes) if reason_codes is not None else [self.default_code]
        self.reason_details = list(reason_details or [])
        self.reasons = [str(reason) for reason in reasons]
        super().__init__("; ".join(self.reasons))


class StateUnreadable(Rejected):
    """Stored or observed state that cannot be read safely."""

    default_code = "state_unreadable"


SNAPSHOT_INCOMPLETE = "snapshot incomplete"
SNAPSHOT_SCOPE_UNSUPPORTED = "snapshot scope unsupported"
SNAPSHOT_UNREADABLE = "snapshot unreadable"
SNAPSHOT_FIRMWARE_MISMATCH = "snapshot firmware mismatch"
SNAPSHOT_CATEGORIES = (SNAPSHOT_INCOMPLETE, SNAPSHOT_SCOPE_UNSUPPORTED, SNAPSHOT_UNREADABLE, SNAPSHOT_FIRMWARE_MISMATCH)
# The shared code of a snapshot refusal whose class or check names no code of its own.
SNAPSHOT_CODES = {
    SNAPSHOT_INCOMPLETE: ANSWER_UNREADABLE,
    SNAPSHOT_SCOPE_UNSUPPORTED: OUTSIDE_PROFILE,
    SNAPSHOT_UNREADABLE: ANSWER_UNREADABLE,
    SNAPSHOT_FIRMWARE_MISMATCH: ADMIN_CONFIGURATION_INVALID,
}


class SnapshotRejected(Rejected):
    """A configuration snapshot refused for one of SNAPSHOT_CATEGORIES."""

    def __init__(self, reasons: Iterable[object], category: str):
        if category not in SNAPSHOT_CATEGORIES:
            raise ValueError("unknown snapshot category")
        super().__init__(reasons)
        if without_own_code(self):
            self.reason_codes = [SNAPSHOT_CODES[category]]
        self.category = category


class Refused(Rejected):
    """A gate refusal that keeps the refused plan for the reply (without plan_sha256)."""

    def __init__(self, reasons: Iterable[object], *, plan: object, reason_codes: Iterable[str] | None = None,
                 reason_details: Iterable[Any] | None = None):
        super().__init__(reasons, reason_codes=reason_codes, reason_details=reason_details)
        self.plan = plan


class AccessError(PluginError):
    """Device access failed; accepted_lines counts the lines the device already accepted."""

    def __init__(self, message: str, accepted_lines: int = 0):
        super().__init__(message)
        self.accepted_lines = accepted_lines


class AuditSessionLost(AccessError):
    """The operation's write session is gone: no audit read and no new login.

    failure names the fixed class of the read that closed it, or "session-lost". The
    text is the role's fixed text, so the error crosses the boundary in both directions
    with the same text and failure class.
    """

    def __init__(self, failure: str = "session-lost"):
        super().__init__("the write session of the operation is lost; the FortiADC audit export was not read")
        self.failure = failure


class NotSent(PluginError):
    """The adapter proved that no command could have reached the device."""


class Unparsed(PluginError, ValueError):
    """Device output that a Helper read cannot interpret."""


class UnsupportedPlatform(PluginError, ValueError):
    """A Helper read reached a product or OS that the read does not support."""


class PolicyScopeError(PluginError, ValueError):
    """A requested capability is outside the target policy."""

    error_code = "policy_scope"


class UnsupportedConfigurationFirmware(PluginError, ValueError):
    """A configuration read for a product or firmware without a configuration profile.

    detected is one numeric (version, build) record and supported lists at most 16
    known records; both are empty or both are present.
    """

    def __init__(self, message: str, *, detected: tuple = (), supported: tuple = ()):
        def record(value: object) -> bool:
            return (type(value) is tuple and len(value) == 2
                    and all(type(part) is str and len(part) <= 32 for part in value)
                    and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value[0]) is not None
                    and re.fullmatch(r"[0-9]{4,6}", value[1]) is not None)

        if (type(detected) is not tuple or type(supported) is not tuple or len(supported) > 16
                or bool(detected) != bool(supported)
                or (detected and (not record(detected) or not all(record(item) for item in supported)))):
            raise ValueError("invalid configuration firmware details")
        self.detected, self.supported = detected, supported
        super().__init__(message)


class UndatedEvent(PluginError, ValueError):
    """An event record without a UTC offset or epoch, whose instant would be a guess."""


class CollectError(PluginError):
    """An Auditor collection failed; events keep the channel events recorded so far."""

    def __init__(self, message: str, event: object = None, events: Iterable[object] | None = None):
        super().__init__(message)
        self.event = event
        self.events = tuple(events) if events is not None else (() if event is None else (event,))


class CheckError(PluginError):
    """An Auditor rule cannot be evaluated on the supplied data."""
