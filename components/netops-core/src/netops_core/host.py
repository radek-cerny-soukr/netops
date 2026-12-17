"""Host services that a plugin receives from the calling role, never by importing the role.

Each role implements its interface (HelperHost, AuditorHost or AdminHost) and passes it
in the operation context: ``PluginResources.services`` is an ``api.OperationContext``
whose ``host`` is that interface. A group mirrors one role module, and a member keeps
the role's name without a leading underscore, so a plugin calls ``host.execute.step``
where the 1.0.23 code called ``execute._step``. Two members are renamed because the
role module has a public name without the underscore: ``execute.preview_plan`` for
``execute._preview`` and ``execute.device_lock`` for ``execute._target_lock``. The
role binds its own state, texts and decisions. A plugin only calls and never decides
for the role.

The interfaces cover only dependencies without a Core contract. Shared types and
functions come from Core modules (for example ``profile_request``, ``profiles``,
``formats``, ``domain_schema`` and ``read.query``), and plugin errors from ``api``.
Bound members such as ``request.parse_request`` are the Core function with the role's
own inputs, returning Core types, so no second contract exists. A member marked
temporary exists until a later point moves that Fortinet branch into the plugin.

Data members are read-only. Classes are offered for construction and isinstance.

A host stores each group as a plain attribute (an instance ``__dict__`` entry, a class
attribute or a module global). Properties, ``__slots__`` and ``__getattr__`` are not
supported for groups. operation_context reads groups and members statically and never
runs a getter: a member must be defined on the group or its class, and a property member
counts as present without being run.
"""

from __future__ import annotations

import functools
import inspect
import re
from contextlib import contextmanager
from collections.abc import Callable, Iterable, Mapping
from collections.abc import Set as AbstractSet
from types import ModuleType, SimpleNamespace
from typing import TYPE_CHECKING, Any, Protocol, get_protocol_members, get_type_hints, runtime_checkable

from .api import OperationContext, PluginError, Rejected
from .domain import Operation, Role

if TYPE_CHECKING:
    from .profile_request import ProfileBatch, Request
    from .profiles import Attribute, Profile


# Helper (H) ---------------------------------------------------------------------------

@runtime_checkable
class HelperTriageHealth(Protocol):
    """H/triage_health: shared triage reads, scope and firmware fields."""

    REASONS: AbstractSet[str]

    def autoupdate_versions(self, text): ...
    def firmware_fields(self, support): ...
    def firmware_support(self, ident, tested, function): ...
    def ha_status(self, text): ...
    def hardware_sensors(self, text, start, end): ...
    def identity(self, text): ...  # temporary: m-kontroly moves the FortiOS identity into the plugin
    def in_vdom(self, found, answer): ...
    def lines(self, text): ...
    def missing_read(self, step, answer, reasons=...): ...
    def performance(self, text): ...
    def physical_interfaces(self, text, *, identity=None): ...
    def sdwan_health(self, text): ...
    def utc(self, moment): ...
    def vdom_fields(self, found): ...
    def vdom_scope(self, text): ...


@runtime_checkable
class HelperTriageRouting(Protocol):
    """H/triage_routing: route lookups shared by flow and routing triage."""

    INTERFACE_NAME: re.Pattern[str]

    def arp_table(self, text): ...
    def cisco_interface_line(self, runbook, query, text, interface): ...
    def cisco_route(self, runbook, address, vrf=None): ...
    def nxos_path_route(self, text, address): ...
    def policy_routes(self, text, address, *, include_tuple_criteria=False): ...
    def route_lookup(self, text): ...
    def vdom_mode(self, text): ...


@runtime_checkable
class HelperTables(Protocol):
    """H/tables: the table registry, record shape and line scanners."""

    BINDINGS: Mapping[str, Mapping[str, str]]
    FIELDS: Mapping[str, tuple[str, ...]]
    MAC: str
    OSPF_ROLES: AbstractSet[str]
    OSPF_STATE_CELL: str

    def bgp_peers(self, text, style): ...
    def capabilities(self, value): ...
    def fortinet(self, table, text): ...  # temporary: m-htables4 moves it into the plugin
    def ios_acl_rows(self, text): ...
    def lines(self, text, parse_line, headings=()): ...
    def parse(self, profile, table, query, text, *, rc=0, status=None, filters=None, command=None,
              refused=False, identity=None): ...
    def port(self, value): ...
    def private_query_definition(self, profile, name): ...  # the host registries; the plugin only qualifies FortiLink
    def record(self, table, **values): ...
    def register_private_table(self, profile, table, query, *, parser, evidence, fields=None): ...  # mutates them
    def request(self, profile, table, vlan_id=None, mac=None, ip=None, device_types=None, interface=None,
                managed_switch=None, vr=None, vrf=None, address_family=None, *, enabled_queries=None): ...
    def scan(self, text, handle, *, record_lines=None): ...


@runtime_checkable
class HelperReadPolicy(Protocol):
    """H/read_policy: slot and inventory validation of Helper reads."""

    def canonical_prefix(self, value, version=None): ...
    def enrolled_lookup(self, value, version, inventory): ...
    def validate_inventory_item(self, category, value) -> str: ...
    def validate_slot(self, value, kind, *, lookup_only=False) -> str: ...


@runtime_checkable
class HelperInventory(Protocol):
    """H/inventory: REST and TLS fields of the Helper inventory."""

    def checked_rest_port(self, value) -> int: ...
    def checked_tls_ca(self, where, value): ...
    def unique_object(self, pairs) -> dict: ...


@runtime_checkable
class HelperConfiguration(Protocol):
    """H/configuration: configuration reads and the configuration redaction stream.

    The Admin host offers the same group for the redaction of its snapshots.
    """

    CLI_LINE_END: re.Pattern[str]
    HEADER_NAME_CHARS: str
    HEADER_NAME_FIELDS: AbstractSet[str]
    HEADER_VALUE_FIELDS: AbstractSet[str]
    HTTP_AUTH_SCHEME: re.Pattern[str]
    HTTP_SCHEME_HEADERS: tuple[str, ...]
    MARKER_TEXT: re.Pattern[str]
    PRIVATE_PEM: re.Pattern[str]
    SNMP_COMMUNITY_PATHS: AbstractSet[tuple[str, ...]]
    FullConfigPolicy: type[Any]
    StreamRedactor: type[Any]

    ConfigurationRedactionError: type[ValueError]
    HistoryRedactionChanged: type[Exception]

    def response_content(self, content, secrets, *, profile=None): ...
    def filter_digest(self, snapshot_id, contains, context, view=None): ...
    def filtered_snapshot(self, lookup, identity, contains, context, offset, secrets=()): ...
    def content_digest(self, text): ...
    def payload(self, text, offset=0, limit=48000): ...
    def fortiadc_history_enabled(self, auth): ...
    def page_arguments(self, offset, limit): ...
    def capture(self, limits=None, *, target=None): ...
    def scope(self, auth, platform="fortios"): ...
    def get_full_snapshot(self, auth, identity, section, *, platform, include_defaults): ...
    def snapshot_redaction_current(self, snapshot, response_secrets): ...
    def snapshot_metadata(self, snapshot): ...
    def bounded_consumer(self, consumer): ...
    def store(self, auth, text, hidden, count, section, firmware, *, platform="fortios", profile=...,
              include_defaults=False, metadata=None, response_secrets=None): ...
    def retain_backup(self, auth, identity, section, *, platform): ...
    def retain_history(self, auth, identity, section, *, platform="fortios", origin="read"): ...
    def discard_snapshot(self, identity): ...

    # H/engine supplies transport bindings for configuration reads.
    def read_from_device(self, auth, platform, command, *, stdout_consumer=None, prompt=False): ...
    def cli_refused(self, platform, output, *, command=None) -> bool: ...
    def transport_cause(self, exc): ...
    def transport_failure(self, code, auth): ...

    def credential_attribute(self, field, values): ...
    def credential_header(self, name): ...
    def mask_credential_headers(self, lines, mask, *, folded=False): ...
    def read_command(self, section, include_all=False): ...


@runtime_checkable
class HelperSanitize(Protocol):
    """H/sanitize: response redaction and log value masking."""

    LOG_CLI_VALUE: str
    LOG_QUOTED: str
    LOG_VALUE: str

    def mask_log_values(self, text, *patterns) -> str: ...
    def redact(self, text, secrets=(), limit=None, cut_bytes=None) -> str: ...


@runtime_checkable
class HelperWifiParse(Protocol):
    """H/wifi_parse: wireless records shared by SSH and REST."""

    def event_record(self, fields, index) -> dict: ...
    def parse_wtp_status(self, text): ...


@runtime_checkable
class HelperWifiCommon(Protocol):
    """H/wifi_common."""

    def phy_band(self, mode): ...


@runtime_checkable
class HelperNormalization(Protocol):
    """H/normalization."""

    def normalize_port(self, value) -> dict: ...


@runtime_checkable
class HelperPortVlan(Protocol):
    """H/port_vlan: the port VLAN record."""

    def combine(self, result, other): ...
    def row(self, name, mode="unknown", access=None, native=None, tagged=None, status=None): ...


@runtime_checkable
class HelperPortErrors(Protocol):
    """H/port_errors."""

    FIELDS: tuple[str, ...]


@runtime_checkable
class HelperOverview(Protocol):
    """H/overview/model: limits of the network overview."""

    MAX_DETAILS: int


@runtime_checkable
class HelperHost(Protocol):
    """Helper services for the plugin's read and disclosure layers."""

    configuration: HelperConfiguration
    inventory: HelperInventory
    normalization: HelperNormalization
    overview: HelperOverview
    port_errors: HelperPortErrors
    port_vlan: HelperPortVlan
    read_policy: HelperReadPolicy
    sanitize: HelperSanitize
    tables: HelperTables
    triage_health: HelperTriageHealth
    triage_routing: HelperTriageRouting
    wifi_common: HelperWifiCommon
    wifi_parse: HelperWifiParse


# Auditor (U) --------------------------------------------------------------------------

@runtime_checkable
class AuditorCollect(Protocol):
    """U/collect: snapshots, channel events and SSH collection bookkeeping."""

    ANSI: re.Pattern[str]
    CHANNEL_SSH: str
    EMPTY_SHA256: str
    OUTCOME_FAILED: str
    OUTCOME_OK: str
    PAGER: re.Pattern[str]
    SSH_IDLE_TIMEOUT_SECONDS: float
    ChannelEvent: type[Any]
    Snapshot: type[Any]

    def finished(self, device, request, started_at, clock, digest, size, outcome, channel=...): ...
    def moment(self, clock) -> str: ...
    def ssh_failure(self, error): ...
    def ssh_source(self, login, address, port) -> str: ...


@runtime_checkable
class AuditorPlatforms(Protocol):
    """U/platforms."""

    SnapshotMetadata: type[Any]


@runtime_checkable
class AuditorHost(Protocol):
    """Auditor services for the plugin's audit layer."""

    collect: AuditorCollect
    platforms: AuditorPlatforms


# Admin (A) ----------------------------------------------------------------------------

@runtime_checkable
class AdminErrors(Protocol):
    """A/errors: refusals whose text and condition belong to Admin (they return api.Rejected)."""

    def redaction_changed(self): ...
    def require_current_plan(self, plan): ...


@runtime_checkable
class AdminExecution(Protocol):
    """A/execute: the operation record, its steps, budgets, previews and locks."""

    ANY_STATE: object
    EXPIRY_WAIT_LIMIT_SECONDS: float
    PLAN_CHANGED: str
    Deadline: type[Any]

    def apply_counted(self, runtime, device_name, request, expected_before=..., undo=False, expected_plan=None,
                      action=None, undo_plan=None, ticket=None, changeset_owner=None, *,
                      allow_lab=False) -> dict: ...
    def audit_start(self, runtime, record, **fields): ...
    def budgets(self, runtime, device, changes=1, *, records=None, own_changes=None) -> None: ...
    def check_accounts(self, runtime, adapter, access, device, text, *, preview=False, enrolling=False): ...
    def check_submission_owner(self, runtime, request_id): ...
    def count_rejection(self, runtime) -> None: ...
    def expected_plan(self, request, expected_plan_sha256): ...
    def finish(self, runtime, record, result, reason=None, differences=None, reason_code=None, *,
               verified_clear_config=False, reason_codes=None, reason_details=None, block=False,
               verified_measurement=False): ...
    def fire_at(self, record): ...
    def issue_preview(self, runtime, device_name, kind, subject, sha256) -> None: ...
    def persist(self, runtime, adapter, access, record) -> bool: ...
    # execute._preview, renamed because the public execute.preview is another function
    def preview_plan(self, runtime, device_name, request, expected_before=..., undo=False, action=None,
                     undo_plan=None, ticket=None, plan_out=None, *, changeset=False, allow_lab=False): ...
    def redeem_preview(self, runtime, device_name, kind, subject, sha256, code, *, minimum_age=0) -> float: ...
    def settle_after_expiry(self, runtime, access, record, plan, reason, due, *, persist_failure="not persisted",
                            failure=None): ...
    def spec(self, record, *, compensation=False): ...
    def step(self, runtime, record, name, detail=None): ...
    # execute._target_lock, renamed because execute.target_lock is the Core lock itself
    def device_lock(self, device): ...
    def write_preflight(self, runtime, device, changes=1, *, ios_enrolling=False): ...


@runtime_checkable
class AdminAccess(Protocol):
    """A/access: device and schema access of the operation's accounts."""

    DeviceAccess: type[Any]
    SchemaAccess: type[Any]

    def fortiadc_audit_rejected(self, failure: str) -> Rejected: ...
    def fortios_version_record(self, status): ...
    def operation(self, access): ...


@runtime_checkable
class AdminAccounts(Protocol):
    """A/admin_accounts: observed administrator accounts against the enrolled baseline."""

    def check_baseline(self, runtime, device, observed, *, preview=False, reconcile=True): ...
    def match(self, record, observed, *, side=None): ...
    def observe(self, runtime, adapter, access, device, text): ...


@runtime_checkable
class AdminEnrollment(Protocol):
    """A/enrollment."""

    def require(self, runtime, device, accounts, firmware, *, migrate=False, oneshot_proof=None): ...
    def verify_oneshot(self, runtime, device, access, text, accounts, firmware): ...


@runtime_checkable
class AdminEngine(Protocol):
    """A/engine: plan checks and verification of an observed state."""

    def check_view(self, plan, state): ...
    def observed_state(self, plan, attributes): ...
    def verify(self, plan, snapshot_raw, expect="after", *, offline=False, trusthost_key=None) -> dict: ...


@runtime_checkable
class AdminGate(Protocol):
    """A/gate: the firmware gate of operator pipelines with their own plan."""

    ALLOWED: str
    CHANGE: str
    MAINTENANCE: str

    def decide(self, op_kind, firmware_support, *, platform, device, preview): ...
    def evaluate(self, op_kind, firmware_support, *, platform, device, operation=None) -> dict: ...
    def plan_field(self, decision) -> dict: ...
    def refusal(self, decision, op_kind=None): ...
    def refused_reply(self, exc, **fields) -> dict: ...
    def restore_kind(self, backup_build, device_build): ...
    def valid_plan_field(self, value) -> bool: ...


@runtime_checkable
class AdminPortGuard(Protocol):
    """A/port_guard: protection of the management path and of connected ports."""

    ELSEWHERE: str
    LLDP: str
    THIS_PORT: str
    Facts: type[Any]
    ManagementPath: type[Any]
    PortState: type[Any]

    def capabilities(self, value, style="words"): ...
    def classify(self, neighbor): ...
    def decide(self, facts): ...
    def enforced(self, plan): ...
    def from_identity(self, row): ...
    def management_needed(self, identities, count, *, tagged=None): ...
    def observe_management(self, result, detail=None): ...
    def observe_neighbors(self, plan, count, identities, *, tagged=None): ...
    def observe_port(self, **state): ...
    def observe_port_unreadable(self, fact, detail): ...
    def refusal(self, port, action, decision): ...


@runtime_checkable
class AdminProfiles(Protocol):
    """A/profiles: the Admin profile catalogue, with Core functions bound to Admin's inputs."""

    def find_profile(self, platform: str, table: str, firmware: str) -> Profile: ...
    def firmware_support(self, profile: Profile, firmware, *, unmeasured_operation=False, model=None,
                         operation=None) -> dict: ...
    def load_profiles(self) -> dict: ...
    def secret_value_valid(self, attribute: Attribute, value) -> bool: ...


@runtime_checkable
class AdminRequests(Protocol):
    """A/request: profile_request.parse_request bound to Admin's decoder, operations and refusal."""

    def group_members_text(self, values: Iterable[str]) -> str: ...
    def list_items(self, attribute: Attribute, value: str, platform: str) -> list: ...
    def parse_request(self, raw: bytes) -> Request | ProfileBatch: ...


@runtime_checkable
class AdminState(Protocol):
    """A/state."""

    REQUEST_NAME: re.Pattern[str]


@runtime_checkable
class AdminAuditGate(Protocol):
    """A/audit_gate. Preserve Incomplete and its summary before converting other refusals."""

    NOT_EVALUATED: str
    AUDIT_UNREADABLE: str
    Incomplete: type[Exception]

    def plan_tables(self, plan): ...
    def evaluate(self, platform, text, policy, table, before=None, context=None): ...
    def new_blocking(self, platform: str, before, after_text: str, device: str, policy=None, own=None,
                     tolerated=None, *, context=None) -> list: ...
    def rule_count(self, platform: str) -> int: ...
    def finding_count(self, before) -> int: ...
    def unevaluated_note(self, before) -> str: ...


@runtime_checkable
class AdminHost(Protocol):
    """Admin services for the plugin's plan and adapter layers."""

    access: AdminAccess
    admin_accounts: AdminAccounts
    audit_gate: AdminAuditGate
    configuration: HelperConfiguration
    engine: AdminEngine
    enrollment: AdminEnrollment
    errors: AdminErrors
    execute: AdminExecution
    gate: AdminGate
    port_guard: AdminPortGuard
    profiles: AdminProfiles
    request: AdminRequests
    state: AdminState


HOSTS: Mapping[Role, type] = {Role.HELPER: HelperHost, Role.AUDITOR: AuditorHost, Role.ADMIN: AdminHost}


def operation_context[HostT](operation: Operation, host: HostT) -> OperationContext[HostT]:
    """The context of one plugin call, once the role's host offers every group and member.

    The check is structural: names only, read with inspect.getattr_static, so no method,
    property or __getattr__ runs (runtime protocols check members statically as well).
    A missing member fails at the boundary instead of inside a plugin step.
    """
    if not isinstance(operation, Operation):
        raise TypeError("operation must be an Operation")
    interface = HOSTS[operation.role]
    missing = [name for name, group in get_type_hints(interface).items()
               if not isinstance(inspect.getattr_static(host, name, None), group)]
    if missing or not isinstance(host, interface):
        raise TypeError("incomplete %s host: %s" % (operation.role.value, ", ".join(sorted(missing))))
    return OperationContext(operation, host)


_ABSENT = object()


def bind_group(protocol: type, module: ModuleType, *, renamed: Mapping[str, str] | None = None,
               sources: Mapping[str, ModuleType] | None = None,
               wrap: Callable[[Callable[..., Any]], Callable[..., Any]] | None = None) -> SimpleNamespace:
    """One group of a role's host, bound directly to the role module behind it.

    Each member of the protocol is the module attribute of the same name, else the name with a leading
    underscore; renamed gives another source name (execute.preview_plan is execute._preview). sources names
    another role module for single members (the Helper's configuration reads come from H/engine). The value is
    read once, when the role assembles its host. wrap, if given, wraps each function member, for example to
    convert the role's errors into api errors. A member the module does not offer stays absent, so
    operation_context names the incomplete group instead of a plugin step failing later.
    """
    members = {}
    for member in sorted(get_protocol_members(protocol)):
        owner = (sources or {}).get(member, module)
        name = (renamed or {}).get(member, member)
        for candidate in (name, "_" + member):
            value = getattr(owner, candidate, _ABSENT)
            if value is not _ABSENT:
                if wrap is not None and inspect.isfunction(value):
                    value = wrap(value)
                members[member] = value
                break
    return SimpleNamespace(**members)


def missing_members(interface: type, host: object) -> list[str]:
    """The group.member names of the interface that the host does not offer, read statically like operation_context."""
    missing = []
    for name, protocol in get_type_hints(interface).items():
        group = inspect.getattr_static(host, name, _ABSENT)
        missing.extend(f"{name}.{member}" for member in sorted(get_protocol_members(protocol))
                       if group is _ABSENT or inspect.getattr_static(group, member, _ABSENT) is _ABSENT)
    return missing


@contextmanager
def converting_errors(convert: Callable[[PluginError], BaseException | None]):
    """Plugin errors leaving the block become the role's errors: convert gives the role error for a plugin error, or
    None to let it pass unchanged. The role error keeps the plugin error as its cause."""
    try:
        yield
    except PluginError as error:
        converted = convert(error)
        if converted is None or converted is error:
            raise
        raise converted from error


class ConvertingObject:
    """An object returned by a plugin capability (an adapter, a rule engine), seen by the role.

    Every function reached through it (its methods, bound functions) converts the plugin errors of its calls with
    converting_errors; any other attribute is the plugin's own. The conversion is one level: what a call returns
    is not wrapped again."""

    __slots__ = ("_target", "_convert")

    def __init__(self, target: object, convert: Callable[[PluginError], BaseException | None]) -> None:
        object.__setattr__(self, "_target", target)
        object.__setattr__(self, "_convert", convert)

    def __getattr__(self, name: str) -> Any:
        value = getattr(self._target, name)
        if isinstance(value, type) or not callable(value):
            return value
        convert = self._convert

        @functools.wraps(value)
        def call(*args, **kwargs):
            with converting_errors(convert):
                return value(*args, **kwargs)
        return call

    def __repr__(self) -> str:
        return "<%s of %r>" % (type(self).__name__, self._target)
