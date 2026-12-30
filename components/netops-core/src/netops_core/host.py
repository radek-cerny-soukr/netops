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
own inputs, returning Core types, so no second contract exists.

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
from contextlib import AbstractContextManager, contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass, replace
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

    def autoupdate_versions(self, text): ...
    def firmware_fields(self, support): ...
    def firmware_support(self, ident, tested, function): ...
    def ha_status(self, text): ...
    def hardware_sensors(self, text, start, end): ...
    def identity(self, text): ...
    def missing_read(self, step, answer, reasons=...): ...
    def performance(self, text): ...
    def physical_interfaces(self, text, *, identity=None): ...
    def sdwan_health(self, text): ...
    def utc(self, moment): ...
    def vdom_scope(self, text): ...


@runtime_checkable
class HelperTriageRouting(Protocol):
    """H/triage_routing: route lookups shared by flow and routing triage."""

    def arp_table(self, text): ...
    def policy_routes(self, text, address, *, include_tuple_criteria=False): ...
    def route_lookup(self, text): ...
    def vdom_mode(self, text): ...


@runtime_checkable
class HelperTriageWifi(Protocol):
    """H/triage_wifi: the rules of the wireless triage that every wireless system shares."""

    LOCATE_NOT_CORRELATED: str

    def full_page(self, result, history_limit=100, history_offset=0): ...
    def source(self, query, answer, moment): ...
    def valid_ip(self, value) -> bool: ...
    def valid_mac(self, value) -> bool: ...
    def validate_history(self, history_limit=100, history_offset=0): ...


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
    def fortinet(self, table, text): ...  # the rows of the plugin over the scanners of the role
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
    DYNAMIC_PSK_STATE: re.Pattern[str]

    def mask_log_values(self, text, *patterns) -> str: ...
    def redact_device_log(self, output, secrets=(), *, platform="") -> str: ...
    def redact_log_secrets(self, output, secrets=()) -> str: ...
    def redact(self, text, secrets=(), limit=None, cut_bytes=None) -> str: ...


@runtime_checkable
class HelperWifiParse(Protocol):
    """H/wifi_parse: wireless records shared by SSH and REST."""

    def parse_wtp_status(self, text): ...


@runtime_checkable
class HelperWifiCommon(Protocol):
    """H/wifi_common."""

    def phy_band(self, mode): ...


@runtime_checkable
class HelperNormalization(Protocol):
    """H/normalization."""

    def normalize_mac(self, value: str) -> str: ...
    def normalize_port(self, value) -> dict: ...
    def output_status(self, output: str, *, rc: int | None = 0, truncated: bool = False, profile: str | None = None,
                      command: str | None = None) -> str: ...
    def parse_identity(self, profile: str, output: str, warnings: list[str] | None = None) -> dict: ...
    def response_envelope(self, profile: str, status: str, sources: list[dict], *, identity: dict | None = None,
                          warnings: list[str] | None = None, identity_coverage: bool = True) -> dict: ...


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
class HelperReadVisibility(Protocol):
    """H/read_visibility: the strict view of the standard reply of one query (the read layer's disclosure entry)."""

    def project(self, profile, query, text): ...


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
    read_visibility: HelperReadVisibility
    sanitize: HelperSanitize
    tables: HelperTables
    triage_health: HelperTriageHealth
    triage_routing: HelperTriageRouting
    triage_wifi: HelperTriageWifi
    wifi_common: HelperWifiCommon
    wifi_parse: HelperWifiParse


# Per-call views are separate from the process host. No reader or target is cached.
@dataclass(frozen=True, slots=True, repr=False)
class SessionServices:
    """One reader. The operation and open_session contexts own their respective cleanup."""

    resolve: Callable
    open_session: Callable[..., AbstractContextManager]
    shell: Callable
    operation: Callable[..., AbstractContextManager]
    current: Callable
    read: Callable
    check_identity: Callable
    scope_of: Callable
    context_read: Callable
    vdom_read: Callable
    global_read: Callable
    read_timeout: Callable
    timeout_seconds: float
    charge_command: Callable
    mark_attempt: Callable
    cli_refused: Callable
    output_status: Callable
    clock: Callable[[], float]


@dataclass(frozen=True, slots=True, repr=False)
class RestServices:
    """A budgeted group of audited reads and its presentation services."""

    rest_result: Callable
    clients_result: Callable
    sanitize_object: Callable
    redact: Callable
    now: Callable[[], str]
    validate: Callable
    page: Callable


@dataclass(frozen=True, slots=True, repr=False)
class PageServices:
    """One SSH page, with eviction confined to the current cache key."""

    output_status: Callable
    cli_refused: Callable
    strip_controls: Callable
    redact: Callable
    redact_log: Callable
    discard: Callable[[], None]


@dataclass(frozen=True, slots=True, repr=False)
class TableParsers:
    """Read-only table parsers and row helpers."""

    parse: Callable
    record: Callable
    lines: Callable
    scan: Callable
    port: Callable
    normalize_mac: Callable
    neighbor_line: Callable


@dataclass(frozen=True, slots=True, repr=False)
class LocateReaders:
    """The approved table reader and the current operation's membership context."""

    read: Callable
    vdom_read: Callable
    membership: Callable
    holder: dict


@dataclass(frozen=True, slots=True, repr=False)
class DiagnosticReaders:
    """Context readers bound to the diagnostic step's command and sequence."""

    global_read: Callable
    vdom_read: Callable
    holder: dict | None


# Auditor (U) --------------------------------------------------------------------------

@runtime_checkable
class AuditorCollect(Protocol):
    """U/collect: snapshots, channel events and SSH collection bookkeeping."""

    ANSI: re.Pattern[str]
    CHANNEL_SSH: str
    DENIED: re.Pattern[str]
    EMPTY_SHA256: str
    OUTCOME_FAILED: str
    OUTCOME_OK: str
    PAGER: re.Pattern[str]
    SSH_IDLE_TIMEOUT_SECONDS: float
    ChannelEvent: type[Any]
    Snapshot: type[Any]

    def finished(self, device, request, started_at, clock, digest, size, outcome, channel=...): ...
    def moment(self, clock) -> str: ...
    def read_exec(self, execute, command, *, configuration=..., clean_stderr=...): ...
    def ssh_failure(self, error): ...
    def ssh_source(self, login, address, port) -> str: ...


@runtime_checkable
class AuditorPlatforms(Protocol):
    """U/platforms."""

    SnapshotMetadata: type[Any]


@runtime_checkable
class AuditorDisclosure(Protocol):
    """U/disclosure: the strict view of one evidence value of a finding (the audit layer's disclosure entry)."""

    def project_value(self, platform, finding, field, value): ...


@runtime_checkable
class AuditorHost(Protocol):
    """Auditor services for the plugin's audit layer."""

    collect: AuditorCollect
    disclosure: AuditorDisclosure
    platforms: AuditorPlatforms


# Admin (A) ----------------------------------------------------------------------------

@runtime_checkable
class AdminBackup(Protocol):
    """Private storage and validation of configuration archives."""

    def backup_destination(self, directory): ...
    def key(self): ...
    def metrics(self, data): ...
    def read_backup(self, source, key, *, magic, maximum=...): ...
    def reject(self, code, text): ...
    def save(self, directory, prefix, data, keep, key, *, magic, verify_readback=False): ...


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
    FABRIC_ENGINE_PAIR_KIND: str
    PLAN_CHANGED: str
    PLAN_SHA256: re.Pattern[str]
    REUSED_REQUEST: str
    UNDO_DONE: str
    Deadline: type[Any]

    def preview(self, runtime, device_name, request, *, allow_lab=False) -> dict: ...
    def apply(self, runtime, device_name, request, expected_before=..., expected_plan_sha256=None, *,
              changeset_owner=None, allow_lab=False) -> dict: ...
    def undo(self, runtime, change_id, reason, expected_plan_sha256=None, *, changeset_owner=None, allow_lab=False,
             endpoint_impact=None) -> dict: ...
    def preview_undo(self, runtime, change_id, reason, issue=False, *, allow_lab=False, endpoint_impact=None) -> dict: ...
    def adapters(self): ...
    def compensate(self, runtime, adapter, access, record, plan, reason, *, recovering=False, adc_postwrite=None,
                   adc_snmp_create_checked=False): ...
    def stored_plan(self, runtime, record) -> dict: ...
    def apply_counted(self, runtime, device_name, request, expected_before=..., undo=False, expected_plan=None,
                      action=None, undo_plan=None, ticket=None, changeset_owner=None, *,
                      allow_lab=False) -> dict: ...
    def as_api(self, access): ...
    def audit_start(self, runtime, record, **fields): ...
    def budgets(self, runtime, device, changes=1, *, records=None, own_changes=None) -> None: ...
    def check_accounts(self, runtime, adapter, access, device, text, *, preview=False, enrolling=False): ...
    def check_known_plan(self, known, expected_plan): ...
    def check_submission_owner(self, runtime, request_id): ...
    def count_rejection(self, runtime) -> None: ...
    def counts_as_rejection(self, exc: Exception) -> bool: ...
    def deliver_notification(self, runtime, record) -> None: ...
    def exos_prompt_spec(self, **fields): ...
    def expected_plan(self, request, expected_plan_sha256): ...
    def fabric_engine_audit(self, device, identity, baseline, predicted): ...
    def fabric_engine_audit_after(self, device, identity, before, text): ...
    def fabric_engine_pair_start(self, runtime, devices, request, fingerprint, plan, paired, *, undo_of): ...
    def fabric_engine_session(self, runtime, device): ...
    def fabric_engine_status(self, shell): ...
    def fabric_engine_write_preflight(self, runtime, device): ...
    def finish(self, runtime, record, result, reason=None, differences=None, reason_code=None, *,
               verified_clear_config=False, reason_codes=None, reason_details=None, block=False,
               verified_measurement=False): ...
    def fire_at(self, record): ...
    def gate_plan(self, device, plan, kind, *, preview, digest, support=None, operation=None): ...
    def gate_refused(self, device, exc) -> dict: ...
    def generation(self, runtime, device_name: str) -> str: ...
    def issue_preview(self, runtime, device_name, kind, subject, sha256) -> None: ...
    def known(self, runtime, device, request, action=None): ...
    def note_notification(self, runtime, record, value) -> None: ...
    def persist(self, runtime, adapter, access, record) -> bool: ...
    # execute._preview, renamed because the public execute.preview is another function
    def preview_plan(self, runtime, device_name, request, expected_before=..., undo=False, action=None,
                     undo_plan=None, ticket=None, plan_out=None, *, changeset=False, allow_lab=False): ...
    def redeem_preview(self, runtime, device_name, kind, subject, sha256, code, *, minimum_age=0) -> float: ...
    def require_fabric_engine_approval(self, expected_plan): ...
    def settle_after_expiry(self, runtime, access, record, plan, reason, due, *, persist_failure="not persisted",
                            failure=None): ...
    def spec(self, record, *, compensation=False): ...
    def step(self, runtime, record, name, detail=None): ...
    def target(self, runtime, device_name: str, request): ...
    # execute._target_lock, renamed because execute.target_lock is the Core lock itself
    def device_lock(self, device): ...
    def write_preflight(self, runtime, device, changes=1, *, ios_enrolling=False): ...


@runtime_checkable
class AdminAccess(Protocol):
    """A/access: device and schema access of the operation's accounts."""

    HOSTNAME: re.Pattern[str]
    LOGIN_TIMEOUT_SECONDS: float
    PASSWORD_PROMPT: bytes
    QUERY_TIMEOUT_SECONDS: float
    DeviceAccess: type[Any]
    SchemaAccess: type[Any]

    def fortiadc_audit_rejected(self, failure: str) -> Rejected: ...
    def fortios_version_record(self, status): ...
    def operation(self, access): ...


@runtime_checkable
class AdminAudit(Protocol):
    """A/audit."""

    def now_utc(self) -> str: ...


@runtime_checkable
class AdminAccounts(Protocol):
    """A/admin_accounts: observed administrator accounts against the enrolled baseline."""

    def check_baseline(self, runtime, device, observed, *, preview=False, reconcile=True): ...
    def match(self, record, observed, *, side=None): ...
    def observe(self, runtime, adapter, access, device, text): ...


@runtime_checkable
class AdminEnrollment(Protocol):
    """A/enrollment."""

    def binding(self, device, accounts, firmware, config, *, legacy_fortios=False): ...
    def fabric_engine_evidence(self, runtime, device, writer, checker, *, enrolled=True): ...
    def require(self, runtime, device, accounts, firmware, *, migrate=False, oneshot_proof=None): ...
    def verify_oneshot(self, runtime, device, access, text, accounts, firmware): ...


@runtime_checkable
class AdminEndpointNeighbors(Protocol):
    """The Admin engine's endpoint checks used by Switch Engine planning."""

    LLDP_CAPABILITIES: Mapping[str, str]
    PAGED: re.Pattern[str]

    def bind(self, plan, neighbors): ...
    def guard_switch(self, plan, count, neighbors, code, *, tagged=None): ...
    def read_confirmed(self, read, command, parse, port, code): ...
    def field(self, block, label): ...
    def link_flag(self, value, up, down): ...
    def lldp_identity(self, block, label="Enabled Capabilities", *, codes=False): ...
    def mac_address(self, value): ...


@runtime_checkable
class AdminEngine(Protocol):
    """A/engine: plan checks and verification of an observed state."""

    def adapters(self): ...
    def build_plan(self, platform: str, snapshot_raw: bytes, request, *args, **kwargs) -> dict: ...
    def checks(self, platform="fortios"): ...
    def decode_snapshot(self, raw: bytes) -> str: ...
    def difference(self, name, wanted, actual) -> str: ...
    def entry_state(self, snapshot, profile, entry): ...
    def find_entry(self, entries: dict, key: str): ...
    def normalizer(self, platform="fortios"): ...
    def snapshot_after(self, platform, adapter, text, step): ...
    def build_plan_with_operation(self, platform: str, snapshot_raw: bytes, request, firmware: str | None = None,
                                  protected: dict | None = None, enrollment_probe=False, ports=None, undo=False,
                                  device: str | None = None, undo_plan=None, batch_step=False, manual_policy_uuid=False,
                                  batch_volatile=(), trusthost_key=None, live_fortiadc_snmp=False, vdom=None,
                                  snmp_notify=None, exos_sysname=None, exos_model=None,
                                  defer_fortios_tagged_check=False) -> tuple: ...
    def plan_digest(self, plan, *, legacy_adc_tls=False) -> str: ...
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
class AdminLiveBuilds(Protocol):
    """A/live_admin_builds: firmware builds with live evidence for Admin operations."""

    L3: tuple[str, ...]

    def versions(self, platform: str, table: str | None, listed) -> tuple: ...
    def support(self, platform_name: str, firmware, listed, *, model=None, function: str = "this function") -> dict: ...


@runtime_checkable
class AdminOneshot(Protocol):
    """The Admin one-shot journal's command plan and guarded send."""

    def off_on_plan(self, action, off, on, *, pause, on_seconds): ...
    def send(self, access, commands, spec, mutation_line, *, answered=None): ...


@runtime_checkable
class AdminPrediction(Protocol):
    """Select the configuration to audit after a change."""

    def audited(self, text, plan): ...


@runtime_checkable
class AdminPortGuard(Protocol):
    """A/port_guard: protection of the management path and of connected ports."""

    Decision: type[Any]
    ELSEWHERE: str
    MANAGEMENT_PATH: str
    MANAGEMENT_PATH_UNREADABLE: str
    NEIGHBOR_UNREADABLE: str
    SPANNING_TREE_ROOT: str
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

    ProfileError: type[Exception]

    def fabric_engine_domain(self, table: str): ...
    def find_profile(self, platform: str, table: str, firmware: str) -> Profile: ...
    def firmware_support(self, profile: Profile, firmware, *, unmeasured_operation=False, model=None,
                         operation=None) -> dict: ...
    def load_profiles(self) -> dict: ...
    def secret_value_valid(self, attribute: Attribute, value) -> bool: ...


@runtime_checkable
class AdminPublicOutput(Protocol):
    """Public projection of an Admin response."""

    def response(self, document): ...


@runtime_checkable
class AdminReadiness(Protocol):
    """A/readiness: the report of the doctor."""

    OK: str
    REFUSED: str

    def result(self, report, device, firmware, *, junos_model="") -> dict: ...


@runtime_checkable
class AdminRequests(Protocol):
    """A/request: profile_request.parse_request bound to Admin's decoder, operations and refusal."""

    def canonical_value(self, attribute: Attribute, value, platform: str) -> str: ...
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
    FabricEngineSnapshot: type[Any]
    Incomplete: type[Exception]

    def check_policy(self, plan, policy, text, prior=None): ...
    def plan_tables(self, plan): ...
    def evaluate(self, platform, text, policy, table, before=None, context=None): ...
    def new_blocking(self, platform: str, before, after_text: str, device: str, policy=None, own=None,
                     tolerated=None, *, context=None) -> list: ...
    def rule_count(self, platform: str) -> int: ...
    def finding_count(self, before) -> int: ...
    def sha256(self, text) -> str: ...
    def unevaluated_note(self, before) -> str: ...


@runtime_checkable
class AdminCli(Protocol):
    """A/cli: the exit codes, the printed reply and the runtime of the operator commands."""

    EXIT_NOT_CONFIRMED: int
    EXIT_REJECTED: int

    def build_runtime(self, config, *, require_export=True): ...
    def emit(self, document) -> None: ...


@runtime_checkable
class AdminConfig(Protocol):
    """A/config: the checks of the configuration document."""

    DEVICE_NAME: re.Pattern[str]

    def absolute(self, value, label, *, field=None): ...
    def require(self, condition, message, *, field="config", code="invalid"): ...


@runtime_checkable
class AdminHost(Protocol):
    """Admin services for the plugin's plan and adapter layers."""

    access: AdminAccess
    admin_accounts: AdminAccounts
    audit: AdminAudit
    audit_gate: AdminAuditGate
    backup: AdminBackup
    cli: AdminCli
    config: AdminConfig
    configuration: HelperConfiguration
    endpoint_neighbors: AdminEndpointNeighbors
    engine: AdminEngine
    enrollment: AdminEnrollment
    errors: AdminErrors
    execute: AdminExecution
    gate: AdminGate
    live_builds: AdminLiveBuilds
    oneshot: AdminOneshot
    port_guard: AdminPortGuard
    prediction: AdminPrediction
    profiles: AdminProfiles
    public_output: AdminPublicOutput
    readiness: AdminReadiness
    request: AdminRequests
    state: AdminState


# Operation-specific groups. Bind these with bind_group only for the corresponding
# call. AdminHost remains the common contract for startup and unrelated operations.
class SwitchAccess(AdminAccess, Protocol):
    def fresh_ssh_readback(self, access): ...


class SwitchExecution(AdminExecution, Protocol):
    def measured(self, runtime, device, request, *, allow_lab=False) -> bool: ...


class JunosExecution(SwitchExecution, Protocol):
    PromptSpec: type[Any]

    def sleep(self, seconds) -> None: ...
    def restarted_end(self, adapter, device, record, requested, sent, answered) -> float: ...


class CycleMargin(Protocol):
    MARGIN_REASON: str
    MARGIN_CODE: str

    def _wait_reads(self, seconds): ...
    def _refused(self, runtime, adapter, access, record, spec, reason, code): ...


class EosExecution(SwitchExecution, Protocol):
    cycle_margin: CycleMargin


class EosConfiguration(HelperConfiguration, Protocol):
    def cisco_masker(self, platform, secrets=()): ...


class EosBackup(AdminBackup, Protocol):
    def checked_pin(self, pin): ...
    def password_credential(self, name, *, login): ...
    def scan(self, host, port, pin, timeout): ...
    def run_command(self, host, port, login, credential, known_host, command, *,
                    timeout_seconds, capture_max_bytes): ...
    def seal(self, data, key, magic): ...
    def locked_directory(self, directory): ...
    def write_private(self, path, data): ...
    def candidates(self, directory): ...
    def modified_ns(self, candidate): ...
    def remove(self, candidate): ...
    def sync_directory(self, directory): ...
    def now_utc(self): ...
    def private_directory(self, path): ...
    def read_private(self, path, maximum): ...


class JunosAccountHost(AdminHost, Protocol):
    aesgcm: type
    invalid_tag: type[Exception]


# Cisco-only services, separate from the common startup contract.
class CiscoAccess(SwitchAccess, Protocol):
    AccessError: type[Exception]
    SSHConnectionRefused: type[Exception]


class CiscoAccounts(AdminAccounts, Protocol):
    def verify(self, runtime, plan, snapshot, expect): ...

    # The shared switch workflow. AdminAccounts.observe has a different signature.
    UserSpec: type[Any]

    def supports(self, platform, table): ...
    def secret_slot(self, platform, table, op): ...
    def load(self, platform, text, firmware): ...
    def scope(self, snapshot, table, key): ...
    def read(self, platform, table, key, lines): ...
    def names(self, snapshot): ...
    def render(self, platform, table, key, before, after, *, ref=None): ...
    def validate(self, access, device, snapshot, table, key, before, after, *, undo=False): ...
    def plan_change(self, runtime, access, device, request, text, *, undo=False): ...
    def scope_tag(self, key, lines): ...
    def check_plan(self, plan): ...
    def verify_before(self, runtime, plan, text): ...
    def predicted_lines(self, plan): ...
    def omit_scope(self, lines, table, key, *, platform=None): ...
    def switch_observe(self, access, plan): ...
    def fresh_check(self, access, platform): ...
    def fresh_subject(self, access, spec, plan, text): ...
    def spec_for_write(self, access, spec, plan): ...
    def observed_transition(self, adapter, access, device, plan, text): ...
    def plan_start(self, runtime, adapter, access, device, record, plan, text): ...
    def plan_after(self, runtime, adapter, access, device, record, plan, text): ...
    def target_tag(self, runtime, plan, text): ...
    def matches_after(self, runtime, adapter, access, device, record, plan, text): ...
    def inventory(self, device, baseline): ...
    def transition(self, runtime, device, baseline, fingerprint, names_now=None): ...
    def finalize(self, runtime, device, observed): ...

    # EOS hooks used by the shared account workflow.
    cisco_accounts__TABLES: tuple[str, ...]

    def cisco_accounts__supports(self, platform, table): ...
    def cisco_accounts__secret_slot(self, platform, table): ...
    def cisco_accounts__load(self, platform, text, firmware): ...
    def cisco_accounts__scope(self, snapshot, table, key): ...
    def cisco_accounts__read(self, platform, table, key, lines): ...
    def cisco_accounts__render(self, platform, table, key, before, after, *, ref=None): ...
    def cisco_accounts__validate(self, access, device, snapshot, table, key, before, after): ...
    def unexpected_impact(self, platform, request): ...
    def cisco_accounts__plan_change(self, platform, before, request, key): ...
    def normalize_local(self, platform): ...
    def require_key_ref(self, table, ref): ...
    def cisco_accounts__check_plan(self, table): ...
    def cisco_accounts__predicted_lines(self, platform, plan): ...
    def cisco_accounts__omit_scope(self, platform, lines, table, key): ...
    def cisco_accounts__observe(self, platform, access, plan): ...
    def cisco_accounts__fresh_subject(self, access, spec, plan, text, binding): ...
    def bind_accounts(self, *, placeholder_for: Callable, slot: Callable, write_spec: Callable) -> None: ...
    def family_cisco_change__new_login(self, reader, device, plan, after_text): ...
    def family_cisco_prepare__undoes_account(self, table): ...
    def family_cisco_recover__account_after(self, access, device, plan, text): ...
    def family_cisco_state__bind_profile(self, plan, bound): ...


class CiscoConfig(AdminConfig, Protocol):
    SAFEGUARD_MAX_SECONDS: int


class CiscoEndpointNeighbors(AdminEndpointNeighbors, Protocol):
    ReturnWatch: type[Any]
    SWITCH_RETURN_SECONDS: int

    def approved_switch(self, plan): ...
    def cdp_switch(self, roles): ...
    def chassis_ids(self, neighbors): ...
    def identity(self, protocol, chassis, name, capabilities): ...
    def ordered(self, neighbors): ...
    def retryable_read_errors(self): ...
    def switch_returned(self, read_neighbors, query, plan, **context): ...


class CiscoEngine(AdminEngine, Protocol):
    PLAN_FORMAT: str

    def check_create_values(self, profile, changes): ...
    def check_value_requirements(self, profile, changes): ...
    def adapter_for(self, platform: str): ...
    def build_clear_plan(self, device, snapshot_text, request, target, before, *, firmware=None, model=None,
                         checksum=None): ...
    def canonical_changes(self, profile, changes, defaults=frozenset(), *, undo=False): ...
    def find_profile(self, platform, table, firmware): ...
    def firmware_support(self, profile, firmware, **options): ...


class CiscoExecution(SwitchExecution, Protocol):
    BudgetExhausted: type[Exception]
    time: ModuleType
    CYCLE_KINDS: tuple[str, ...]
    EXPIRY_POLL_SECONDS: int
    PromptSpec: type[Any]

    def adapter(self, platform: str, schema=False, table=None): ...
    def error_detail(self, plan, exc, detail): ...
    def sleep_to_end(self, deadline, access, remaining): ...
    def snapshot(self, access, adapter, table): ...
    def wait_for_ios_enrollment_expiry(self, runtime, access, record, due): ...
    def load_profiles(self): ...


class CiscoOneshot(AdminOneshot, Protocol):
    OffOn: type[Any]

    def kind(self, profile, platform): ...
    def port_name(self, platform, name): ...
    def port_protected(self, platform, key, names): ...
    def recheck(self, access, device, adapter, plan): ...


class CiscoProfiles(AdminProfiles, Protocol):
    CISCO_EXEC_ACTIONS: Mapping[str, str]
    PLATFORM_NAMES: Mapping[str, str]


class CiscoSlots(Protocol):
    SECRET_CREATE: str
    SECRET_REMOVE: str


class CiscoSave(Protocol):
    SNAPSHOT_INPUT: str

    def parse_diff(self, text, *, secrets=()): ...
    def valid_plan(self, plan): ...
    def redaction_changed(self): ...
    def read_diff(self, access, *, check=False): ...
    def compare_check(self, access, expected): ...


class CiscoPoe(Protocol):
    MARGIN_REASON: str
    MARGIN_CODE: str
    SAFEGUARD_PREFIX: str

    def wait_reads(self, seconds) -> int: ...


class CiscoSecrets(Protocol):
    """Only references cross this boundary. Bundles keep values out of repr and errors."""

    REFERENCE: re.Pattern[str]
    VALUE_UNSUPPORTED: str
    SecretUnusable: type[Exception]

    def placeholder(self, reference: str) -> str: ...
    def load(self, *, access, refs): ...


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


@dataclass(frozen=True)
class _Call:
    role: Role | None
    host: Callable | None
    to_api: Callable | None
    to_role: Callable
    side: str = "plugin"


_call: ContextVar[_Call | None] = ContextVar("plugin_call", default=None)


class HostUnavailable(RuntimeError):
    """No call from the requested role is active."""


def current_host(role: Role):
    call = _call.get()
    if call is None or call.role != role or call.host is None:
        raise HostUnavailable(f"no active {role.value} host for this plugin call")
    return call.host()


def on_role_side() -> bool:
    """An active plugin call has crossed back into its calling role."""
    call = _call.get()
    return call is not None and call.side == "role"


@contextmanager
def entering_role():
    """Role services can call other role functions without crossing the boundary again."""
    call = _call.get()
    if call is None or call.side == "role":
        yield
        return
    token = _call.set(replace(call, side="role"))
    try:
        yield
    finally:
        _call.reset(token)


@contextmanager
def converting_errors(to_role: Callable[[PluginError], BaseException | None], *, to_api=None, host=None, role=None):
    """Keep the caller's host and error conversions local to the plugin invocation."""
    token = _call.set(_Call(role, host, to_api, to_role))
    try:
        yield
    except PluginError as error:
        converted = to_role(error)
        if converted is None or converted is error:
            raise
        raise converted from error
    finally:
        _call.reset(token)


def deferred_context() -> Callable[[], AbstractContextManager]:
    """Capture the plugin boundary for a method the role will call later.

    Each invocation gets its own token. Leave unrelated context variables and
    direct calls made without a role alone. The side is not captured: every
    invocation enters on the plugin side, even if this was called on the role side.
    """
    call = _call.get()
    if call is None:
        return nullcontext
    return functools.partial(converting_errors, call.to_role, to_api=call.to_api, host=call.host, role=call.role)


@dataclass(frozen=True)
class _RoleContext:
    manager: AbstractContextManager
    to_api: Callable

    def _invoke(self, method, *args):
        try:
            with entering_role():
                return method(*args)
        except Exception as error:
            converted = self.to_api(error)
            if converted is error or converted is None:
                raise
            raise converted from error

    def __enter__(self):
        return self._invoke(self.manager.__enter__)

    def __exit__(self, exc_type, exc_value, traceback):
        return self._invoke(self.manager.__exit__, exc_type, exc_value, traceback)


def service_result(value, to_api):
    """Translate a returned refusal and keep deferred context entry and exit on the role side."""
    if isinstance(value, AbstractContextManager):
        return _RoleContext(value, to_api)
    return to_api(value) if isinstance(value, Exception) else value


def role_service(function, to_api, *, role_argument, access_member=False):
    """Expose a role service to plugins. Access members also support direct calls within the role."""
    @functools.wraps(function)
    def call(*args, **kwargs):
        # A role can pass a bound member to a plugin or call it itself.
        # Only the caller determines whether arguments and errors cross the boundary.
        if access_member and on_role_side():
            return function(*args, **kwargs)
        try:
            args = tuple(role_argument(value) for value in args)
            kwargs = {name: role_argument(value) for name, value in kwargs.items()}
            with entering_role():
                result = function(*args, **kwargs)
        except Exception as error:
            converted = to_api(error)
            if converted is error or converted is None:
                raise
            raise converted from error
        return service_result(result, to_api)
    return call


def role_callback(value):
    """Run a callback on the role side and translate errors only when called by a plugin."""
    @functools.wraps(value)
    def call(*args, **kwargs):
        context = _call.get()
        if context is None or context.side != "plugin" or context.to_api is None:
            return value(*args, **kwargs)
        with entering_role():
            try:
                result = value(*args, **kwargs)
            except Exception as error:
                converted = context.to_api(error)
                if converted is error or converted is None:
                    raise
                raise converted from error
            return context.to_api(result) if isinstance(result, Exception) else result
    return call


class _Members:
    """Resolve the current member on every lookup, keeping wrappers stable across replacements."""

    def __init__(self, target):
        self._target = target
        self._members = {}

    def __getattr__(self, name):
        value = getattr(self._target, name)
        if isinstance(value, type) or not callable(value):
            return value
        # A fresh bound method object may be created on every getattr.
        source = value.__func__ if inspect.ismethod(value) else value
        key = (name, id(source), id(value.__self__) if inspect.ismethod(value) else None)
        if key not in self._members:
            self._members.setdefault(key, self._wrap(value))
        return self._members[key]

    def __repr__(self):
        return "<%s of %r>" % (type(self).__name__, self._target)


class ConvertingObject(_Members):
    """A plugin adapter as seen by a role. Only immediate callable members cross the boundary."""

    def __init__(self, target: object, to_role: Callable[[PluginError], BaseException | None], *,
                 to_api=None, host=None, role=None):
        super().__init__(target)
        self._to_role = to_role
        self._context = dict(to_api=to_api, host=host, role=role)

    def _wrap(self, value):
        @functools.wraps(value)
        def call(*args, **kwargs):
            with converting_errors(self._to_role, **self._context):
                result = value(*args, **kwargs)
                if isinstance(result, Exception):
                    converted = self._to_role(result)
                    if converted is not None:
                        return converted
                return result
        return call


class _Interim(_Members):
    """An imported role module. A call originating in the role uses the original errors."""

    def _wrap(self, value):
        return role_callback(value)


@functools.cache
def _interim(module: ModuleType):
    return _Interim(module)


def interim(*modules: ModuleType):
    """Bind the provisional module imports once, including shared table entries."""
    return tuple(_interim(module) for module in modules)
