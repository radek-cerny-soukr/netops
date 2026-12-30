#!/usr/bin/env python3
"""Fail closed when netops-admin gains an unreviewed way to reach a device or ships an invalid profile."""

from __future__ import annotations

import argparse
import ast
import importlib.util
import ipaddress
import re
import sys
from functools import lru_cache
from pathlib import Path

sys.dont_write_bytecode = True

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = "netops_admin"


def _family_gates(name):
    """A rule file beside this one; loaded by its path, as the gate also runs isolated and from a file location."""
    spec = importlib.util.spec_from_file_location("admin_" + name, Path(__file__).with_name(name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_CS_SPEC = importlib.util.spec_from_file_location(
    "cs_odkazy", Path(__file__).resolve().parents[3] / "netops-core/tests/support/cs_odkazy.py",
)
CS_SOURCES = importlib.util.module_from_spec(_CS_SPEC)
_CS_SPEC.loader.exec_module(CS_SOURCES)


LINUX = _family_gates("gates_linux")
RUCKUS = _family_gates("gates_ruckus")
SWITCHES = _family_gates("gates_switches")
OTHER_ROLES = ("netops_auditor", "netops_helper")
PLANNING_MODULES = frozenset((
    "__future__", "argparse", "dataclasses", "hashlib", "ipaddress", "json", "pathlib", "re", "sys",
))
# netops_core.tested is a pure comparison of the device version with the tested versions: no I/O
PLANNING_FROM = {"importlib": frozenset(("resources",)), "netops_core": frozenset(("tested",))}
EXECUTION_MODULES = PLANNING_MODULES | frozenset(("datetime", "fcntl", "os", "secrets", "stat", "time"))
INPUTS = {"netops_core.inputs": frozenset(("InputError", "read_regular"))}
VALIDATION = {"netops_core.validation": frozenset(("unprintable_character",))}
ACLI_ERROR = {"netops_core.session": frozenset(("SessionError",))}
# The Extreme plugin (P/xt). The role never imports it; it takes a layer through the Core registry with
# plugin_host.xt_layer("<layer>"). The gate checks each call by the same allowances as the import it stands for:
# xt_layer("identity.fabric_engine") is "from netops_core.plugins.xt.identity import fabric_engine" and
# xt_layer("identity.fabric_engine_ssh").Result is "from netops_core.plugins.xt.identity.fabric_engine_ssh import Result".
XT = "netops_core.plugins.xt"
LX = "netops_core.plugins.lx"
RU = "netops_core.plugins.ru"
# The accessors of plugin_host: name -> (plugin package, member of Family). lx_layer and ru_layer are checked like
# xt_layer; their allowances are in gates_linux.py and gates_ruckus.py.
ACCESSORS = {"cisco_layer": ("netops_core.plugins.cs", "CISCO"),
             "xt_layer": (XT, "EXTREME"), "lx_layer": (LX, "LINUX"), "ru_layer": (RU, "RUCKUS")}
XT_MANAGEMENT_EXOS = {XT + ".audit": frozenset(("management_exos",))}
XT_FABRIC_ENGINE = {XT + ".identity": frozenset(("fabric_engine",))}
XT_FABRIC_PLANNERS = {XT + ".plan": frozenset(("fabric_engine_l2", "fabric_engine_l3"))}
# The write layers that a module or one of its parts takes, by name.
XT_WRITE_IMPORTS = (
    ("cli.py", "plan", ("exos_poe",)),
    ("engine.py", "plan", ("exos", "fabric_engine_admin")),
    ("operation_host.py", "plan", ("fabric_engine_fabric",)),
    ("mcp_server.py", "plan", ("exos_poe", "fabric_engine_pair")),
    ("execute.py", "adapter", ("exec_exos", "exec_exos_acl")),
)
# Files that the division of a shared module or a later plan point creates: (originals, files). Each new file has the
# import rules of the files it comes from, also before it exists.
PARTS = (
    (("engine.py",), (
        "engine_build.py", "engine_build_commands.py", "engine_build_document.py", "engine_build_input.py",
        "engine_build_state.py", "engine_digest.py", "engine_operations.py", "engine_read.py", "engine_state.py",
        "engine_values.py", "engine_verify.py",
    )),
    (("execute.py",), (
        "execute_adapters.py", "execute_apply.py", "execute_change.py", "execute_clear.py",
        "execute_compensating.py", "execute_fabric_engine.py", "execute_fabric_engine_ops.py",
        "execute_journal.py", "execute_prepare.py", "execute_preview.py", "execute_recover.py",
        "execute_return.py", "execute_unblock.py", "execute_undo.py", "execute_values.py", "execute_wait.py",
    )),
)
ORIGINS = {part: originals for originals, files in PARTS for part in files}
# The family modules of the plugins with an accessor and exactly the Admin files that take them: (callers, plugin, layer,
# modules).
RESERVED_LAYERS = (
    (("export_state.py",), LX, "adapter.transaction", ("export_armed",)),
    (("cli.py",), LX, "adapter", ("cli_linux",)),
    (("execute_apply.py", "execute_preview.py"), LX, "adapter", ("apply_linux",)),
    (("execute_journal.py",), LX, "adapter", ("dispatch_linux",)),
    (("execute_recover.py",), LX, "adapter", ("recover_linux",)),
    (("execute_undo.py",), LX, "adapter", ("undo_linux",)),
    (("cli.py", "mcp_server.py"), RU, "adapter", ("cli_ruckus",)),
    (("engine_build_commands.py",), RU, "plan", ("build_commands_ruckus",)),
    (("engine_build_document.py",), RU, "plan", ("build_document_ruckus",)),
    (("engine_build_input.py",), RU, "plan", ("build_input_ruckus",)),
    (("engine_build_state.py",), RU, "plan", ("build_state_ruckus",)),
    (("engine_digest.py", "engine_state.py"), RU, "plan", ("state_ruckus",)),
    (("engine_read.py",), RU, "plan", ("stored_ruckus",)),
    (("engine_verify.py",), RU, "plan", ("verify_ruckus",)),
    (("execute_adapters.py", "execute_journal.py"), RU, "adapter", ("dispatch_ruckus",)),
    (("execute_apply.py", "execute_preview.py"), RU, "adapter", ("apply_ruckus",)),
    (("execute_compensating.py",), RU, "adapter", ("return_ruckus",)),
    (("execute_prepare.py",), RU, "adapter", ("prepare_ruckus",)),
    (("execute_recover.py",), RU, "adapter", ("recover_ruckus",)),
    (("execute_undo.py",), RU, "adapter", ("undo_ruckus",)),
    (("profiles.py",), RU, "plan", ("profile_rules_ruckus",)),
    (("access.py",), XT, "adapter", ("shell_fabric_engine",)),
    (("audit_gate.py", "enrollment.py", "oneshot.py", "readiness.py"), XT, "adapter", ("readiness_extreme",)),
    (("cli.py", "mcp_server.py"), XT, "adapter", ("cli_extreme",)),
    (("engine_build_input.py",), XT, "plan", ("build_input_extreme",)),
    (("engine_digest.py", "engine_state.py"), XT, "plan", ("state_extreme",)),
    (("engine_read.py",), XT, "plan", ("stored_extreme",)),
    (("engine_verify.py",), XT, "plan", ("verify_extreme",)),
    (("execute_adapters.py", "execute_journal.py"), XT, "adapter", ("dispatch_extreme",)),
    (("execute_change.py",), XT, "adapter", ("change_extreme",)),
    (("execute_clear.py",), XT, "adapter", ("clear_extreme",)),
    (("execute_compensating.py", "execute_return.py"), XT, "adapter", ("return_extreme",)),
    (("execute_fabric_engine.py",), XT, "adapter", ("transaction_fabric_engine",)),
    (("execute_fabric_engine_ops.py",), XT, "adapter", ("transaction_ops_fabric_engine",)),
    (("execute_prepare.py",), XT, "adapter", ("prepare_extreme",)),
    (("execute_recover.py",), XT, "adapter", ("recover_extreme",)),
    (("execute_unblock.py", "execute_undo.py"), XT, "adapter", ("undo_extreme",)),
    (("prediction.py",), XT, "plan", ("operations_extreme",)),
    (("profiles.py", "request.py"), XT, "plan", ("profile_rules_extreme",)),
)
FILE_RULES = {
    # The Admin gate (1.0.19): the mode of the call in a context variable, the operator input in the environment and
    # the Core decision of the security modes (resolve, accepted); no device I/O.
    "gate.py": (PLANNING_MODULES | {"os"}, {
        "contextlib": frozenset(("contextmanager",)),
        "contextvars": frozenset(("ContextVar",)),
        "netops_core": frozenset(("admin_gate", "platforms", "security_modes", "tested")),
        "netops_core.admin_gate": frozenset((
            "ACTION", "ALLOWED", "AXIS", "BASIS_ACCEPTED", "BASIS_NOT_APPLIED", "BASIS_TESTED", "BATCH", "CHANGE",
            "CLEAR", "CODE", "DEFAULT", "DISCLOSURE", "ENFORCE", "ENROLL", "ENVIRONMENT", "GATED", "INVALID_PARAMETER",
            "MAINTENANCE", "MAX_INPUT", "NOT_GATED", "ONESHOT", "OPERATIONS", "PIPELINE", "PLAN_KEYS", "REFUSED",
            "REQUEST_SOURCE", "RESTORE", "RESTORE_OTHER_BUILD", "SAVE", "SCHEMA", "UNDO", "WARN", "Input",
            "InvalidParameter", "_observed", "_remedy", "check_parameter", "parse",
        )),
    }),
    # The port check of a one-shot action (1.0.19): the facts of the prechecks of one plan in a context variable; no I/O.
    "port_guard.py": (PLANNING_MODULES, {
        "contextlib": frozenset(("contextmanager",)),
        "contextvars": frozenset(("ContextVar",)),
    }),
    # The output projection of stored plans of 1.0.18 (1.0.19): the secret classes of the gateway redaction; no I/O.
    "public_output.py": (PLANNING_MODULES, {
        "netops.redaction": frozenset(("SECRET_CLASS_FIELDS", "VAULT_REFERENCE", "redact_secret_class_values")),
    }),
    # the create and the removal of an object with a secret are operations of their own
    # (change id, journal times) on the held access of execute
    "secret_object.py": (EXECUTION_MODULES | {"hmac"}, {}),
    "__init__.py": (PLANNING_MODULES, {"netops": frozenset(("__version__",))}),
    "access.py": (
        EXECUTION_MODULES | {"errno"},
        {
            **VALIDATION,
            "netops_core.host": frozenset(("role_callback",)),
            "contextlib": frozenset(("ExitStack", "contextmanager", "nullcontext")),
            "logging": frozenset(("getLogger",)),
            "netops_core": frozenset(("firmware_warnings", "hostkey", "platforms", "prompt",
                                      "session", "ssh", "vault", "schema", "fortios",
                                      "session_steps", "ssh_collection", "transport_access")),
            "netops_core.api": frozenset(("CollectError",)),
            # the order of the commands of a collected snapshot
            XT + ".audit": frozenset(("exos_collect",)),
            XT + ".plan.fabric_engine_l2": frozenset(("Plan",)),
            # the Fabric Engine (VOSS) SSH session of the Extreme plugin
            XT + ".identity": frozenset(("fabric_engine_ssh",)),
            "netops_core.session_steps": frozenset((
                "LINE_TIMEOUT_SECONDS", "LINGER_MAX_SECONDS", "PASSWORD_FRAGMENT_BYTES", "_answer", "_line_seconds",
                "_linger_disconnect", "_login_anchor", "_where", "_without_secret",
            )),
            "netops_core.vault": frozenset(("Credential",)),
            # A FortiADC reboot polls the configured SSH port before a pinned login.
            "socket": frozenset(("SOCK_STREAM", "create_connection", "getaddrinfo")),
        },
    ),
    # The Admin audit projection reads its private configuration and audit file under a shared lock.
    "audit_projection.py": (PLANNING_MODULES | {"fcntl", "os", "stat", "time"}, {
        "contextlib": frozenset(("contextmanager",)),
        "netops.files": frozenset(("MAX_MESSAGE", "UIDS", "read_private")),
    }),
    # Operator-only FortiOS export and restore upload. HTTPS and backup encryption stay in this module.
    "backup.py": (EXECUTION_MODULES | {"base64"}, {
        "contextlib": frozenset(("contextmanager",)),
        "hmac": frozenset(("compare_digest",)),
        "http.client": frozenset(("HTTPSConnection", "HTTPException")),
        "http.cookies": frozenset(("CookieError", "SimpleCookie")),
        "ssl": frozenset(("CERT_NONE", "PROTOCOL_TLS_CLIENT", "SSLContext")),
        "uuid": frozenset(("uuid4",)),
        "cryptography.exceptions": frozenset(("InvalidTag",)),
        "cryptography.hazmat.primitives.ciphers.aead": frozenset(("AESGCM",)),
        "netops.files": frozenset(("read_private", "sync_directory", "write_private")),
    }),
    "notify.py": (EXECUTION_MODULES | {"ssl", "urllib.error", "urllib.request", "subprocess"}, {**INPUTS, **VALIDATION}),
    # firmware_warnings: the in-process observation of the firmware read by the same call (no I/O), as in
    # access.py and mcp_server.py; the core redaction of the secret classes (pure text rules, as in fortios_redact.py)
    # masks the error text of a failed step
    # copy: run_maintenance gives the plugin a shallow copy of the runtime with the wrapped access_factory.
    "execute.py": (EXECUTION_MODULES | {"copy"}, {**ACLI_ERROR,
                                    "functools": frozenset(("cache",)),
                                    "netops_core.host": frozenset(("role_callback",)),
                                    "contextlib": frozenset(("ExitStack", "contextmanager")),
                                    "netops.redaction": frozenset(("redact",)),
                                    "netops_core": frozenset(("api", "firmware_warnings",)),
                                    **XT_FABRIC_ENGINE,
                                    "netops_core.target_lock": frozenset(("target_lock", "TargetBusy", "TargetLockError"))}),
    # firmware_warnings: the in-process observation of the firmware read by the same call (observed_model, no I/O)
    "engine.py": (PLANNING_MODULES, {
        "typing": frozenset(("TYPE_CHECKING",)),
        "functools": frozenset(("cache",)),
        "netops_core": frozenset(("api", "firmware_warnings", "plan_state")),
        "netops_core.config.policy": frozenset(("policy_digest",)),
        "netops_core.plan_state": frozenset(("MAX_SNAPSHOT_BYTES", "PLAN_FORMAT", "SECURITY_MODES",
                                             "_without_defaults", "is_isolated_plan", "tracks_policy_uuid")),
    }),
    "enrollment.py": (EXECUTION_MODULES | {"copy"}, {}),
    "oneshot.py": (PLANNING_MODULES, {
        "netops_core.host": frozenset(("role_callback",)),
        "netops_core.port_protection": frozenset(("port_name", "port_protected")),
    }),
    # the FortiADC rules and their snapshot context
    "audit_gate.py": (PLANNING_MODULES, {
        "netops_core": frozenset(("domain_schema",)),
        "netops_core.audit_management": frozenset(("ManagementRules", "fortios_checks")),
        "netops_core.config.audit_policy": frozenset(("PORT_PROTECTION_PLATFORMS", "validate_policy")),
        "netops_core.config.policy": frozenset(("PolicyError",)),
        "netops_core.rules": frozenset(("AuditContext", "Catalog", "EVALUATED", "NOT_EVALUATED",
                                         "POLICY_NOT_CONFIGURED", "RuleEngine", "SECTION_MISSING", "signature")),
        XT + ".audit": frozenset(("checks_exos", "checks_fabric_engine", "l1_exos", "l1_fabric_engine",
                                  "management_exos")),
    }),
    # Submission validation and request fingerprints stay on the MCP boundary.
    # The direct entry points (python -m netops_admin, python -m netops_admin.mcp_server) are application boundaries:
    # they supply the configuration group of the Admin host (the Helper's) from the application package, the one
    # explicit exception to "Admin imports no Helper host"; plugin_host itself imports neither.
    "__main__.py": (PLANNING_MODULES, {"netops.bootstrap": frozenset(("provide_admin_configuration",))}),
    "mcp_server.py": (EXECUTION_MODULES | {"functools", "threading", "typing"}, {
        "netops.bootstrap": frozenset(("provide_admin_configuration",)),
        "fastmcp": frozenset(("FastMCP",)),
        "fastmcp.exceptions": frozenset(("ToolError",)),
        "hmac": frozenset(("compare_digest", "digest")),
        "inspect": frozenset(("signature",)),
        "jsonschema": frozenset(("ValidationError", "validate")),
        "netops_core.firmware_warnings": frozenset(("with_firmware_warnings",)),
        # the published schema of the admin_gate parameter (enum: enforce only)
        "pydantic": frozenset(("Field", "WithJsonSchema")),
        # the device name of a journal record for the model of firmware_support (a plain attribute holder)
        "types": frozenset(("SimpleNamespace",)),
    }),
    "state.py": (EXECUTION_MODULES | {"math", "subprocess"}, {
        **INPUTS,
        "contextlib": frozenset(("contextmanager",)),
        "logging": frozenset(("getLogger",)),
    }),
    "audit.py": (EXECUTION_MODULES | {"math"}, INPUTS),
    "config.py": (EXECUTION_MODULES, dict(INPUTS, **{
        **VALIDATION,
        "functools": frozenset(("cache",)),
        "netops_core.audit_management": frozenset(("fortios_checks",)),
        "netops_core.config": frozenset(("audit_policy",)),
        "netops_core.platforms": frozenset(("AUDITOR_CATALOGS",)),
        "netops_core.hostkey": frozenset(("HostKeyError", "checked_public_key")),
    })),
    "cli.py": (EXECUTION_MODULES, {
        "netops_core.host": frozenset(("role_callback",)),
        **INPUTS,
        "netops_core": frozenset(("schema",)),
        "netops_core.firmware_warnings": frozenset(("firmware_result",)),
        **XT_MANAGEMENT_EXOS,
    }),
}
PATH_RULES = {
    # The host validates requests and pins native operations without I/O.
    "src/netops_admin/operation_host.py": (PLANNING_MODULES, {
        "collections.abc": frozenset(("Mapping",)),
        "netops_core.profile_request": frozenset(("BATCH", "ProfileBatch", "Request")),
        "contextlib": frozenset(("contextmanager", "nullcontext")),
        "netops_core.api": frozenset(("AdminDisclosure", "Apply", "CapabilityKind", "MissingOperation", "Plan",
                                      "Preview", "Undo")),
        "netops_core.host": frozenset(("operation_context",)),
        "netops_core.platforms": frozenset(("MANIFEST",)),
        "netops_core.domain": frozenset(("Operation", "Role")),
        "netops_core.registry": frozenset(("Registry",)),
    }),
    # Preview identifiers and character categories in approval reasons.
    "src/netops_admin/approval.py": (PLANNING_MODULES | {"secrets", "unicodedata"}, {
        # secrets in the warnings and the service outage of a stored summary
        "netops.redaction": frozenset(("redact",)),
    }),
    # Offline journal inspection checks directory modes and supplies a store to the reader.
    "src/netops_admin/export_state.py": (PLANNING_MODULES | {"stat"}, {"types": frozenset(("SimpleNamespace",))}),
    "src/netops_admin/enrollment.py": (EXECUTION_MODULES | {"copy"}, {
        "netops_core": frozenset(("readiness",)),
        XT: frozenset(("plan",)),
    }),
    # The shared reason codes have one place in Core; the other Admin modules take them from errors.py.
    "src/netops_admin/errors.py": (PLANNING_MODULES, {
        "netops_core.api": frozenset((
            "ACTION_UNSUPPORTED", "ADMIN_CONFIGURATION_INVALID", "ANSWER_UNREADABLE", "ATTRIBUTE_UNSUPPORTED",
            "DEVICE_STATE_CHANGED", "OBJECT_EXISTS", "OBJECT_IN_USE", "OBJECT_MISSING", "OBJECT_PROTECTED",
            "OPERATION_RUNNING", "OPERATION_UNFINISHED", "OUTSIDE_PROFILE", "PRECONDITION_FAILED", "SHARED_CODES",
            "STATE_UNREADABLE", "UNSPECIFIED", "VALUE_INVALID", "is_shared_code", "without_own_code",
        )),
    }),
    "src/netops_admin/request.py": (PLANNING_MODULES, {
        "functools": frozenset(("cache",)),
        "netops_core.profile_request": frozenset(("Request", "ProfileBatch")),
    }),
    "src/netops_admin/plugin_host.py": (PLANNING_MODULES | {"functools"}, {
        "collections.abc": frozenset(("MutableMapping",)),
        "contextlib": frozenset(("nullcontext", "contextmanager")),
        "types": frozenset(("ModuleType", "SimpleNamespace")),
        "typing": frozenset(("TYPE_CHECKING", "get_protocol_members", "get_type_hints")),
        "netops_core": frozenset(("api", "rules")),
        "netops_core.api": frozenset(("PluginResources",)),
        "netops_core.domain": frozenset(("Operation", "Role")),
        "netops_core.disclosure": frozenset(("secret_syntax_indented",)),
        "netops_core.host": frozenset(("AdminHost", "ConvertingObject", *SWITCHES.HOST_SERVICES,
                                      "CiscoAccess", "CiscoAccounts", "CiscoConfig", "CiscoEndpointNeighbors",
                                      "CiscoEngine", "CiscoExecution", "CiscoOneshot", "CiscoPoe", "CiscoProfiles",
                                      "CiscoSave", "CiscoSecrets", "CiscoSlots",
                                      "bind_group", "converting_errors",
                                      "operation_context", "role_service")),
        "netops_core.registry": frozenset(("Registry", "layer", "profile_systems", "role_family")),
        "cryptography.exceptions": frozenset(("InvalidTag",)),
        "cryptography.hazmat.primitives.ciphers.aead": frozenset(("AESGCM",)),
    }),
    "src/netops_admin/changeset/__init__.py": (PLANNING_MODULES, {
        "netops_core.changeset": frozenset(("DOCUMENT_FIELDS", "ID_PATTERN", "MAX_FILE_BYTES", "MAX_STEPS",
                                           "MIN_STEPS", "step_request_id")),
    }),
    "src/netops_admin/changeset/model.py": (PLANNING_MODULES, {
        "netops_core": frozenset(("changeset", "registry")),
        "netops_core.api": frozenset(("Family",)),
        "netops_core.changeset": frozenset(("difference", "input_metadata", "matches", "preview_digest",
                                           "sha", "step_request_id", "text", "undo_digest")),
    }),
    # Only the registered execution adapters use the ADC probe and certificate libraries.
    "src/netops_admin/fortinet_execution.py": (PLANNING_MODULES, {
        "functools": frozenset(("cache", "wraps")),
        "inspect": frozenset(("signature",)),
        "cryptography": frozenset(("x509",)),
        "cryptography.exceptions": frozenset(("UnsupportedAlgorithm",)),
        "cryptography.hazmat.primitives": frozenset(("hashes", "serialization")),
        "pysnmp.entity.rfc3413.cmdgen": frozenset(("GetCommandGenerator",)),
        "pysnmp.hlapi.v3arch.asyncio": frozenset((
            "ContextData", "ObjectIdentity", "ObjectType", "SnmpEngine", "UdpTransportTarget", "UsmUserData",
            "USM_AUTH_HMAC192_SHA256", "USM_PRIV_CFB128_AES", "get_cmd",
        )),
        "pysnmp.hlapi.v3arch.asyncio.lcd": frozenset(("CommandGeneratorLcdConfigurator",)),
        "pysnmp.proto": frozenset(("errind",)),
        "pysnmp.proto.rfc1902": frozenset(("TimeTicks",)),
    }),
    # The changeset CLI reads a bounded local document. The coordinator copies status and assigns run IDs.
    # Only the journal uses filesystem primitives, for durable aggregate records and the ID lock.
    "src/netops_admin/changeset/cli.py": (PLANNING_MODULES, INPUTS),
    "src/netops_admin/changeset/run.py": (PLANNING_MODULES | {"copy", "secrets"}, {}),
    "src/netops_admin/changeset/journal.py": (PLANNING_MODULES | {"os", "secrets"},
                                           dict(INPUTS, contextlib=frozenset(("contextmanager",)))),
    # Profile evidence validates calendar dates without reading external state.
    "src/netops_admin/profiles.py": (PLANNING_MODULES | {"datetime"}, {
        "functools": frozenset(("cache",)),
        **XT_FABRIC_PLANNERS,
        "netops_core": frozenset(("platforms",)),
        XT: frozenset(("plan",)),
    }),
    # Doctor derives disclosure coverage from the known identity and the packaged allowlist.
    "src/netops_admin/readiness.py": (PLANNING_MODULES, {
        "netops_core": frozenset(("api", "readiness")),
        "netops_core.disclosure_strict.reporting": frozenset(("disclosure_report",)),
    }),
}
PATH_RULES.update(SWITCHES.path_rules(PLANNING_MODULES))
# The ten connectors have a separate, reviewed host API. Sibling imports remain path-specific.
CS = "netops_core/plugins/cs/"
CS_HOST = {"netops_core.host": frozenset(("Role", "current_host"))}
CS_ROLE = {"netops_core.domain": frozenset(("Role",))}
CS_PARTIAL = {"functools": frozenset(("partial",))}
CS_PLAN = {**CS_PARTIAL, "types": frozenset(("SimpleNamespace",))}
CS_CONNECTORS = {
    "adapter/aacct.py": CS_PARTIAL,
    "adapter/aapply.py": {},
    "adapter/aback.py": {**CS_ROLE, **CS_PARTIAL, "netops_core.api": frozenset(("Rejected",))},
    "adapter/acli.py": {"netops_core.changeset": frozenset(("check_trunk_addition", "refuse"))},
    "adapter/aprep.py": {**CS_ROLE, "types": frozenset(("ModuleType",))},
    "adapter/bindings.py": {
        "collections.abc": frozenset(("Iterable",)),
        "netops_core": frozenset(("api",)),
        "netops_core.domain": frozenset(("Operation", "Role")),
        "netops_core.platforms": frozenset(("MANIFEST",)),
        "netops_core.profile_request": frozenset(("BATCH", "ProfileBatch", "Request")),
    },
    "plan/aplan.py": CS_PLAN,
    "plan/aread.py": {**CS_ROLE, **CS_PLAN, "netops_core.api": frozenset(("Rejected", "STATE_UNREADABLE"))},
    "plan/areq.py": {**CS_ROLE, "netops_core.api": frozenset(("Rejected", "VALUE_INVALID")),
                     "netops_core.admin_gate": frozenset(("NOT_GATED",))},
    "plan/bindings.py": {"collections.abc": frozenset(("Iterable",))},
}


# Each entry lists the exact plain imports and the members allowed in from-imports.
# Keep relative names verbatim. A change of depth or a different sibling requires a review.
def _cs_rule(plain, members):
    return frozenset(plain.split()), {key: frozenset(names.split()) for key, names in members.items()}


CS_IMPORTS = {
    "adapter/aacct.py": _cs_rule("", {
        ".": "family_cisco_device_access",
        "..plan": "cisco_accounts",
        "__future__": "annotations",
    }),
    "adapter/aapply.py": _cs_rule("", {
        ".": "family_cisco_apply family_cisco_change family_cisco_clear family_cisco_dispatch",
    }),
    "adapter/aback.py": _cs_rule("", {
        ".": (
            "backup_xe family_cisco_dispatch family_cisco_recover family_cisco_return family_cisco_undo "
             "ios_cycle"),
        "..plan.cisco_accounts": "FIELD",
        "__future__": "annotations",
        "dataclasses": "dataclass",
    }),
    "adapter/acli.py": _cs_rule("", {
        ".": "backup_ios backup_nxos backup_xe exec_nxos family_cisco_cli ios_cycle",
        "..plan": "ios ios_services",
    }),
    "adapter/aprep.py": _cs_rule("", {
        ".": "cisco_identity family_cisco_apply family_cisco_prepare",
        "..plan": "cisco_port_settings cisco_snmp_profile ios iosxe_wlc_profiles nxos",
        "__future__": "annotations",
        "dataclasses": "dataclass",
    }),
    "adapter/backup_ios.py": _cs_rule("fcntl hashlib json os re", {
        "..plan": "ios",
        "hmac": "compare_digest",
        "netops_core": "hostkey legacy_ssh ssh tested vault",
        "netops_core.api": "Rejected",
        "netops_core.domain": "Role",
        "netops_core.files": "write_private",
        "netops_core.host": "current_host",
        "pathlib": "Path",
    }),
    "adapter/backup_nxos.py": _cs_rule("fcntl hashlib json os re", {
        "..identity": "nxos_config",
        "hmac": "compare_digest",
        "netops_core": "hostkey ssh tested",
        "netops_core.api": "Rejected",
        "netops_core.domain": "Role",
        "netops_core.files": "read_private write_private",
        "netops_core.host": "current_host",
        "netops_core.vault": "Credential VaultError",
        "pathlib": "Path",
    }),
    "adapter/backup_xe.py": _cs_rule("fcntl hashlib json os re", {
        "..plan": "ios",
        "hmac": "compare_digest",
        "netops_core": "hostkey legacy_ssh ssh tested vault",
        "netops_core.api": "Rejected",
        "netops_core.domain": "Role",
        "netops_core.files": "write_private",
        "netops_core.host": "current_host",
        "pathlib": "Path",
    }),
    "adapter/bindings.py": _cs_rule("json", {
        ".": "exec_nxos",
        "..plan.bindings": "profile_files",
        "dataclasses": "dataclass",
    }),
    "adapter/cisco_endpoint_neighbors.py": _cs_rule("ipaddress re", {
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
    }),
    "adapter/cisco_forwarding_guard.py": _cs_rule("ipaddress re", {
        ".": "exec_ios exec_nxos",
        "..plan": "cisco_port_settings cisco_routing ios nxos",
        "netops_core.api": "Rejected without_own_code",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
        "netops_core.port_protection": "port_protected",
    }),
    "adapter/cisco_identity.py": _cs_rule("hashlib re", {
        ".": "exec_ios exec_nxos",
        "..plan": "cisco_accounts cisco_management_auth cisco_port_settings cisco_snmp_profile ios nxos",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
    }),
    "adapter/cisco_maintenance.py": _cs_rule("hashlib re", {
        ".": "cisco_restore",
        "..plan": "ios nxos",
        "..plan.cisco_routing": "Row Scope flag paths row",
        "__future__": "annotations",
        "netops_core.api": "Rejected",
    }),
    "adapter/cisco_restore.py": _cs_rule("hashlib re", {
        ".": "exec_nxos ios_save",
        "..plan": "cisco_routing ios nxos",
        "__future__": "annotations",
        "dataclasses": "dataclass replace",
        "netops_core.api": "Rejected",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
    }),
    "adapter/exec_ios.py": _cs_rule("datetime hashlib ipaddress re", {
        ".": (
            "cisco_endpoint_neighbors cisco_forwarding_guard cisco_identity exec_ios_vlan ios_port_guard "
             "ios_save"),
        "..plan": (
            "cisco_acl_objects cisco_edge_gateway cisco_ios_rib cisco_management_auth cisco_port_auth "
             "cisco_port_settings cisco_routing cisco_tracking_profiles cisco_vrf_profiles ios ios_acl"),
        "__future__": "annotations",
        "netops_core.api": (
            "ADMIN_CONFIGURATION_INVALID ANSWER_UNREADABLE DEVICE_STATE_CHANGED OBJECT_MISSING "
             "OPERATION_UNFINISHED PRECONDITION_FAILED Rejected VALUE_INVALID without_own_code"),
        "netops_core.domain": "Role",
        "netops_core.host": "CiscoExecution current_host",
        "time": "monotonic",
    }),
    "adapter/exec_ios_vlan.py": _cs_rule("re", {
        ".": "exec_ios",
        "..plan": "ios",
        "netops_core.api": "OBJECT_IN_USE OUTSIDE_PROFILE Rejected",
    }),
    "adapter/exec_nxos.py": _cs_rule(
        "datetime hashlib ipaddress json netops_core.plugins.cs.adapter.cisco_endpoint_neighbors "
         "netops_core.plugins.cs.adapter.cisco_forwarding_guard "
         "netops_core.plugins.cs.adapter.cisco_identity netops_core.plugins.cs.adapter.nxos_clear "
         "netops_core.plugins.cs.plan.cisco_acl_objects netops_core.plugins.cs.plan.cisco_port_settings "
         "netops_core.plugins.cs.plan.cisco_routing netops_core.plugins.cs.plan.cisco_vrf_profiles "
         "netops_core.plugins.cs.plan.nxos netops_core.plugins.cs.plan.nxos_overlay_profiles re time", {
        "..disclosure": "secret_syntax_cisco",
        "__future__": "annotations",
        "netops_core": "firmware_warnings jsontext",
        "netops_core.api": (
            "ANSWER_UNREADABLE DEVICE_STATE_CHANGED PRECONDITION_FAILED Rejected SnapshotRejected"),
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
        "netops_core.plan_state": "_refuse_clear",
    }),
    "adapter/family_cisco_apply.py": _cs_rule("", {
        ".": "cisco_maintenance cisco_restore exec_ios",
        "..plan": (
            "cisco_bgp_profiles cisco_capture_profiles cisco_port_settings cisco_routing "
             "cisco_snmp_profile ios"),
        "__future__": "annotations",
        "netops_core.api": "Rejected",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
    }),
    "adapter/family_cisco_build_commands.py": _cs_rule("", {
        ".": "cisco_identity",
        "..plan": "cisco_port_settings cisco_routing cisco_snmp_vacm ios nxos",
        "__future__": "annotations",
        "netops_core.api": "DEVICE_STATE_CHANGED Rejected STATE_UNREADABLE",
    }),
    "adapter/family_cisco_build_document.py": _cs_rule("", {
        "..plan": "cisco_edge_gateway cisco_routing cisco_snmp_vacm ios nxos",
        "__future__": "annotations",
        "netops_core.api": "OUTSIDE_PROFILE Rejected",
    }),
    "adapter/family_cisco_build_input.py": _cs_rule("", {
        ".": "cisco_identity",
        "..plan": (
            "cisco_management_auth cisco_port_auth cisco_port_settings cisco_routing cisco_snmp_profile "
             "cisco_snmp_vacm ios nxos"),
        "..plan.areq": "profiles__CISCO_EXEC_ACTIONS",
        "__future__": "annotations",
        "netops_core.api": "OBJECT_PROTECTED Rejected",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
    }),
    "adapter/family_cisco_build_state.py": _cs_rule("", {
        "..plan": "cisco_tracking_profiles ios nxos",
        "__future__": "annotations",
        "netops_core.api": "ACTION_UNSUPPORTED OUTSIDE_PROFILE Rejected",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
        "netops_core.plan_state": "_without_defaults",
    }),
    "adapter/family_cisco_change.py": _cs_rule("", {
        ".": "exec_nxos ios_cycle",
        "..plan": (
            "cisco_accounts cisco_capture_profiles cisco_management_auth cisco_port_settings "
             "cisco_snmp_profile ios"),
        "__future__": "annotations",
        "netops_core.api": "ANSWER_UNREADABLE DEVICE_STATE_CHANGED Rejected",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
    }),
    "adapter/family_cisco_clear.py": _cs_rule("", {
        ".": "cisco_restore exec_ios exec_nxos family_cisco_dispatch family_cisco_prepare ios_save "
             "nxos_clear",
        "..plan": "cisco_bgp_profiles cisco_capture_profiles cisco_port_auth cisco_routing ios nxos",
        "__future__": "annotations",
        "netops_core.api": "AccessError Rejected",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host role_callback",
    }),
    "adapter/family_cisco_cli.py": _cs_rule("netops_core.plugins.cs.plan.ios", {
        ".": "exec_nxos",
        "..plan": "ios",
        "__future__": "annotations",
    }),
    "adapter/family_cisco_device_access.py": _cs_rule("re", {
        "..plan": "ios ios_acl",
        "__future__": "annotations",
        "netops_core": "vault",
    }),
    "adapter/family_cisco_dispatch.py": _cs_rule("netops_core.plugins.cs.plan.cisco_capture_profiles", {
        ".": "cisco_restore exec_ios exec_ios_vlan exec_nxos ios_save nxos_clear",
        "..plan": "cisco_accounts ios nxos",
        "__future__": "annotations",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
    }),
    "adapter/family_cisco_operations.py": _cs_rule(
        "netops_core.plugins.cs.plan.cisco_edge_gateway netops_core.plugins.cs.plan.cisco_routing "
         "netops_core.plugins.cs.plan.ios", {
        ".": "cisco_restore ios_save nxos_clear",
        "..plan": (
            "cisco_bgp_profiles cisco_capture_profiles cisco_management_auth cisco_port_auth "
             "cisco_routing ios nxos"),
        "__future__": "annotations",
        "netops_core": "__version__ tested",
        "netops_core.api": "Rejected",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
        "netops_core.plan_state": "PLAN_FORMAT",
    }),
    "adapter/family_cisco_prepare.py": _cs_rule("re", {
        ".": "cisco_maintenance cisco_restore exec_ios exec_nxos family_cisco_operations ios_save "
             "nxos_clear",
        "..plan": (
            "cisco_accounts cisco_bgp_profiles cisco_capture_profiles cisco_port_settings cisco_routing "
             "cisco_snmp_profile cisco_snmp_vacm ios nxos"),
        "__future__": "annotations",
        "dataclasses": "dataclass",
        "netops_core.api": "Rejected SNAPSHOT_FIRMWARE_MISMATCH",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
    }),
    "adapter/family_cisco_profile_rules.py": _cs_rule("", {
        "..plan": "cisco_port_settings cisco_snmp_profile",
        "__future__": "annotations",
    }),
    "adapter/family_cisco_recover.py": _cs_rule("", {
        ".": "exec_nxos ios_cycle",
        "..plan": (
            "cisco_accounts cisco_bgp_profiles cisco_capture_profiles cisco_management_auth cisco_routing "
             "cisco_snmp_profile iosxe_wlc_profiles"),
        "__future__": "annotations",
        "netops_core.api": "ADMIN_CONFIGURATION_INVALID AccessError Rejected",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
    }),
    "adapter/family_cisco_return.py": _cs_rule("", {
        ".": "exec_ios",
        "..plan": "cisco_snmp_vacm ios",
        ".family_cisco_dispatch": (
            "IOS_ENROLLMENT_EXPIRY_RESERVE_SECONDS IOS_ENROLLMENT_FINAL_READ_SECONDS "
             "IOS_ENROLLMENT_RESERVE_BY_FIRMWARE IOS_ENROLLMENT_TIMER_WAITS"),
        "__future__": "annotations",
        "netops_core.api": "Rejected",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
    }),
    "adapter/family_cisco_state.py": _cs_rule("", {
        ".": "cisco_identity nxos_clear",
        "..plan": (
            "cisco_accounts cisco_bgp_profiles cisco_capture_profiles cisco_edge_gateway "
             "cisco_management_auth cisco_port_settings cisco_routing cisco_snmp_profile cisco_snmp_vacm "
             "cisco_tracking_profiles ios nxos"),
        "__future__": "annotations",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
    }),
    "adapter/family_cisco_stored.py": _cs_rule(
        "netops_core.plugins.cs.adapter.cisco_maintenance netops_core.plugins.cs.adapter.cisco_restore "
         "netops_core.plugins.cs.adapter.ios_save netops_core.plugins.cs.plan.cisco_accounts "
         "netops_core.plugins.cs.plan.cisco_bgp_profiles "
         "netops_core.plugins.cs.plan.cisco_capture_profiles "
         "netops_core.plugins.cs.plan.cisco_edge_gateway netops_core.plugins.cs.plan.cisco_port_settings "
         "netops_core.plugins.cs.plan.cisco_routing netops_core.plugins.cs.plan.cisco_snmp_profile "
         "netops_core.plugins.cs.plan.cisco_snmp_vacm netops_core.plugins.cs.plan.ios "
         "netops_core.plugins.cs.plan.nxos re", {
        "__future__": "annotations",
        "netops_core.api": "Rejected STATE_UNREADABLE",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
    }),
    "adapter/family_cisco_undo.py": _cs_rule("", {
        ".": "cisco_restore ios_save",
        "..plan": (
            "cisco_accounts cisco_capture_profiles cisco_snmp_profile cisco_snmp_vacm "
             "cisco_tracking_profiles iosxe_wlc_profiles nxos"),
        "__future__": "annotations",
        "netops_core.api": "Rejected",
    }),
    "adapter/family_cisco_verify.py": _cs_rule("", {
        ".": "cisco_identity",
        "..plan": (
            "cisco_edge_gateway cisco_port_settings cisco_routing cisco_snmp_profile "
             "cisco_tracking_profiles ios"),
        "__future__": "annotations",
        "netops_core.api": "Rejected",
    }),
    "adapter/ios_cycle.py": _cs_rule("json", {
        ".": "exec_ios",
        "..plan": "ios",
        "__future__": "annotations",
        "netops_core.api": "ANSWER_UNREADABLE DEVICE_STATE_CHANGED Rejected",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host role_callback",
    }),
    "adapter/ios_port_guard.py": _cs_rule("ipaddress netops_core.plugins.cs.plan.ios re", {
        "__future__": "annotations",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
        "netops_core.plugins.cs.identity.ksys": "IOS_PORT_NAMES",
    }),
    "adapter/ios_save.py": _cs_rule("hashlib netops_core.disclosure.secret_syntax_indented re", {
        "..plan": "ios ios_acl",
        "__future__": "annotations",
        "difflib": "SequenceMatcher",
        "netops_core.api": "Rejected",
        "netops_core.disclosure.secret_syntax_indented": "Masker",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
        "netops_core.secret_classes": "ADMIN_SNAPSHOT_INPUTS SECRET_CLASS_REDACTION_VERSION",
    }),
    "adapter/nxos_clear.py": _cs_rule("hashlib ipaddress re", {
        "__future__": "annotations",
        "dataclasses": "dataclass",
        "netops_core.api": "Rejected",
    }),
    "plan/aplan.py": _cs_rule("", {
        "..adapter": (
            "family_cisco_build_commands family_cisco_build_document family_cisco_build_input "
             "family_cisco_build_state family_cisco_state"),
    }),
    "plan/aread.py": _cs_rule("re", {
        ".": "cisco_routing ios nxos",
        "..adapter": "family_cisco_operations family_cisco_state family_cisco_stored family_cisco_verify",
        "__future__": "annotations",
    }),
    "plan/areq.py": _cs_rule("re", {
        ".": "cisco_accounts cisco_port_settings cisco_routing cisco_snmp_profile ios nxos",
        "..adapter": "cisco_identity family_cisco_profile_rules nxos_clear",
        ".ios": "canonical_address",
        ".nxos": "canonical_address",
        "importlib": "resources",
    }),
    "plan/bindings.py": _cs_rule("", {
        "..": "MANIFEST",
        "pathlib": "Path",
    }),
    "plan/cisco_accounts.py": _cs_rule("re", {
        ".": "cisco_management_auth cisco_port_settings cisco_snmp_profile ios nxos",
        ".cisco_port_settings": "_check_query",
        "dataclasses": "replace",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
    }),
    "plan/cisco_acl_objects.py": _cs_rule("ipaddress re", {
        ".": "ios_acl",
        ".cisco_routing": "IP NAME Row Scope paths prefix read_operational refuse render",
        "__future__": "annotations",
    }),
    "plan/cisco_bfd_profiles.py": _cs_rule("re", {
        ".": "cisco_routing",
        "..adapter": "cisco_forwarding_guard",
    }),
    "plan/cisco_bgp_profiles.py": _cs_rule("ipaddress re", {
        ".": "ios",
        "..adapter": "nxos_clear",
        ".cisco_route_policy": "route_map_clauses",
        ".cisco_routing": (
            "IP NAME NUMBER READ_ERROR Row Scope connected_interface flag ipv4 paths prefix refuse row"),
        "__future__": "annotations",
        "dataclasses": "dataclass",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
    }),
    "plan/cisco_capture_profiles.py": _cs_rule(
        "hashlib ipaddress netops_core.plugins.cs.plan.cisco_routing re", {
        ".": "cisco_port_settings ios nxos",
        "..adapter": "cisco_forwarding_guard exec_ios",
        "dataclasses": "dataclass",
        "netops_core.profile_request": "Request",
    }),
    "plan/cisco_edge_gateway.py": _cs_rule("ipaddress re", {
        ".": "cisco_acl_objects cisco_ios_rib cisco_vrf_profiles ios",
        ".cisco_routing": (
            "INTERFACE IP NAME Row Scope connected_interface flag interface_networks ipv4 paths prefix "
             "protected_interfaces read_operational refuse render row"),
        "__future__": "annotations",
    }),
    "plan/cisco_forwarding_profiles.py": _cs_rule("re", {
        ".": "cisco_port_settings cisco_routing nxos nxos_vlan_usage",
        "..adapter": "cisco_forwarding_guard",
    }),
    "plan/cisco_igp_profiles.py": _cs_rule("ipaddress re", {
        ".cisco_routing": "IP NUMBER Scope flag interface_networks ipv4 paths refuse row",
        "__future__": "annotations",
    }),
    "plan/cisco_ios_rib.py": _cs_rule("ipaddress re", {
        ".": "ios",
        ".cisco_routing": "INTERFACE IP read_operational refuse",
        "__future__": "annotations",
        "dataclasses": "dataclass",
    }),
    "plan/cisco_l2_access.py": _cs_rule("", {
    }),
    "plan/cisco_l2_guard.py": _cs_rule("re", {
        "decimal": "Decimal",
    }),
    "plan/cisco_link_profile.py": _cs_rule("re", {
        "netops_core.api": "Rejected",
    }),
    "plan/cisco_management_auth.py": _cs_rule("re", {
        ".": "cisco_port_settings ios",
        ".cisco_port_settings": "Setting",
        "netops_core.api": "Rejected",
    }),
    "plan/cisco_port_auth.py": _cs_rule("re", {
        ".": "cisco_port_settings ios",
        ".cisco_port_settings": "Setting choices toggle",
        "netops_core.api": "Rejected",
    }),
    "plan/cisco_port_settings.py": _cs_rule("hashlib netops_core.plugins.cs.plan.cisco_port_auth re", {
        ".": "cisco_l2_access cisco_l2_guard cisco_link_profile ios nxos nxos_vlan_usage",
        "..adapter": "cisco_forwarding_guard exec_ios exec_nxos",
        ".ios": "vlan_numbers vlan_text",
        "dataclasses": "dataclass",
        "netops_core.api": "Rejected without_own_code",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
        "netops_core.port_protection": "port_protected",
    }),
    "plan/cisco_qos_profiles.py": _cs_rule("netops_core.plugins.cs.plan.cisco_routing re", {
        "..adapter": "cisco_forwarding_guard",
    }),
    "plan/cisco_route_policy.py": _cs_rule("re", {
        ".cisco_routing": (
            "IP NAME Row Scope connected_interface interface_networks ipv4 paths prefix refuse row"),
        "__future__": "annotations",
    }),
    "plan/cisco_routing.py": _cs_rule("hashlib ipaddress re", {
        ".": (
            "cisco_acl_objects cisco_bfd_profiles cisco_bgp_profiles cisco_capture_profiles "
             "cisco_edge_gateway cisco_forwarding_profiles cisco_igp_profiles cisco_qos_profiles "
             "cisco_route_policy cisco_tracking_profiles cisco_vrf_profiles ios_ap_profile "
             "iosxe_wlc_profiles nxos_overlay_profiles"),
        "..adapter": "cisco_maintenance",
        ".cisco_edge_gateway": "NAT_VFR NAT_VFR_FIELD",
        "__future__": "annotations",
        "dataclasses": "dataclass",
        "functools": "lru_cache",
        "netops_core.api": "Rejected",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
    }),
    "plan/cisco_snmp_profile.py": _cs_rule("hashlib re", {
        ".": "cisco_port_settings cisco_snmp_vacm ios nxos",
        "..adapter": "cisco_identity",
        ".cisco_port_settings": "_check_query",
        "ipaddress": "IPv4Address",
        "netops_core": "__version__",
        "netops_core.api": "Rejected",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
    }),
    "plan/cisco_snmp_vacm.py": _cs_rule("re", {
        ".": "cisco_port_settings ios",
        "collections": "Counter",
        "netops_core.api": "Rejected",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
    }),
    "plan/cisco_tracking_profiles.py": _cs_rule("re", {
        ".cisco_routing": (
            "INTERFACE IP NUMBER Row Scope connected_interface flag interface_networks ipv4 paths prefix "
             "refuse row"),
        "__future__": "annotations",
    }),
    "plan/cisco_vrf_profiles.py": _cs_rule("ipaddress re", {
        ".": "ios",
        ".cisco_routing": (
            "IP NAME NUMBER Scope flag interface_networks paths read_operational refuse render row"),
        "__future__": "annotations",
    }),
    "plan/ios.py": _cs_rule(
        "hashlib ipaddress netops_core.plugins.cs.adapter.cisco_identity "
         "netops_core.plugins.cs.plan.cisco_management_auth netops_core.plugins.cs.plan.cisco_port_auth "
         "netops_core.plugins.cs.plan.cisco_port_settings netops_core.plugins.cs.plan.cisco_routing "
         "netops_core.plugins.cs.plan.ios_acl netops_core.plugins.cs.plan.ios_services re", {
        "__future__": "annotations",
        "dataclasses": "dataclass",
        "netops_core.api": (
            "ACTION_UNSUPPORTED ADMIN_CONFIGURATION_INVALID ANSWER_UNREADABLE ATTRIBUTE_UNSUPPORTED "
             "OBJECT_EXISTS OBJECT_MISSING OUTSIDE_PROFILE Rejected SNAPSHOT_FIRMWARE_MISMATCH "
             "SNAPSHOT_INCOMPLETE SNAPSHOT_UNREADABLE SnapshotRejected VALUE_INVALID"),
        "netops_core.host": "HostUnavailable role_callback",
        "netops_core.plan_state": "CONTROL checked_text port_usage_unreadable",
        "netops_core.port_protection": "IOS_PORT_NAMES",
    }),
    "plan/ios_acl.py": _cs_rule("ipaddress re", {
        ".": "ios",
        "__future__": "annotations",
        "netops_core.api": "Rejected",
    }),
    "plan/ios_ap_profile.py": _cs_rule("re", {
        "..adapter.cisco_restore": "read",
        ".cisco_routing": "NUMBER Row Scope flag paths row",
        "__future__": "annotations",
        "netops_core.api": "Rejected",
    }),
    "plan/ios_services.py": _cs_rule("hashlib ipaddress re", {
        ".": "ios",
        "__future__": "annotations",
        "netops_core.api": "Rejected VALUE_INVALID",
        "netops_core.domain": "Role",
        "netops_core.host": "current_host",
    }),
    "plan/iosxe_wlc_profiles.py": _cs_rule("re", {
        ".": "ios",
        "..adapter.cisco_restore": "read",
        ".cisco_routing": "NUMBER Row Scope flag paths render row",
        "__future__": "annotations",
        "netops_core.api": "Rejected",
        "netops_core.host": "deferred_context",
    }),
    "plan/nxos.py": _cs_rule("hashlib ipaddress re", {
        ".": "cisco_port_settings cisco_routing",
        "..adapter": "cisco_identity",
        ".ios": "vlan_numbers vlan_text",
        "__future__": "annotations",
        "netops_core.api": (
            "ACTION_UNSUPPORTED ANSWER_UNREADABLE ATTRIBUTE_UNSUPPORTED OBJECT_EXISTS OBJECT_MISSING "
             "OUTSIDE_PROFILE Rejected SNAPSHOT_FIRMWARE_MISMATCH SNAPSHOT_INCOMPLETE SNAPSHOT_UNREADABLE "
             "SnapshotRejected VALUE_INVALID"),
        "netops_core.plan_state": "CONTROL checked_text port_usage_unreadable",
    }),
    "plan/nxos_overlay_profiles.py": _cs_rule("re", {
        ".": "cisco_vrf_profiles nxos",
        ".cisco_routing": "NUMBER Scope flag ipv4 paths read_operational refuse render row",
        "__future__": "annotations",
    }),
    "plan/nxos_vlan_usage.py": _cs_rule("re", {
        ".": "nxos",
        ".cisco_port_settings": "reject",
    }),
}
for _file, (_plain, _members) in CS_IMPORTS.items():
    if _file in CS_CONNECTORS:
        _members = _members | CS_HOST | CS_CONNECTORS[_file]
    PATH_RULES[CS + _file] = _plain, _members


# A cisco_layer call is an indirect import. The permission belongs to this caller only.
CS_LAYERS = {
    "src/netops_admin/access.py": ("adapter.aacct",),
    "src/netops_admin/admin_accounts.py": ("adapter.aacct",),
    "src/netops_admin/cli.py": ("adapter.acli",),
    "src/netops_admin/endpoint_neighbors.py": ("adapter.cisco_endpoint_neighbors",),
    "src/netops_admin/engine.py": (
        "plan.aread", "plan.cisco_management_auth", "plan.cisco_port_auth", "plan.cisco_port_settings",
        "plan.cisco_snmp_profile", "plan.cisco_snmp_vacm",
    ),
    "src/netops_admin/engine_build_commands.py": ("plan.aplan",),
    "src/netops_admin/engine_build_document.py": ("plan.aplan",),
    "src/netops_admin/engine_build_input.py": ("plan.aplan",),
    "src/netops_admin/engine_build_state.py": ("plan.aplan",),
    "src/netops_admin/engine_digest.py": ("plan.aplan",),
    "src/netops_admin/engine_operations.py": ("plan.aread",),
    "src/netops_admin/engine_read.py": ("plan.aread",),
    "src/netops_admin/engine_state.py": ("plan.aread",),
    "src/netops_admin/engine_values.py": ("plan.aread",),
    "src/netops_admin/engine_verify.py": ("plan.aread",),
    "src/netops_admin/enrollment.py": ("adapter.aacct",),
    "src/netops_admin/execute_adapters.py": ("adapter.aapply",),
    "src/netops_admin/execute_apply.py": ("adapter.aapply",),
    "src/netops_admin/execute_change.py": ("adapter.aapply",),
    "src/netops_admin/execute_clear.py": ("adapter.aapply",),
    "src/netops_admin/execute_journal.py": ("adapter.aapply",),
    "src/netops_admin/execute_prepare.py": ("adapter.aprep",),
    "src/netops_admin/execute_preview.py": ("adapter.aprep",),
    "src/netops_admin/execute_recover.py": ("adapter.aback",),
    "src/netops_admin/execute_return.py": ("adapter.aback",),
    "src/netops_admin/execute_unblock.py": ("adapter.aback",),
    "src/netops_admin/execute_undo.py": ("adapter.aback",),
    "src/netops_admin/execute_values.py": ("adapter.aapply",),
    "src/netops_admin/gate.py": ("plan.areq",),
    "src/netops_admin/live_admin_builds.py": ("adapter.acli",),
    "src/netops_admin/mcp_server.py": ("adapter.acli",),
    "src/netops_admin/oneshot.py": ("adapter.aback",),
    "src/netops_admin/plugin_host.py": ("adapter.family_cisco_return", "plan.ios"),
    "src/netops_admin/port_guard.py": ("adapter.aacct", "adapter.ios_port_guard"),
    "src/netops_admin/prediction.py": ("adapter.aprep",),
    "src/netops_admin/profiles.py": ("plan.areq",),
    "src/netops_admin/state.py": ("plan.aread",),
    "src/netops_admin/switch_accounts.py": (
        "plan.cisco_accounts", "plan.cisco_management_auth", "plan.cisco_snmp_profile",
    ),
}

for _family in (LINUX, RUCKUS):
    FILE_RULES.update(_family.file_rules(PLANNING_MODULES, EXECUTION_MODULES, ACLI_ERROR))
    PATH_RULES.update(_family.path_rules(PLANNING_MODULES, EXECUTION_MODULES))


def _inherited(originals):
    """The union of the rules of the original files."""
    modules, allowed = set(), {}
    for original in originals:
        found, extra = PATH_RULES.get("src/netops_admin/" + original, FILE_RULES.get(original, (PLANNING_MODULES, {})))
        modules |= found
        for module, names in extra.items():
            allowed[module] = allowed.get(module, frozenset()) | names
    return frozenset(modules), allowed


FILE_RULES.update({part: _inherited(originals) for part, originals in ORIGINS.items()})
# The state object that build_plan_with_operation passes between its steps.
FILE_RULES["engine_build.py"][1]["types"] = frozenset(("SimpleNamespace",))
FORBIDDEN_NAMES = frozenset(("eval", "exec", "compile", "__import__", "breakpoint"))
FORBIDDEN_ATTRIBUTES = frozenset(("system", "popen", "spawnv", "spawnve", "execv", "execve", "fork"))
PLATFORMS = frozenset(("fortios", "exos", "eos", "ios", "iosxe", "fortiadc", "nxos", "junos", "ruckus", "fabric_engine",
                       "ruckus_zoneflex", "linux"))


DOCUMENTATION_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)
DOCUMENTATION_IPV6 = (ipaddress.ip_network("2001:db8::/32"),)
IPV6_IDENTIFYING_GROUPS = 3
ALLOWED_DOMAINS = ("example.invalid", "example.com", "example.net", "example.org")
RELEASE_ALLOWED_DOMAINS = ALLOWED_DOMAINS + (
    "arista.com",
    "cisco.com",
    "cyclonedx.org",
    "debian.org",
    "docker.com",
    "extremenetworks.com",
    "fortinet.com",
    "github.com",
    "juniper.net",
    "opencontainers.org",
    "pypi.org",
    "python.org",
    "readthedocs.io",
    "sigstore.dev",
)
RESERVED_TLDS = frozenset(("example", "invalid", "test", "localhost"))
ALLOWED_LITERALS = frozenset((
    # firmware, BootROM and diagnostics version strings of the golden EXOS captures look like addresses
    "33.7.1.6", "33.6.1.14", "1.3.6.1", "aa:bb:cc:dd:ee:ff", "1.0.1.9", "2.0.0.6", "255.255.255.255", "31.7.3.37", "32.6.2.68",
))
DOCUMENTATION_MAC_PREFIX = "00:00:5e:00:53:"

IPV4_PATTERN = re.compile(
    r"(?<![0-9A-Za-z.])([0-9]{1,3}(?:\.[0-9]{1,3}){3})(?![0-9A-Za-z]|\.[0-9])"
)
IPV6_PATTERN = re.compile(
    r"(?<![0-9A-Za-z:.])([0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})(?![0-9A-Za-z:]|\.[0-9])"
)
MAC_PATTERN = re.compile(
    r"(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Za-z:])"
)
DOMAIN_PATTERN = re.compile(
    r"(?<![0-9A-Za-z._-])"
    r"([0-9A-Za-z](?:[0-9A-Za-z-]*[0-9A-Za-z])?(?:\.[0-9A-Za-z](?:[0-9A-Za-z-]*[0-9A-Za-z])?)+)"
    r"(?![0-9A-Za-z_-]|\.[0-9A-Za-z])"
)
PRIVATE_MARKERS = (
    re.compile(r"/workspace(?:/|$)", re.IGNORECASE),
    re.compile(r"/(?:work|out)(?:/|$)", re.IGNORECASE),
    re.compile(r"/home/[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?(?:/|$)", re.IGNORECASE),
    re.compile(r"/Users/[A-Za-z0-9](?:[A-Za-z0-9._-]{0,61}[A-Za-z0-9])?(?:/|$)"),
    re.compile(r"[A-Za-z]:\\Users\\", re.IGNORECASE),
    re.compile(r"/root/\.[a-z]", re.IGNORECASE),
    re.compile(r"~[a-z][a-z0-9._-]{1,31}/", re.IGNORECASE),
    re.compile(r"\brpi(?:[-_ ]?\d+)?[-_]?[a-z]{3,}\b", re.IGNORECASE),
    re.compile(r"\braspberry(?:\s+|[-_]+)pi\b", re.IGNORECASE),
    re.compile(r"\b(?:home|local|personal|private)[-_ ]+lab\b", re.IGNORECASE),
    re.compile(r"\bcodex\b", re.IGNORECASE),
    re.compile(r"\bopenai\b", re.IGNORECASE),
    re.compile(r"\bchatgpt\b", re.IGNORECASE),
    re.compile(r"\bclaude\b", re.IGNORECASE),
    re.compile(r"\banthropic\b", re.IGNORECASE),
)
CREDENTIAL_MARKERS = (
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{10,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bssh-(?:ed25519|rsa|dss) AAAA[0-9A-Za-z+/]{40,}"),
)
PEM_MARKER_PATTERN = re.compile(r"BEGIN[ A-Z0-9]*PRIVATE KEY")
PEM_END_PATTERN = re.compile(r"END[ A-Z0-9]*PRIVATE KEY")
PEM_PAYLOAD_PATTERN = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
PEM_WINDOW = 200

KNOWN_TLDS = frozenset(
    (
        "com", "net", "org", "edu", "gov", "mil", "int", "info", "biz", "name", "pro",
        "mobi", "asia", "tel", "travel", "jobs", "coop", "aero", "museum", "cat",
        "io", "ai", "dev", "app", "cloud", "online", "site", "store", "shop", "tech",
        "systems", "network", "email", "digital", "solutions", "services", "software",
        "agency", "company", "group", "center", "expert", "works", "team", "zone",
        "link", "click", "space", "website", "host", "domains", "media", "news",
        "xyz", "top", "live", "life", "world", "today", "blog", "wiki", "page",
        "eu", "cz", "sk", "de", "at", "pl", "hu", "si", "hr", "ro", "bg", "ua",
        "uk", "ie", "fr", "it", "es", "pt", "nl", "be", "lu", "ch", "li",
        "se", "no", "dk", "fi", "is", "ee", "lv", "lt", "ru", "by", "kz",
        "us", "ca", "mx", "br", "ar", "cl", "co", "pe",
        "au", "nz", "jp", "cn", "hk", "tw", "kr", "sg", "my", "th", "vn", "id", "in",
        "il", "tr", "ae", "sa", "za", "eg", "ng", "ke",
        "tv", "me", "cc", "ws", "fm", "gg", "je", "im", "sh", "st", "to", "nu",
        "local", "lan", "intranet", "internal", "home", "corp", "arpa", "onion",
    )
)
FILE_SUFFIXES = frozenset(
    (
        "conf", "config", "cfg", "ini", "toml", "yaml", "yml", "json", "jsonl", "xml",
        "py", "pyc", "pyi", "sh", "bash", "ps1", "bat", "js", "ts", "css", "html", "htm",
        "md", "rst", "txt", "log", "csv", "tsv", "sql", "db", "sqlite", "lock", "sum",
        "tar", "gz", "bz2", "xz", "zip", "tgz", "bak", "tmp", "swp", "out", "err",
        "pem", "crt", "cer", "der", "key", "pub", "csr", "sig", "asc",
        "png", "jpg", "jpeg", "gif", "svg", "pdf", "bin", "img", "iso", "diff", "patch",
        "orig", "rej", "in", "env", "example", "sample", "tmpl", "tpl", "j2", "lst",
    )
)


def _ipv4_verdict(candidate: str):
    try:
        address = ipaddress.IPv4Address(candidate)
    except ValueError:
        return None
    for network in DOCUMENTATION_NETWORKS:
        if address in network:
            return True
    value = int(address)
    inverted = (~value) & 0xFFFFFFFF
    if (inverted & (inverted + 1)) == 0:
        return True
    if (value & (value + 1)) == 0:
        return True
    return False


def _suspect_domain(candidate: str, allowed_domains=ALLOWED_DOMAINS) -> bool:
    lowered = candidate.lower()
    labels = lowered.split(".")
    if len(labels) < 2:
        return False
    top = labels[-1]
    if not top.isascii() or not top.isalpha():
        return False
    if top in RESERVED_TLDS:
        return False
    if top in FILE_SUFFIXES:
        return False
    if top not in KNOWN_TLDS and not 2 <= len(top) <= 6:
        return False
    for allowed in allowed_domains:
        if lowered == allowed or lowered.endswith("." + allowed):
            return False
    return True


def _pem_material(lines, index: int) -> bool:
    for offset in range(index, min(len(lines), index + PEM_WINDOW)):
        if PEM_PAYLOAD_PATTERN.search(lines[offset]):
            return True
        if offset > index and PEM_END_PATTERN.search(lines[offset]):
            return False
    return False


def role_rule_errors() -> list:
    """No import table may admit another role: the shared code of the roles belongs to Core."""
    tables = [(name, (*sorted(modules), *allowed)) for rules in (FILE_RULES, PATH_RULES)
              for name, (modules, allowed) in rules.items()]
    return ["the import rule of %s admits another role: %s" % (name, module)
            for name, admitted in tables for module in admitted if module.partition(".")[0] in OTHER_ROLES]


def _own(module: str) -> bool:
    return module == PACKAGE or module.startswith(PACKAGE + ".")


def _rules(relative: str):
    name = relative.rsplit("/", 1)[-1]
    # A new Cisco module gets no role permissions by its basename.
    by_name = {} if relative.startswith(CS) else FILE_RULES
    modules, extra = PATH_RULES.get(relative, by_name.get(name, (PLANNING_MODULES, {})))
    if relative.startswith(CS):
        return modules, extra
    allowed_from = {key: set(value) for key, value in PLANNING_FROM.items()}
    for key, value in extra.items():
        allowed_from.setdefault(key, set()).update(value)
    file = relative.removeprefix("src/netops_admin/")
    files = {file, *ORIGINS.get(file, ())}
    for plugin, layers in ((XT, XT_WRITE_IMPORTS), (LX, LINUX.LAYERS), (RU, RUCKUS.LAYERS)):
        for caller, layer, members in layers:
            if caller in files:
                allowed_from.setdefault(plugin + "." + layer, set()).update(members)
    for callers, plugin, layer, members in RESERVED_LAYERS:
        if file in callers:
            allowed_from.setdefault(plugin + "." + layer, set()).update(members)
    return modules, allowed_from


def _xt(module: str) -> bool:
    return module == XT or module.startswith(XT + ".")


def _accessor(module: str):
    """The plugin_host function that serves a module of a plugin, None for any other module."""
    return next((name for name, (plugin, _) in ACCESSORS.items()
                 if module == plugin or module.startswith(plugin + ".")), None)


@lru_cache
def _registry_layers() -> set[str]:
    path = ROOT.parent / "netops-core/src/netops_core/plugins/xt/__init__.py"
    tree = ast.parse(path.read_bytes(), filename=str(path))
    lookup = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "module")
    layers = set()
    for branch in ast.walk(lookup):
        match branch:
            case ast.If(test=ast.Compare(left=ast.Name(id="name"), ops=[ast.Eq()],
                                         comparators=[ast.Constant(value=str(name))])):
                layers.add(name)
    return layers


def _bindings(nodes):
    for node in nodes:
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                if isinstance(target, ast.Name):
                    yield target, node.value


@lru_cache(maxsize=8)
def _error_pairs(source: str):
    """Read the checked tree's table without executing the Admin host."""
    pairs, errors = set(), []
    for target, table in _bindings(ast.parse(source).body):
        if target.id != "ERROR_PAIRS":
            continue
        if not isinstance(table, (ast.Tuple, ast.List)):
            errors.append(f"plugin_host.py:{target.lineno} ERROR_PAIRS must be a literal table")
            continue
        for row in table.elts:
            match row:
                case ast.Tuple(elts=[ast.Constant(value=str(layer)), ast.Constant(value=str(member)), _]):
                    if layer not in _registry_layers():
                        errors.append(f"plugin_host.py:{row.lineno} ERROR_PAIRS has no registry branch for {layer!r}")
                    pairs.add((layer, member))
                case _:
                    errors.append(f"plugin_host.py:{row.lineno} ERROR_PAIRS needs a literal layer and member")
    return frozenset(pairs), tuple(errors)


# These two existing FortiOS contexts predate the Extreme method boundary.
# Match their full syntax so no other blocks in either file are exempt.
_FORTIOS_CONTEXTS = {
    "src/netops_admin/access.py": """with plugin_host.converting(), _read.fortios_context(shell, domain):
    yield""",
    "src/netops_admin/secret_object.py": """with plugin_host.converting():
    try:
        return plugin_host.native('admin.secret_object')._checked_bundle(bundle, plan)
    except _ft.VaultValueInPlan as exc:
        raise VaultValueInPlan(exc.reasons, reason_codes=exc.reason_codes, reason_details=exc.reason_details) from None""",
}


def _conversion_errors(relative, tree):
    """The role handles errors only after leaving the plugin method call."""
    for node in ast.walk(tree):
        if not isinstance(node, ast.With):
            continue
        for item in node.items:
            match item.context_expr:
                case ast.Call(func=ast.Attribute(value=ast.Name(id="plugin_host"), attr="converting")):
                    pass
                case _:
                    continue
            if (len(node.items) != 1 or len(node.body) != 1
                    or not isinstance(node.body[0], (ast.Assign, ast.AnnAssign, ast.Expr, ast.Return))
                    or not any(isinstance(part, ast.Call) for part in ast.walk(node.body[0]))):
                if ast.unparse(node) == _FORTIOS_CONTEXTS.get(relative):
                    continue
                yield f"{relative}:{node.lineno} conversion block needs one simple statement with a call"


def _xt_handler_errors(relative, tree, pairs):
    """An unchanged exception such as Fabric Engine Refused keeps its identity across the boundary."""
    bindings = {}
    for target, value in _bindings(ast.walk(tree)):
        match value:
            case ast.Call(func=ast.Name(id=accessor) | ast.Attribute(attr=accessor),
                          args=[ast.Constant(value=str(name))], keywords=[]) if accessor in ACCESSORS:
                bindings[target.id] = accessor, name
    if not bindings:
        return
    from netops_core import api, registry

    for handler in ast.walk(tree):
        if not isinstance(handler, ast.ExceptHandler) or handler.type is None:
            continue
        for item in ast.walk(handler.type):
            if not (isinstance(item, ast.Attribute) and isinstance(item.value, ast.Name)
                    and item.value.id in bindings):
                continue
            accessor, name = bindings[item.value.id]
            extreme = accessor == "xt_layer"
            try:
                if extreme and name not in _registry_layers():
                    raise KeyError(name)
                module = registry.layer(api.Family[ACCESSORS[accessor][1]], name)
            except KeyError:
                yield f"{relative}:{handler.lineno} unknown registry layer {name!r}"
                continue
            kind = getattr(module, item.attr, None)
            if (extreme and (name, item.attr) in pairs) or (isinstance(kind, type) and issubclass(kind, api.PluginError)):
                yield f"{relative}:{handler.lineno} catches converted error {ast.unparse(item)}"


def _layer_errors(relative: str, tree: ast.AST, allowed_from: dict, accessor: str) -> list:
    """Each plugin_host.xt_layer("<layer>") call checked as the import it stands for (see XT); any other use of
    xt_layer (a layer name that is not a string literal, a reference without a call, an import under another name)
    fails closed. The same holds for the other ACCESSORS."""
    errors = []
    calls, taken = set(), {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            calls.add(id(node.func))
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Call):
            taken[id(node.value)] = node.attr
        elif isinstance(node, ast.ImportFrom):
            errors.extend("%s:%d imports %s under another name" % (relative, node.lineno, accessor)
                          for alias in node.names if alias.name == accessor and alias.asname not in (None, accessor))
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Name) and node.id == accessor
                or isinstance(node, ast.Attribute) and node.attr == accessor):
            continue
        if id(node) not in calls:
            errors.append("%s:%d uses %s outside a call" % (relative, node.lineno, accessor))
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and (getattr(node.func, "id", None) == accessor
                                                or getattr(node.func, "attr", None) == accessor)):
            continue
        argument = node.args[0] if len(node.args) == 1 and not node.keywords else None
        if not (isinstance(argument, ast.Constant) and isinstance(argument.value, str) and argument.value):
            errors.append("%s:%d calls %s without one literal layer name" % (relative, node.lineno, accessor))
            continue
        if accessor == "cisco_layer":
            if argument.value not in CS_LAYERS.get(relative, ()):
                errors.append(f"{relative}:{node.lineno} unreviewed Cisco layer {argument.value!r}")
            continue
        layer = ACCESSORS[accessor][0] + "." + argument.value
        module, name = (layer, taken[id(node)]) if id(node) in taken else layer.rsplit(".", 1)
        if name not in allowed_from.get(module, set()):
            errors.append("%s:%d takes %s from %s through %s(%r)"
                          % (relative, node.lineno, name, module, accessor, argument.value))
    return errors


def _registry_layer_errors(relative: str, tree: ast.Module) -> list:
    """Bind the registry function to the reviewed caller, family and argument."""
    errors = []
    calls = {}
    if relative == "src/netops_admin/plugin_host.py":
        calls = {name: f"layer(api.Family.{family}, name)" for name, (_, family) in ACCESSORS.items()}
        calls["_xt_module"] = calls.pop("xt_layer")
        calls["family_layer"] = "layer(family, name)"
        calls.update(_xt_bindings="layer(api.Family.EXTREME, 'adapter.bindings')",
                     _ft_actions="layer(api.Family.FORTINET, 'adapter.actions')")
    elif relative == "src/netops_admin/changeset/model.py":
        calls = dict.fromkeys(("eligibility", "check_trunk_addition"), "registry.layer(Family.CISCO, 'adapter.acli')")

    direct_calls = {node.func for node in ast.walk(tree) if isinstance(node, ast.Call)}

    def visit(node, allowed=None):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            allowed = None
        if isinstance(node, ast.ImportFrom) and node.module == "netops_core.registry":
            if any(a.name == "layer" and (not allowed or a.asname) for a in node.names):
                errors.append(f"{relative}:{node.lineno} imports layer outside xt_layer or reviewed host lookup")
        if (isinstance(node, ast.Attribute) and node.attr == "layer" and node not in direct_calls
                or relative == "src/netops_admin/plugin_host.py" and isinstance(node, ast.Name)
                and node.id == "layer" and isinstance(node.ctx, ast.Load) and node not in direct_calls):
            errors.append(f"{relative}:{node.lineno} uses layer outside a call")
        if isinstance(node, ast.Call) and (getattr(node.func, "id", None) == "layer"
                                          or getattr(node.func, "attr", None) == "layer"):
            if ast.unparse(node) != allowed:
                errors.append(f"{relative}:{node.lineno} calls layer outside xt_layer or reviewed registry lookup")
        for child in ast.iter_child_nodes(node):
            visit(child, bodies.get(child, allowed))

    bodies = {statement: calls[node.name] for node in tree.body if isinstance(node, ast.FunctionDef)
              and node.name in calls for statement in node.body}
    visit(tree)
    return errors


@lru_cache(maxsize=512)
def _file_import_errors(relative: str, source: str, pairs: frozenset) -> tuple[str, ...]:
    errors = []
    modules, allowed_from = _rules(relative)
    tree = ast.parse(source, filename=relative)
    plugin = relative.startswith("netops_core/plugins/")
    cisco = relative.startswith(CS)
    if not plugin or cisco:
        # The exact per-path imports below also cover every plugin dependency.
        CS_SOURCES.check(tree, Path(relative), errors)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in modules and (plugin or not _own(alias.name)):
                    errors.append("%s:%d imports %s" % (relative, node.lineno, alias.name))
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if cisco:
                module = "." * node.level + module
            accessor = None if node.level or cisco else _accessor(module)
            if accessor:
                # The allowances admit calls of the accessor only; the role never imports the plugin.
                errors.extend("%s:%d imports %s from %s (%s only through plugin_host.%s)"
                              % (relative, node.lineno, alias.name, module,
                                 "the Extreme plugin" if accessor == "xt_layer" else "the plugin", accessor)
                              for alias in node.names)
                continue
            if plugin and node.level > 2:
                errors.append(f"{relative}:{node.lineno} imports outside its plugin")
            if not cisco and (node.level or (not plugin and _own(module)) or module in modules):
                continue
            allowed = allowed_from.get(module, set())
            for alias in node.names:
                if alias.name not in allowed:
                    errors.append("%s:%d imports %s from %s" % (relative, node.lineno, alias.name, module))
        elif isinstance(node, ast.Name) and node.id in FORBIDDEN_NAMES:
            errors.append("%s:%d uses %s" % (relative, node.lineno, node.id))
        elif isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_ATTRIBUTES:
            errors.append("%s:%d calls %s" % (relative, node.lineno, node.attr))
    errors.extend(_registry_layer_errors(relative, tree))
    for accessor in ACCESSORS:
        errors.extend(_layer_errors(relative, tree, allowed_from, accessor))
    errors.extend(_xt_handler_errors(relative, tree, pairs))
    errors.extend(_conversion_errors(relative, tree))
    return tuple(errors)


def import_errors(root: Path = ROOT) -> list:
    # Tests edit temporary copies of the tree. Base reuse on source contents
    # and relative paths, which also determine the import rules.
    package = root / "src" / PACKAGE
    host = package / "plugin_host.py"
    result = role_rule_errors()
    role_paths = list(CS_SOURCES.sources(root, sorted(package.rglob("*.py")), result))
    pairs, errors = _error_pairs(host.read_text(encoding="utf-8")) if host in role_paths else (frozenset(), ())
    result.extend(errors)
    core = root.parent / "netops-core/src"
    targets = CS_SOURCES.plugin_sources(core.parent, ("adapter", "plan"), result)
    for path in (*role_paths, *targets):
        relative = path.relative_to(root if path.is_relative_to(root) else core).as_posix()
        try:
            result.extend(_file_import_errors(relative, path.read_text(encoding="utf-8"), pairs))
        except (OSError, UnicodeError, SyntaxError) as error:
            result.append(f"{relative} is unreadable or not valid Python: {error}")
    for relative in sorted(SWITCHES.PATHS.values()):
        path = core / relative
        if not path.is_file():
            result.append(f"missing Admin plugin module: {relative}")
            continue
        result.extend(_file_import_errors(relative, path.read_text(encoding="utf-8"), pairs))
    return result


def profile_errors(root: Path = ROOT) -> list:
    sys.path.insert(0, str(root / "src"))
    try:
        from netops_admin import profiles
        loaded = profiles.load_profiles()
    except Exception as exc:
        return ["profiles do not load: %s" % exc]
    errors = []
    if not loaded:
        errors.append("no profile is shipped")
    for platform, table in loaded:
        if platform not in PLATFORMS:
            errors.append("profile %s %s has no adapter" % (platform, table))
    return errors


def _documented_ipv6(candidate: str):
    try:
        address = ipaddress.IPv6Address(candidate)
    except ValueError:
        return None
    if address.is_loopback or address.is_unspecified:
        return True
    for network in DOCUMENTATION_IPV6:
        if address in network:
            return True
    if address.is_private:
        return False
    groups = [(int(address) >> shift) & 0xFFFF for shift in range(112, -1, -16)]
    return sum(1 for group in groups if group) < IPV6_IDENTIFYING_GROUPS


def _documented_ipv4(candidate: str):
    try:
        address = ipaddress.IPv4Address(candidate)
    except ValueError:
        return None
    if address.is_loopback or address.is_unspecified:
        return True
    return _ipv4_verdict(candidate)


def _release_text_errors(relative: str, text: str, domains: bool) -> list:
    errors = []
    lines = text.splitlines()
    for number, line in enumerate(lines, start=1):
        for match in IPV4_PATTERN.finditer(line):
            candidate = match.group(1)
            if candidate in ALLOWED_LITERALS:
                continue
            if _documented_ipv4(candidate) is False:
                errors.append(
                    "%s:%d holds an address outside the RFC 5737 documentation ranges: %s"
                    % (relative, number, candidate)
                )
        for match in IPV6_PATTERN.finditer(line):
            candidate = match.group(1)
            if _documented_ipv6(candidate) is False:
                errors.append(
                    "%s:%d holds an IPv6 address outside 2001:db8::/32: %s"
                    % (relative, number, candidate)
                )
        for match in MAC_PATTERN.finditer(line):
            value = match.group(0).lower()
            if value in ALLOWED_LITERALS or value.startswith(DOCUMENTATION_MAC_PREFIX):
                continue
            errors.append("%s:%d holds a MAC address: %s" % (relative, number, match.group(0)))
        if domains:
            for match in DOMAIN_PATTERN.finditer(line):
                candidate = match.group(1)
                if _suspect_domain(candidate, RELEASE_ALLOWED_DOMAINS):
                    errors.append(
                        "%s:%d holds a domain name outside the allowed documentation domains: %s"
                        % (relative, number, candidate)
                    )
        for marker in PRIVATE_MARKERS:
            if marker.search(line):
                errors.append("%s:%d holds a private marker" % (relative, number))
                break
        for marker in CREDENTIAL_MARKERS:
            if marker.search(line):
                errors.append("%s:%d holds credential-shaped material" % (relative, number))
                break
        if PEM_MARKER_PATTERN.search(line) and _pem_material(lines, number - 1):
            errors.append(
                "%s:%d holds a private key block carrying base64 key material"
                % (relative, number)
            )
    return errors


GATE_ORDER = ("imports", "profiles")
GATES = {
    "imports": import_errors,
    "profiles": profile_errors,
}


def check(root: Path) -> dict:
    return {name: GATES[name](root) for name in GATE_ORDER}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=ROOT)
    arguments = parser.parse_args()
    root = arguments.root.resolve()
    if not root.is_dir():
        print("gate_root=failed detail=root is not a directory: %s" % root)
        print("admin_gates=failed")
        return 2
    results = check(root)
    failed = False
    for name in GATE_ORDER:
        errors = results[name]
        if not errors:
            print("gate_%s=passed" % name)
            continue
        failed = True
        for error in errors:
            print("gate_%s=failed detail=%s" % (name, error))
    print("admin_gates=%s" % ("failed" if failed else "passed"))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
