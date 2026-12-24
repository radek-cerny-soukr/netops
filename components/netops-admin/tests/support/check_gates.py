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


LINUX = _family_gates("gates_linux")
RUCKUS = _family_gates("gates_ruckus")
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
ACCESSORS = {"xt_layer": (XT, "EXTREME"), "lx_layer": (LX, "LINUX"), "ru_layer": (RU, "RUCKUS")}
XT_MANAGEMENT_EXOS = {XT + ".audit": frozenset(("management_exos",))}
XT_FABRIC_ENGINE = {XT + ".identity": frozenset(("fabric_engine",))}
XT_FABRIC_PLANNERS = {XT + ".plan": frozenset(("fabric_engine_l2", "fabric_engine_l3"))}
# Only the former write-layer imports and their individual members.
XT_WRITE_IMPORTS = (
    ("cli.py", "plan", ("exos_poe",)),
    ("eos_cycle.py", "plan", ("exos_poe",)),
    ("ios_cycle.py", "plan", ("exos_poe",)),
    ("oneshot.py", "plan", ("exos_poe",)),
    ("access.py", "plan.fabric_engine_fabric", ("ISIS_CONFIRMATION", "ISIS_DISABLE_WARNING", "ISIS_ENABLE")),
    ("engine.py", "plan", ("fabric_engine_admin",)),
    ("enrollment.py", "plan", ("fabric_engine_enrollment",)),
    ("execute.py", "plan", ("exos_aaa", "exos_acl", "exos_poe", "exos_secrets", "exos_services",
                            "fabric_engine_accounts",
                            "fabric_engine_admin", "fabric_engine_enrollment", "fabric_engine_pair")),
    ("legacy.py", "plan", ("fabric_engine_fabric", "fabric_engine_pair")),
    ("mcp_server.py", "plan", ("exos_poe", "fabric_engine_pair")),
    ("profiles.py", "plan", ("exos_aaa", "fabric_engine_accounts", "fabric_engine_fabric", "fabric_engine_services")),
    ("readiness.py", "plan.fabric_engine_fabric", ("PAIR_PROFILES",)),
    ("access.py", "adapter", ("exec_fabric_engine", "fabric_engine_save")),
    ("access.py", "adapter.exec_fabric_engine", ("_require_config_commands",)),
    ("access.py", "adapter.fabric_engine_save", ("read",)),
    ("access.py", "adapter.backup_fabric_engine", ("read_startup",)),
    ("cli.py", "adapter", ("backup_exos", "backup_fabric_engine", "exos_maintenance", "exos_restore",
                           "fabric_engine_restore")),
    ("engine.py", "adapter", ("exos_save",)),
    ("enrollment.py", "adapter", ("fabric_engine_save",)),
    ("execute.py", "adapter", ("backup_fabric_engine", "exec_exos", "exec_exos_acl", "exec_fabric_engine",
                               "exos_maintenance", "exos_restore", "exos_save", "fabric_engine_execution",
                               "fabric_engine_restore", "fabric_engine_save")),
    ("legacy.py", "adapter", ("exos_save", "fabric_engine_save")),
    ("legacy.py", "adapter.exos_save", ("exos_syntax",)),
    ("legacy.py", "adapter.fabric_engine_save", ("voss",)),
    ("readiness.py", "adapter", ("fabric_engine_save",)),
    ("audit_gate.py", "plan", ("exos", "exos_vlan_vr")),
    ("audit_gate.py", "audit.management_exos", ("declarations",)),
    ("engine.py", "plan", ("exos_services", "exos_aaa", "exos_acl", "exos", "exos_g44", "exos_g46", "membership")),
    ("prediction.py", "plan", ("exos_acl", "exos", "exos_g44", "exos_g46", "membership")),
    ("readiness.py", "plan", ("exos",)),
    ("request.py", "plan.exos", ("canonical_address",)),
    ("request.py", "plan.membership", ("PORT_NUMBER",)),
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
    # The adapter of the Admin role to the Core registry (1.0.24): the role imports Core, never the reverse; no I/O.
    "legacy.py": (PLANNING_MODULES, {
        "collections.abc": frozenset(("Callable", "Mapping")),
        "types": frozenset(("MappingProxyType",)),
        "netops_core": frozenset(("legacy",)),
        "netops_core.profile_request": frozenset(("BATCH", "ProfileBatch", "Request")),
        "netops_core.api": frozenset(("CapabilityKind", "MissingOperation", "PluginResources")),
        "netops_core.domain": frozenset(("Operation", "Role")),
        "netops_core.registry": frozenset(("Registry",)),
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
    # the vault values of one write are tagged (HMAC-SHA256) and resolved in the transport; the
    # module reads no device and no file itself (the access reads the vault entry)
    "fortios_secrets.py": (PLANNING_MODULES | {"hmac"}, {}),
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
            "netops_core.sftp": frozenset(("FABRIC_ENGINE_CONFIG_PATH",)),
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
    # Operator-only Junos export and restore (JUNOS-CONFIG): pinned SSH exec reads and one interactive configuration session.
    "backup_junos.py": (PLANNING_MODULES | {"os", "secrets", "time"}, {
        "hmac": frozenset(("compare_digest",)),
        "netops.files": frozenset(("write_private",)),
        "netops_core": frozenset(("hostkey", "session", "ssh", "tested", "vault")),
    }),
    "notify.py": (EXECUTION_MODULES | {"ssl", "urllib.error", "urllib.request", "subprocess"}, {**INPUTS, **VALIDATION}),
    # The image banner of show version through the Core identity interface (the one banner parser; pure text, no I/O).
    # The Switch Engine (EXOS) parser and VLAN/port model of the Extreme plugin.
    "exos.py": (PLANNING_MODULES, {"netops_core.api": frozenset(("Family",)),
                                   "netops_core.identity": frozenset(("image_banners",)),
                                   XT + ".audit": frozenset(("l1_exos", "management_exos"))}),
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
    "exec_eos.py": (EXECUTION_MODULES, {}),
    "exec_ios.py": (EXECUTION_MODULES, {}),
    "exec_junos.py": (EXECUTION_MODULES, {"netops_core.port_protection": frozenset(("vlan_identifier",))}),
    # The NX-OS save diff masks secret values with the shared Cisco dialect rules (pure text rules).
    "exec_nxos.py": (EXECUTION_MODULES, {"netops_core.disclosure": frozenset(("secret_syntax_cisco",))}),
    # Direct pool-member operations poll HA synchronization with a bounded delay.
    "fortiadc.py": (PLANNING_MODULES, {"netops_core": frozenset(("prompt",)),
                                     "time": frozenset(("sleep",))}),
    # The Switch Engine (EXOS) VLAN and port model comes from the Extreme plugin through plugin_host (registry layer
    # audit.management_exos).
    "membership.py": (PLANNING_MODULES, XT_MANAGEMENT_EXOS),
    # These helpers normalize local selector text for policy checks.
    "ios.py": (PLANNING_MODULES, {"netops_core.port_protection": frozenset(("IOS_PORT_NAMES",))}),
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
    "schema_request.py": (PLANNING_MODULES | {"copy"}, {}),
    "exec_schema_fortios.py": (EXECUTION_MODULES, {"netops_core": frozenset(("fortios",))}),
    "schema_runtime.py": (PLANNING_MODULES | {"copy"}, {
        "contextlib": frozenset(("ExitStack",)),
        "netops_core": frozenset(("fortios", "schema")),
    }),
    "schema_policy.py": (PLANNING_MODULES | {"copy"},
                         dict(INPUTS, **{"netops_core": frozenset(("fortios",))})),
    "schema_plan.py": (PLANNING_MODULES | {"copy"}, {
        "netops_core": frozenset(("fortios", "schema")),
    }),
}
PATH_RULES = {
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
    "src/netops_admin/request.py": (PLANNING_MODULES, {
        "netops_core.profile_request": frozenset(("Request", "ProfileBatch")),
    }),
    "src/netops_admin/plugin_host.py": (PLANNING_MODULES | {"functools"}, {
        "collections.abc": frozenset(("MutableMapping",)),
        "contextlib": frozenset(("nullcontext", "contextmanager")),
        "types": frozenset(("ModuleType", "SimpleNamespace")),
        "typing": frozenset(("TYPE_CHECKING", "get_type_hints")),
        "netops_core": frozenset(("api", "rules")),
        "netops_core.api": frozenset(("PluginResources",)),
        "netops_core.domain": frozenset(("Operation", "Role")),
        "netops_core.host": frozenset(("AdminHost", "ConvertingObject", "bind_group", "converting_errors",
                                      "operation_context", "role_service")),
        "netops_core.registry": frozenset(("Registry", "layer")),
        "cryptography.exceptions": frozenset(("InvalidTag",)),
        "cryptography.hazmat.primitives.ciphers.aead": frozenset(("AESGCM",)),
    }),
    "src/netops_admin/changeset/__init__.py": (PLANNING_MODULES, {
        "netops_core.changeset": frozenset(("DOCUMENT_FIELDS", "ID_PATTERN", "MAX_FILE_BYTES", "MAX_STEPS",
                                           "MIN_STEPS", "step_request_id")),
    }),
    "src/netops_admin/changeset/model.py": (PLANNING_MODULES, {
        "netops_core": frozenset(("changeset",)),
        "netops_core.changeset": frozenset(("difference", "input_metadata", "matches", "preview_digest",
                                           "sha", "step_request_id", "text", "undo_digest")),
    }),
    # Cisco planners parse exact thresholds, cache profile dispatch and check protected selectors.
    "src/netops_admin/cisco_l2_guard.py": (PLANNING_MODULES, {"decimal": frozenset(("Decimal",))}),
    "src/netops_admin/cisco_routing.py": (PLANNING_MODULES, {"functools": frozenset(("lru_cache",))}),
    "src/netops_admin/cisco_snmp_vacm.py": (PLANNING_MODULES, {"collections": frozenset(("Counter",))}),
    "src/netops_admin/cisco_port_settings.py": (PLANNING_MODULES, {
        "netops_core.port_protection": frozenset(("port_protected",)),
    }),
    "src/netops_admin/cisco_forwarding_guard.py": (PLANNING_MODULES, {
        "netops_core.port_protection": frozenset(("port_protected",)),
    }),
    "src/netops_admin/eos_identity.py": (PLANNING_MODULES, {
        "base64": frozenset(("b64decode",)), "hmac": frozenset(("compare_digest",)),
    }),
    "src/netops_admin/eos_maintenance.py": (PLANNING_MODULES, {"math": frozenset(("isfinite",))}),
    "src/netops_admin/eos_snmp_user.py": (PLANNING_MODULES, {"hmac": frozenset(("compare_digest",))}),
    # Junos checks public-key encoding and VLAN selectors without opening a transport.
    "src/netops_admin/junos_management_profiles.py": (PLANNING_MODULES | {"base64", "binascii"}, {}),
    "src/netops_admin/junos_platform_profiles.py": (PLANNING_MODULES, {
        "netops_core.port_protection": frozenset(("vlan_identifier",)),
    }),
    # Junos AAA seals the encrypted state for undo and binds its identity to the journal.
    "src/netops_admin/junos_aaa.py": (PLANNING_MODULES | {"hmac"}, {
        "cryptography.exceptions": frozenset(("InvalidTag",)),
        "cryptography.hazmat.primitives.ciphers.aead": frozenset(("AESGCM",)),
        "os": frozenset(("urandom",)),
        "types": frozenset(("SimpleNamespace",)),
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
    # NTP compares the appliance wall clock to Admin UTC using the host time-zone database.
    "src/netops_admin/fortios_ntp.py": (PLANNING_MODULES | {"datetime"}, {
        "zoneinfo": frozenset(("ZoneInfo",)),
    }),
    "src/netops_admin/fortios_path_profiles.py": (PLANNING_MODULES | {"copy"}, {}),
    # Runtime verification interprets device timestamps and rebuilds the request from a stored plan.
    "src/netops_admin/fortios_scoped_actions.py": (PLANNING_MODULES, {
        "datetime": frozenset(("datetime",)),
        "types": frozenset(("SimpleNamespace",)),
        "zoneinfo": frozenset(("ZoneInfo", "ZoneInfoNotFoundError")),
    }),
    "src/netops_admin/fortios.py": (PLANNING_MODULES, {
        "hmac": frozenset(("digest",)),
        "netops_core.fortios": frozenset(("CONFIG_HEADER",)),
    }),
    "src/netops_admin/fortios_tab_admin.py": (PLANNING_MODULES, {"datetime": frozenset(("datetime",))}),
    "src/netops_admin/fortios_tab_webfilter.py": (PLANNING_MODULES, {
        "fnmatch": frozenset(("fnmatchcase",)),
    }),
    "src/netops_admin/fortios_write_scope.py": (PLANNING_MODULES, {
        "netops_core": frozenset(("fortios",)),
    }),
    # FortiOS maintenance validates local backup proof and uses the existing device access.
    "src/netops_admin/fortios_maintenance.py": (PLANNING_MODULES | {"os", "stat", "time"}, {
        "copy": frozenset(("copy",)),
        **VALIDATION,
        "contextlib": frozenset(("ExitStack", "contextmanager")),
        "datetime": frozenset(("datetime", "timezone")),
        "netops_core.session": frozenset(("SessionError",)),
        "uuid": frozenset(("uuid4",)),
    }),
    # The FortiOS restore checks the console proof against UTC and uses the existing device access; HTTPS, the
    # archive encryption and the upload stay in backup.py.
    "src/netops_admin/fortios_restore.py": (PLANNING_MODULES | {"time"}, {
        **VALIDATION,
        "contextlib": frozenset(("ExitStack",)),
        "datetime": frozenset(("datetime",)),
        "hmac": frozenset(("compare_digest",)),
        "netops_core": frozenset(("tested",)),
        "netops_core.session": frozenset(("SessionError",)),
        "uuid": frozenset(("uuid4",)),
    }),
    # Profile evidence validates calendar dates without reading external state.
    "src/netops_admin/profiles.py": (PLANNING_MODULES | {"datetime"}, {
        **XT_FABRIC_PLANNERS,
        "netops_core": frozenset(("platforms",)),
        XT: frozenset(("plan",)),
    }),
    # Doctor derives disclosure coverage from the known identity and the packaged allowlist.
    "src/netops_admin/readiness.py": (PLANNING_MODULES, {
        "netops_core": frozenset(("api", "readiness")),
        "netops_core.disclosure_strict.reporting": frozenset(("disclosure_report",)),
    }),
    # IOS save computes a configuration diff in memory. The IOS and EOS save previews mask secret values with the
    # shared Cisco dialect rules (pure text rules) and name their redaction version.
    "src/netops_admin/ios_save.py": (PLANNING_MODULES, {
        "difflib": frozenset(("SequenceMatcher",)),
        "netops_core.secret_classes": frozenset(("ADMIN_SNAPSHOT_INPUTS", "SECRET_CLASS_REDACTION_VERSION")),
        "netops_core.disclosure": frozenset(("secret_syntax_cisco",)),
    }),
    "src/netops_admin/eos_save.py": (PLANNING_MODULES, {
        "netops_core.secret_classes": frozenset(("ADMIN_SNAPSHOT_INPUTS", "SECRET_CLASS_REDACTION_VERSION")),
        "netops_core.disclosure": frozenset(("secret_syntax_cisco",)),
    }),
    # Operator-only IOS export uses the pinned SSH client and the shared private archive helpers.
    "src/netops_admin/backup_ios.py": (PLANNING_MODULES | {"fcntl", "os"}, {
        "hmac": frozenset(("compare_digest",)),
        "netops_core": frozenset(("hostkey", "legacy_ssh", "ssh", "tested", "vault")),
        "netops.files": frozenset(("write_private",)),
    }),
    # The Fortinet dialog frames commands on the Core PTY supplied by access.py.
    "src/netops_admin/fortinet_cli.py": (PLANNING_MODULES, {
        "time": frozenset(("monotonic",)),
        "netops_core.session": frozenset(("FORTINET_COMMAND_MAX_BYTES", "SessionError", "_FORTINET_CONTEXT", "_FORTINET_REFUSAL",
                                         "_FortinetOutput", "_fortinet_prompt")),
    }),
    # Operator-only EOS export uses the pinned SSH client and the shared private archive helpers.
    "src/netops_admin/backup_eos.py": (PLANNING_MODULES | {"datetime", "fcntl", "os"}, {
        "hmac": frozenset(("compare_digest",)),
        "uuid": frozenset(("uuid4",)),
        "netops_core": frozenset(("hostkey", "ssh")),
        "netops_core.vault": frozenset(("Credential", "VaultError")),
        "netops.files": frozenset(("read_private", "sync_directory", "write_private")),
    }),
    # Operator-only NX-OS export uses pinned SSH and shared private file helpers.
    "src/netops_admin/backup_nxos.py": (PLANNING_MODULES | {"fcntl", "os"}, {
        "hmac": frozenset(("compare_digest",)),
        "netops_core": frozenset(("hostkey", "nxos_config", "ssh")),
        "netops_core.vault": frozenset(("Credential", "VaultError")),
        "netops.files": frozenset(("read_private", "write_private")),
    }),
    # Operator-only IOS XE export uses fixed SSH reads and the shared private archive helpers.
    "src/netops_admin/backup_xe.py": (PLANNING_MODULES | {"fcntl", "os"}, {
        "hmac": frozenset(("compare_digest",)),
        "netops_core": frozenset(("hostkey", "legacy_ssh", "ssh", "vault")),
        "netops.files": frozenset(("write_private",)),
    }),
}
for _family in (LINUX, RUCKUS):
    FILE_RULES.update(_family.file_rules(PLANNING_MODULES, EXECUTION_MODULES, ACLI_ERROR))
    PATH_RULES.update(_family.path_rules(PLANNING_MODULES, EXECUTION_MODULES))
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
    modules, extra = PATH_RULES.get(relative, FILE_RULES.get(name, (PLANNING_MODULES, {})))
    allowed_from = {key: set(value) for key, value in PLANNING_FROM.items()}
    for key, value in extra.items():
        allowed_from.setdefault(key, set()).update(value)
    for caller, layer, members in XT_WRITE_IMPORTS:
        if relative == "src/netops_admin/" + caller:
            allowed_from.setdefault(XT + "." + layer, set()).update(members)
    for plugin, family in ((LX, LINUX), (RU, RUCKUS)):
        for caller, layer, members in family.LAYERS:
            if relative == "src/netops_admin/" + caller:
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
    path = ROOT.parent / "netops-core/src/netops_core/registry.py"
    tree = ast.parse(path.read_bytes(), filename=str(path))
    lookup = next(node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "layer")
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
        layer = ACCESSORS[accessor][0] + "." + argument.value
        module, name = (layer, taken[id(node)]) if id(node) in taken else layer.rsplit(".", 1)
        if name not in allowed_from.get(module, set()):
            errors.append("%s:%d takes %s from %s through %s(%r)"
                          % (relative, node.lineno, name, module, accessor, argument.value))
    return errors


def _registry_layer_errors(relative: str, tree: ast.Module) -> list:
    """Only the module-level host lookups (ACCESSORS, _error_class) may import and call the registry's layer function."""
    errors = []
    body = {statement for node in tree.body if isinstance(node, ast.FunctionDef)
            and node.name in (*ACCESSORS, "_error_class") for statement in node.body}

    def visit(node, inside=False):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            inside = False
        if not inside:
            if isinstance(node, ast.ImportFrom) and node.module == "netops_core.registry":
                if any(alias.name == "layer" for alias in node.names):
                    errors.append("%s:%d imports layer outside xt_layer or _error_class" % (relative, node.lineno))
            if isinstance(node, ast.Call) and (getattr(node.func, "id", None) == "layer"
                                               or getattr(node.func, "attr", None) == "layer"):
                errors.append("%s:%d calls layer outside xt_layer or _error_class" % (relative, node.lineno))
        for child in ast.iter_child_nodes(node):
            visit(child, inside or child in body)

    visit(tree)
    return errors


@lru_cache(maxsize=512)
def _file_import_errors(relative: str, source: str, pairs: frozenset) -> tuple[str, ...]:
    errors = []
    modules, allowed_from = _rules(relative)
    tree = ast.parse(source, filename=relative)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in modules and not _own(alias.name):
                    errors.append("%s:%d imports %s" % (relative, node.lineno, alias.name))
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            accessor = None if node.level else _accessor(module)
            if accessor:
                # The allowances admit calls of the accessor only; the role never imports the plugin.
                errors.extend("%s:%d imports %s from %s (%s only through plugin_host.%s)"
                              % (relative, node.lineno, alias.name, module,
                                 "the Extreme plugin" if accessor == "xt_layer" else "the plugin", accessor)
                              for alias in node.names)
                continue
            if node.level or _own(module) or module in modules:
                continue
            allowed = allowed_from.get(module, set())
            for alias in node.names:
                if alias.name not in allowed:
                    errors.append("%s:%d imports %s from %s" % (relative, node.lineno, alias.name, module))
        elif isinstance(node, ast.Name) and node.id in FORBIDDEN_NAMES:
            errors.append("%s:%d uses %s" % (relative, node.lineno, node.id))
        elif isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_ATTRIBUTES:
            errors.append("%s:%d calls %s" % (relative, node.lineno, node.attr))
    if relative == "src/netops_admin/plugin_host.py":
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
    pairs, errors = _error_pairs(host.read_text(encoding="utf-8")) if host.exists() else (frozenset(), ())
    return role_rule_errors() + list(errors) + [error for path in sorted(package.rglob("*.py"))
                           for error in _file_import_errors(path.relative_to(root).as_posix(),
                                                            path.read_text(encoding="utf-8"), pairs)]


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
