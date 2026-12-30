"""Native Fortinet declarations, assembled once by the fixed plugin list.

Catalogue operations return their immutable definitions. Named parser and step
operations take the role's keyword arguments. Service arguments come from the
current operation context and cannot be overridden by request fields.
"""

from collections.abc import Mapping
from contextlib import suppress
from functools import partial
from importlib.resources import files
import json
from types import ModuleType

from netops_core import __version__, domain_schema, platforms
from netops_core.api import Capability, CapabilityKind as Kind, Family, OperatingSystem, PluginV1, TestedIdentity
from netops_core.domain import Role, RoleKeys
from netops_core.rules import Catalog, CatalogError, RuleEngine

# Declaration field: this package is the native plugin of its family (read by the registry).
FAMILY = Family.FORTINET

# The layer subpackages, in the order of the plugin layout. module() serves the modules that the roles and Core take
# as a layer; the named operations of the declaration below reach the others.
LAYERS = ("identity", "read", "disclosure", "audit", "adapter", "plan")


def module(name: str) -> ModuleType:
    """A layer module of this package by its name relative to it, imported on first use (registry.layer).

    The imports are literal, so the import checks see every module that the registry loads. An empty module is the
    reserved target of a pending move.
    """
    if name == "adapter.actions":
        import netops_core.plugins.ft.adapter.actions as found
    elif name == "adapter.apply_fortinet":
        import netops_core.plugins.ft.adapter.apply_fortinet as found
    elif name == "adapter.bindings":
        import netops_core.plugins.ft.adapter.bindings as found
    elif name == "adapter.change_fortinet":
        import netops_core.plugins.ft.adapter.change_fortinet as found
    elif name == "adapter.clear_fortinet":
        import netops_core.plugins.ft.adapter.clear_fortinet as found
    elif name == "adapter.cli_fortinet":
        import netops_core.plugins.ft.adapter.cli_fortinet as found
    elif name == "adapter.device_access_fortinet":
        import netops_core.plugins.ft.adapter.device_access_fortinet as found
    elif name == "adapter.dispatch_fortinet":
        import netops_core.plugins.ft.adapter.dispatch_fortinet as found
    elif name == "adapter.fortios_maintenance":
        import netops_core.plugins.ft.adapter.fortios_maintenance as found
    elif name == "adapter.prepare_fortinet":
        import netops_core.plugins.ft.adapter.prepare_fortinet as found
    elif name == "adapter.readiness_fortinet":
        import netops_core.plugins.ft.adapter.readiness_fortinet as found
    elif name == "adapter.recover_fortinet":
        import netops_core.plugins.ft.adapter.recover_fortinet as found
    elif name == "adapter.return_fortinet":
        import netops_core.plugins.ft.adapter.return_fortinet as found
    elif name == "adapter.secret_object":
        import netops_core.plugins.ft.adapter.secret_object as found
    elif name == "adapter.undo_fortinet":
        import netops_core.plugins.ft.adapter.undo_fortinet as found
    elif name == "audit.availability":
        import netops_core.plugins.ft.audit.availability as found
    elif name == "audit.catalog_status":
        import netops_core.plugins.ft.audit.catalog_status as found
    elif name == "audit.checks_fortios":
        import netops_core.plugins.ft.audit.checks_fortios as found
    elif name == "audit.cli_role":
        import netops_core.plugins.ft.audit.cli_role as found
    elif name == "audit.collect_role":
        import netops_core.plugins.ft.audit.collect_role as found
    elif name == "audit.disclosure_role":
        import netops_core.plugins.ft.audit.disclosure_role as found
    elif name == "audit.fortios_rules":
        import netops_core.plugins.ft.audit.fortios_rules as found
    elif name == "audit.inventory_role":
        import netops_core.plugins.ft.audit.inventory_role as found
    elif name == "audit.management":
        import netops_core.plugins.ft.audit.management as found
    elif name == "audit.policy_fields":
        import netops_core.plugins.ft.audit.policy_fields as found
    elif name == "audit.policy_values":
        import netops_core.plugins.ft.audit.policy_values as found
    elif name == "audit.scoped_fortios":
        import netops_core.plugins.ft.audit.scoped_fortios as found
    elif name == "disclosure.class_rules":
        import netops_core.plugins.ft.disclosure.class_rules as found
    elif name == "disclosure.credential_steps":
        import netops_core.plugins.ft.disclosure.credential_steps as found
    elif name == "disclosure.failed_login_fortios":
        import netops_core.plugins.ft.disclosure.failed_login_fortios as found
    elif name == "disclosure.marker_rules":
        import netops_core.plugins.ft.disclosure.marker_rules as found
    elif name == "disclosure.sanitize":
        import netops_core.plugins.ft.disclosure.sanitize as found
    elif name == "disclosure.sanitize_forti":
        import netops_core.plugins.ft.disclosure.sanitize_forti as found
    elif name == "disclosure.stream_redactor":
        import netops_core.plugins.ft.disclosure.stream_redactor as found
    elif name == "identity.dialog":
        import netops_core.plugins.ft.identity.dialog as found
    elif name == "identity.firmware_fortinet":
        import netops_core.plugins.ft.identity.firmware_fortinet as found
    elif name == "identity.port_rules":
        import netops_core.plugins.ft.identity.port_rules as found
    elif name == "identity.schema_scope":
        import netops_core.plugins.ft.identity.schema_scope as found
    elif name == "plan.build_commands_fortinet":
        import netops_core.plugins.ft.plan.build_commands_fortinet as found
    elif name == "plan.build_document_fortinet":
        import netops_core.plugins.ft.plan.build_document_fortinet as found
    elif name == "plan.build_input_fortinet":
        import netops_core.plugins.ft.plan.build_input_fortinet as found
    elif name == "plan.build_state_fortinet":
        import netops_core.plugins.ft.plan.build_state_fortinet as found
    elif name == "plan.changeset":
        import netops_core.plugins.ft.plan.changeset as found
    elif name == "plan.operations_fortinet":
        import netops_core.plugins.ft.plan.operations_fortinet as found
    elif name == "plan.privileges":
        import netops_core.plugins.ft.plan.privileges as found
    elif name == "plan.profile_rules_fortinet":
        import netops_core.plugins.ft.plan.profile_rules_fortinet as found
    elif name == "plan.state_fortinet":
        import netops_core.plugins.ft.plan.state_fortinet as found
    elif name == "plan.stored_fortinet":
        import netops_core.plugins.ft.plan.stored_fortinet as found
    elif name == "plan.verify_fortinet":
        import netops_core.plugins.ft.plan.verify_fortinet as found
    elif name == "read.catalog_rules":
        import netops_core.plugins.ft.read.catalog_rules as found
    elif name == "read.clients":
        import netops_core.plugins.ft.read.clients as found
    elif name == "read.commands":
        import netops_core.plugins.ft.read.commands as found
    elif name == "read.config_compare":
        import netops_core.plugins.ft.read.config_compare as found
    elif name == "read.config_history":
        import netops_core.plugins.ft.read.config_history as found
    elif name == "read.config_read":
        import netops_core.plugins.ft.read.config_read as found
    elif name == "read.config_rules_fortinet":
        import netops_core.plugins.ft.read.config_rules_fortinet as found
    elif name == "read.costs":
        import netops_core.plugins.ft.read.costs as found
    elif name == "read.dhcp_capacity":
        import netops_core.plugins.ft.read.dhcp_capacity as found
    elif name == "read.dhcp_fortinet":
        import netops_core.plugins.ft.read.dhcp_fortinet as found
    elif name == "read.diagnostic_reads":
        import netops_core.plugins.ft.read.diagnostic_reads as found
    elif name == "read.diagnostic_recipes":
        import netops_core.plugins.ft.read.diagnostic_recipes as found
    elif name == "read.engine_steps":
        import netops_core.plugins.ft.read.engine_steps as found
    elif name == "read.enrolment_fortinet":
        import netops_core.plugins.ft.read.enrolment_fortinet as found
    elif name == "read.exec":
        import netops_core.plugins.ft.read.exec as found
    elif name == "read.flow_parsers":
        import netops_core.plugins.ft.read.flow_parsers as found
    elif name == "read.fortiadc_catalogue":
        import netops_core.plugins.ft.read.fortiadc_catalogue as found
    elif name == "read.fortiadc_diagnostics":
        import netops_core.plugins.ft.read.fortiadc_diagnostics as found
    elif name == "read.fortios_diagnostics":
        import netops_core.plugins.ft.read.fortios_diagnostics as found
    elif name == "read.fortios_monitoring":
        import netops_core.plugins.ft.read.fortios_monitoring as found
    elif name == "read.fortios_vdom":
        import netops_core.plugins.ft.read.fortios_vdom as found
    elif name == "read.fortiswitch_ports":
        import netops_core.plugins.ft.read.fortiswitch_ports as found
    elif name == "read.health_parsers":
        import netops_core.plugins.ft.read.health_parsers as found
    elif name == "read.history":
        import netops_core.plugins.ft.read.history as found
    elif name == "read.ip_interfaces_fortinet":
        import netops_core.plugins.ft.read.ip_interfaces_fortinet as found
    elif name == "read.locate":
        import netops_core.plugins.ft.read.locate as found
    elif name == "read.overview_rules":
        import netops_core.plugins.ft.read.overview_rules as found
    elif name == "read.overview_run_fortinet":
        import netops_core.plugins.ft.read.overview_run_fortinet as found
    elif name == "read.page_fortinet":
        import netops_core.plugins.ft.read.page_fortinet as found
    elif name == "read.planned":
        import netops_core.plugins.ft.read.planned as found
    elif name == "read.policy":
        import netops_core.plugins.ft.read.policy as found
    elif name == "read.proxy_plan":
        import netops_core.plugins.ft.read.proxy_plan as found
    elif name == "read.proxy_tools":
        import netops_core.plugins.ft.read.proxy_tools as found
    elif name == "read.query_catalog.fortinet":
        import netops_core.plugins.ft.read.query_catalog.fortinet as found
    elif name == "read.routing_parsers":
        import netops_core.plugins.ft.read.routing_parsers as found
    elif name == "read.schema_command":
        import netops_core.plugins.ft.read.schema_command as found
    elif name == "read.session_steps":
        import netops_core.plugins.ft.read.session_steps as found
    elif name == "read.slots":
        import netops_core.plugins.ft.read.slots as found
    elif name == "read.sources_fortinet":
        import netops_core.plugins.ft.read.sources_fortinet as found
    elif name == "read.tables_fortinet":
        import netops_core.plugins.ft.read.tables_fortinet as found
    elif name == "read.tool_options":
        import netops_core.plugins.ft.read.tool_options as found
    elif name == "read.tool_rules":
        import netops_core.plugins.ft.read.tool_rules as found
    elif name == "read.topology_fortinet":
        import netops_core.plugins.ft.read.topology_fortinet as found
    elif name == "read.transport_probe":
        import netops_core.plugins.ft.read.transport_probe as found
    elif name == "read.triage_plan":
        import netops_core.plugins.ft.read.triage_plan as found
    elif name == "read.triage_slb_run":
        import netops_core.plugins.ft.read.triage_slb_run as found
    elif name == "read.triage_steps":
        import netops_core.plugins.ft.read.triage_steps as found
    elif name == "read.triage_wifi":
        import netops_core.plugins.ft.read.triage_wifi as found
    elif name == "read.vdom_tables":
        import netops_core.plugins.ft.read.vdom_tables as found
    elif name == "read.wifi_events":
        import netops_core.plugins.ft.read.wifi_events as found
    elif name == "read.wifi_live":
        import netops_core.plugins.ft.read.wifi_live as found
    elif name == "read.wifi_parsers":
        import netops_core.plugins.ft.read.wifi_parsers as found
    elif name == "read.wifi_reads":
        import netops_core.plugins.ft.read.wifi_reads as found
    elif name == "read.wifi_rest":
        import netops_core.plugins.ft.read.wifi_rest as found
    else:
        raise KeyError((FAMILY, name))
    return found


def login_patterns() -> Mapping[str, object]:
    """The login lines and account readers of the family by OS (LOGIN_PATTERNS of the module below); empty until the module holds them."""
    from .disclosure import failed_login_fortios

    return getattr(failed_login_fortios, "LOGIN_PATTERNS", {})


def firmware_records() -> Mapping[str, object]:
    """The version commands and readers of the family by OS (FIRMWARE_RECORDS of the module below); empty until the module holds them."""
    from .identity import firmware_fortinet

    return getattr(firmware_fortinet, "FIRMWARE_RECORDS", {})


def snapshot_parsers():
    from .identity import fortios

    return {("fortios", "identity"): fortios.fortios_config_identity,
            ("fortios", "without_utf8_bom"): fortios.without_utf8_bom}


def identities():
    """The tested identities of the family (identity/tested_builds.py), read by the registry for podpora-api."""
    from .identity import tested_builds

    def rows(os, entries, function):
        for entry in entries:
            model, build = (None, entry) if isinstance(entry, str) else entry
            yield TestedIdentity(os, build, model, function)

    connection = (row for os, entries in tested_builds.CONNECTION.items() for row in rows(os, entries, None))
    functions = (row for (os, function), entries in tested_builds.FUNCTIONS.items()
                 for row in rows(os, entries, function))
    return (*connection, *functions)


def strict_grammars():
    from .disclosure import forti, log_fortios

    return (*forti.GRAMMARS, log_fortios.GRAMMAR)


def _constant(value, resources, request):
    return value


def _value(role, kind, name, value):
    return Capability(role, kind, name, handler=partial(_constant, value))


def _invoke(function, services, resources, request):
    bound = services(resources.services.host if resources.services is not None else None) if services else {}
    return function(**request, **bound)


def _call(role, kind, name, function, services=None):
    return Capability(role, kind, name, handler=partial(_invoke, function, services),
                      requires_host=services is _host)


def _operation_name(function):
    return function.__module__.rsplit(".", 1)[-1] + "." + function.__name__


def _host(host):
    return {"host": host}


def _configuration(host):
    return {"configuration": host.configuration}


def _identity(role, os):
    from .identity import fortiadc_https, fortinet_cli, fortios

    yield Capability(role, Kind.IDENTITY, "has_hostname",
                     handler=lambda r, hostname: fortinet_cli.has_hostname(r.session, hostname))
    yield Capability(role, Kind.DIALOG, "dialog",
                     handler=lambda r, request: fortinet_cli.dialog(r.session, **request))
    if os == "fortiadc":
        yield _call(role, Kind.IDENTITY, "https.management", fortiadc_https.Management)
        yield Capability(role, Kind.DIALOG, "https.login",
                         handler=lambda r, request: r.session.login(**request))
        yield Capability(role, Kind.PARSER, "certificate_date",
                         handler=lambda r, value: fortiadc_https.certificate_date(value))
    else:
        yield Capability(role, Kind.PARSER, "fortios.parse", handler=lambda r, text: fortios.parse(text))
        yield _value(role, Kind.PARSER, "CONFIG_HEADER", fortios.CONFIG_HEADER)
        yield _value(role, Kind.PARSER, "SWITCH_PORT_HEADER", fortios.SWITCH_PORT_HEADER)


def _disclosure(role, os):
    from netops_core.disclosure_strict.markers import REGISTRY
    from netops_core.disclosure_strict.projection import default_layer
    from .disclosure import forti, log_fortios

    yield _value(role, Kind.DISCLOSURE, "disclosure", default_layer())
    yield _value(role, Kind.DISCLOSURE, "markers", REGISTRY)
    if os == "fortiswitch":
        return
    grammar = next(item for item in forti.GRAMMARS if item.platform == os)
    yield _value(role, Kind.DISCLOSURE, "grammar", grammar)
    if os == "fortios":
        yield _value(role, Kind.DISCLOSURE, "log_grammar", log_fortios.GRAMMAR)
    if role == Role.AUDITOR:
        return
    # Helper and Admin only: the Auditor process never imports these modules.
    from .disclosure import (config_fortiadc, config_fortios, config_profile, config_store, credential_steps, identifiers,
                             fortios_redact, logs, sanitize, sanitize_forti)
    from .read import config_compare as compare_read
    from .read.config_compare import capture_metadata

    call = partial(_call, role, Kind.DISCLOSURE)
    config = config_fortios if os == "fortios" else config_fortiadc
    yield call("config.policy_for", config.policy_for, _configuration)
    yield call("config.verify_identity", config.verify_identity)
    if os == "fortios":
        yield call("config.read_command", config.read_command, _configuration)
        yield call("config.default_policy", config.default_policy, _configuration)
        for fn in (fortios_redact.public_text, fortios_redact.public_bytes, fortios_redact.mask_text,
                   fortios_redact.redact, fortios_redact.plan_refusal, fortios_redact.node_redacted):
            yield call("fortios_redact." + fn.__name__, fn, _configuration)
    else:
        yield call("config.certificate_inventory", config.certificate_inventory)
    if role == Role.HELPER:
        yield _value(role, Kind.DISCLOSURE, "default_identifiers", identifiers.DEFAULT_IDENTIFIERS)
        yield call("config_store.check_store", config_store.check_store, lambda _: dict(capture_metadata=capture_metadata))
        yield call("config_profile.snapshot_profile", config_profile.snapshot_profile)
        # Functions and data that the role reads once and calls directly (the stream redactor calls them per line).
        for fn in (config_profile.snmp_credential, config_profile.cli_secret_positions, config_profile.masked_value,
                   config_profile.public_value, config_profile.stored_words, config_profile.header_value_continues,
                   config_profile.project_released, config_profile.require_single_vdom,
                   config_profile.profile_redaction_version, config_profile.require, config_profile.check_scope):
            yield _value(role, Kind.DISCLOSURE, "config_profile." + fn.__name__, fn)
        for name in ("SNMP_COMMUNITY_PATHS", "PRIVATE_PEM", "HTTP_SCHEME_HEADERS", "CREDENTIAL_HASH"):
            yield _value(role, Kind.DISCLOSURE, "config_profile." + name, getattr(config_profile, name))
        for name in ("LINE_DIFF_PLATFORMS", "FORTIADC_VISIBILITY_MISMATCH"):
            yield _value(role, Kind.DISCLOSURE, "config_store." + name, getattr(config_store, name))
        for fn in (compare_read.capture_metadata, compare_read.comparable_identity):
            yield _value(role, Kind.DISCLOSURE, "config_compare." + fn.__name__, fn)
        yield _value(role, Kind.DISCLOSURE, "config_compare.FULL_CONTENT_METADATA", compare_read.FULL_CONTENT_METADATA)
        yield call("credential_steps.forti_credential_attributes", credential_steps.forti_credential_attributes)
        yield _value(role, Kind.DISCLOSURE, "sanitize.SnmpSections", sanitize.SnmpSections)
        # The `ENC` rule: the pattern and the two functions that the role's chains call per match (read once by the role).
        yield _value(role, Kind.DISCLOSURE, "sanitize.FORTI_ENC", sanitize.FORTI_ENC)
        yield _value(role, Kind.DISCLOSURE, "sanitize.replace_forti_enc", sanitize._replace_forti_enc)
        yield _value(role, Kind.DISCLOSURE, "sanitize.wtp_128_length_password_capability",
                     sanitize._wtp_128_length_password_capability)
        yield call("logs.is_log_recipe", logs.is_log_recipe)
        yield _value(role, Kind.DISCLOSURE, "logs.LOG_QUERIES", logs.LOG_QUERIES)
        yield call("sanitize.redact_log", sanitize.redact_log, lambda host: {"sanitize": host.sanitize})
        yield call("redact_operational_credentials", sanitize_forti.redact_operational_credentials,
                   lambda host: {"sanitize": host.sanitize})
        yield call("redact_fortios_ipsec_keys", sanitize_forti.redact_fortios_ipsec_keys)
        yield _value(role, Kind.DISCLOSURE, "ipsec_queries", sanitize_forti.FORTIOS_IPSEC_KEY_QUERIES)
        yield Capability(role, Kind.DISCLOSURE, "log_patterns",
                         handler=lambda r, _: sanitize_forti.LogPatterns(r.services.host.sanitize))


def _engines():
    from .audit import checks_fortiadc, checks_fortios, checks_fortiswitch

    os_catalog = Catalog(files(__package__ + ".audit") / "fortios.json", legacy=True,
                         scope_markers=checks_fortios.SCOPE_MARKERS)
    contributions = {
        "fortios": (os_catalog, checks_fortios.checks()),
        "fortiadc": (checks_fortiadc.catalog(), checks_fortiadc.checks()),
        "fortiswitch": checks_fortiswitch.contribution(),
    }
    return {os: RuleEngine({os: catalog}, checks, domain_schema)
            for os, (catalog, checks) in contributions.items()}


def _audit(os, engine):
    from .audit import checks_fortiadc, checks_fortios
    from .audit import (collect_adc, collect_rest, collect_ssh, fortiadc_audit, fortiadc_certificates,
                        fortios_audit, fortiswitch_audit, fortiswitch_collect, l1_fortiswitch, sarif,
                        schema_checks, schema_reports, scoped_fortios)

    role = Role.AUDITOR
    yield _value(role, Kind.RULE, "rule_engine", engine)
    # Keep the engine, parsers and collectors available even if discovery cannot read this catalog.
    rules = ()
    with suppress(CatalogError, OSError):
        rules = engine.load_catalog(os)
    for rule in rules:
        yield _value(role, Kind.RULE, rule.id, rule)
    call = partial(_call, role, Kind.PARSER)
    yield call("sarif.device_properties", sarif.device_properties)
    yield call("sarif.merged_device", sarif.merged_device)
    if os in ("fortios", "fortiadc"):
        yield _value(role, Kind.PARSER, "section_header", collect_adc.SECTION_HEADER)
        yield call("fortios_missing_sections", collect_adc.fortios_missing_sections)
        yield call("fortios_unterminated_line", collect_adc.fortios_unterminated_line)
    if os == "fortios":
        yield _value(role, Kind.PARSER, "checks_fortios", checks_fortios)
        yield call("fortios_delegated_target_allowed", collect_ssh.fortios_delegated_target_allowed)
        yield call("scoped_fortios.views", scoped_fortios.views)
        yield _value(role, Kind.PARSER, "schema_checks.SECRET_ATTRIBUTE", schema_checks.SECRET_ATTRIBUTE)
        yield call("schema_checks.upgrade", schema_checks.upgrade)
        yield call("schema_reports.read", schema_reports.read)
        yield Capability(role, Kind.PARSER, "schema_reports.MAX_CATALOG_COVERAGE",
                         handler=lambda r, _: schema_reports.MAX_CATALOG_COVERAGE)
        yield _value(role, Kind.QUERY, "ssh_steps", fortios_audit.SSH_STEPS)
        yield call("snapshot_metadata", fortios_audit.snapshot_metadata, _host)
        yield call("scoped_fortios.run", scoped_fortios.run, lambda _: {"engine": engine})
        yield call("schema_checks.references", schema_checks.references)
        yield call("schema_reports.document", schema_reports.document)
        yield _call(role, Kind.QUERY, "collect_ssh", collect_ssh.collect_fortios_ssh, _host)
        yield _call(role, Kind.QUERY, "collect_rest", collect_rest.collect_fortios_rest, _host)
    elif os == "fortiadc":
        yield _value(role, Kind.PARSER, "checks_fortiadc", checks_fortiadc)
        yield _value(role, Kind.PARSER, "fortiadc_audit", fortiadc_audit)
        yield call("fortiadc_failure", collect_adc.fortiadc_failure)
        yield call("fortiadc.load_context", checks_fortiadc.load_context)
        yield call("fortiadc.attach", checks_fortiadc.attach)
        yield call("fortiadc.present_sections", fortiadc_audit.present_sections)
        yield call("snapshot_metadata", fortiadc_audit.snapshot_metadata, _host)
        yield call("certificates.read", fortiadc_certificates.read)
        yield _call(role, Kind.QUERY, "collect_ssh", collect_adc.collect_fortiadc, _host)
    else:
        yield _value(role, Kind.PARSER, "serial", fortiswitch_audit.SERIAL)
        yield _call(role, Kind.QUERY, "ssh_steps", fortiswitch_audit.ssh_steps)
        yield _call(role, Kind.QUERY, "collect_ssh", fortiswitch_collect.collect_fortiswitch, _host)
        for fn in (fortiswitch_audit.classify, l1_fortiswitch.parse, l1_fortiswitch.offline, l1_fortiswitch.project):
            yield call(fn.__name__, fn)


def _profile(path, resources, request):
    # Return a fresh document for the role's profile decoder.
    return json.loads(path.read_bytes())


def _profiles():
    from .plan import fortios_tables

    found = {}
    for path in sorted((files(__package__ + ".plan") / "profiles").iterdir(), key=lambda p: p.name):
        if not path.name.endswith(".json") or not path.name.startswith(("fortios-", "fortiadc-")):
            continue
        document = json.loads(path.read_bytes())
        key = document["platform"], document["table"]
        if key in found or not path.name.startswith(key[0] + "-"):
            raise ValueError(f"duplicate or misplaced Fortinet profile: {key}")
        found[key] = path
    # Hooks for these tables precede shipment of their measured profiles.
    for table in fortios_tables.registry().keys() - {"system ntp", "system ntp/ntpserver", "system sdwan"}:
        if ("fortios", table) not in found:
            raise ValueError(f"missing FortiOS profile for {table}")
    return found


# Canonical OS order of the declaration (the order of _engines).
_SYSTEMS = ("fortios", "fortiadc", "fortiswitch")
NATIVE_PROFILE_SYSTEMS = ("fortios", "fortiadc")


def declaration(*roles):
    """Build the declaration of the given roles; the registry asks for its process's role only.

    Only the requested roles get their disclosure, catalogue and binding entries, so a role
    process never imports the bindings of another role. Every declared role of an OS keeps
    its identity entries, so each OS stays declared for all its role keys. All roles
    together give the union of the full fixed list.
    """
    roles = frozenset(roles)
    if not roles or not all(isinstance(role, Role) for role in roles):
        raise ValueError("declaration requires at least one Role")
    helper = admin = profiles = None
    if Role.HELPER in roles:
        from .read.bindings import helper
    if Role.ADMIN in roles:
        from .adapter.bindings import admin

        profiles = _profiles()
    engines = _engines() if roles & {Role.AUDITOR, Role.ADMIN} else dict.fromkeys(_SYSTEMS)
    systems = []
    for os, engine in engines.items():
        spec = platforms.MANIFEST[os]
        keys = RoleKeys(spec.helper, spec.auditor, spec.admin)
        caps = []
        for role in Role:
            if getattr(keys, role.value) is None:
                continue
            caps.extend(_identity(role, os))
            if role not in roles:
                continue
            caps.extend(_disclosure(role, os))
            if role == Role.HELPER:
                caps.extend(helper(os))
            elif role == Role.AUDITOR:
                caps.extend(_audit(os, engine))
            else:
                paths = tuple((path.name, table, path) for (platform, table), path in profiles.items() if platform == os)
                caps.append(_value(role, Kind.STEP_ADAPTER, "profile_files", paths))
                for (platform, table), path in profiles.items():
                    if platform == os:
                        caps.append(Capability(role, Kind.PROFILE, "profile:" + table, handler=partial(_profile, path)))
                caps.extend(admin(os, engine))
        systems.append(OperatingSystem(os, keys, tuple(caps), spec.aliases,
                                       controller_os="fortios" if os == "fortiswitch" else None))
    return PluginV1(Family.FORTINET, __version__, "fortinet", tuple(systems), identities=identities())
