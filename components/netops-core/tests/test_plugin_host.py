"""The host services contract: typed plugin errors, the operation context and role interfaces.

A plugin gets role services only through netops_core.host in its operation context and
raises only the typed errors of netops_core.api. Each role converts those errors into its
own ones. The role-side converter and host here are test implementations of what the
role integrators supply. They use the real role error classes and the real role modules
only to prove that a conversion or a direct binding keeps the public behaviour.
"""

import ast
import importlib
import importlib.util
import inspect
import sys
from contextlib import nullcontext
from dataclasses import FrozenInstanceError
from pathlib import Path
from types import SimpleNamespace
from typing import get_protocol_members, get_type_hints

import pytest

from netops_core import api, host, registry
from netops_core.api import (
    Capability, CapabilityKind, Family, OperatingSystem, OperationContext, PluginResources, PluginV1,
)
from netops_core.domain import Operation, Role, RoleKeys
from netops_core.host import AdminHost, AuditorHost, HelperHost, operation_context

SPEC = importlib.util.spec_from_file_location(
    "core_check_gates", Path(__file__).with_name("support") / "check_gates.py",
)
gates = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gates)

CORE = Path(__file__).resolve().parents[1]
APPLY = Operation(Role.ADMIN, "fortios", "apply")
READ = Operation(Role.HELPER, "fortios", "read")

# Role module behind each group of a host interface (a direct binding is possible).
ROLE_MODULES = {
    (HelperHost, "configuration"): "netops_helper.configuration",
    (HelperHost, "inventory"): "netops_helper.inventory",
    (HelperHost, "normalization"): "netops_helper.normalization",
    (HelperHost, "overview"): "netops_helper.overview.model",
    (HelperHost, "port_errors"): "netops_helper.port_errors",
    (HelperHost, "port_vlan"): "netops_helper.port_vlan",
    (HelperHost, "read_policy"): "netops_helper.read_policy",
    (HelperHost, "read_visibility"): "netops_helper.read_visibility",
    (HelperHost, "sanitize"): "netops_helper.sanitize",
    (HelperHost, "tables"): "netops_helper.tables",
    (HelperHost, "triage_health"): "netops_helper.triage_health",
    (HelperHost, "triage_routing"): "netops_helper.triage_routing",
    (HelperHost, "triage_wifi"): "netops_helper.triage_wifi",
    (HelperHost, "wifi_common"): "netops_helper.wifi_common",
    (HelperHost, "wifi_parse"): "netops_helper.wifi_parse",
    (AuditorHost, "collect"): "netops_core.ssh_collection",
    (AuditorHost, "disclosure"): "netops_auditor.disclosure",
    (AuditorHost, "platforms"): "netops_auditor.platforms",
    (AdminHost, "access"): "netops_admin.access",
    (AdminHost, "admin_accounts"): "netops_admin.admin_accounts",
    (AdminHost, "audit"): "netops_admin.audit",
    (AdminHost, "backup"): "netops_admin.backup",
    (AdminHost, "cli"): "netops_admin.cli",
    (AdminHost, "config"): "netops_admin.config",
    (AdminHost, "configuration"): "netops_helper.configuration",
    (AdminHost, "endpoint_neighbors"): "netops_admin.endpoint_neighbors",
    (AdminHost, "engine"): "netops_admin.engine",
    (AdminHost, "enrollment"): "netops_admin.enrollment",
    (AdminHost, "errors"): "netops_admin.errors",
    (AdminHost, "execute"): "netops_admin.execute",
    (AdminHost, "gate"): "netops_admin.gate",
    (AdminHost, "live_builds"): "netops_admin.live_admin_builds",
    (AdminHost, "oneshot"): "netops_admin.oneshot",
    (AdminHost, "port_guard"): "netops_admin.port_guard",
    (AdminHost, "prediction"): "netops_admin.prediction",
    (AdminHost, "audit_gate"): "netops_admin.audit_gate",
    (AdminHost, "profiles"): "netops_admin.profiles",
    (AdminHost, "public_output"): "netops_admin.public_output",
    (AdminHost, "readiness"): "netops_admin.readiness",
    (AdminHost, "request"): "netops_admin.request",
    (AdminHost, "state"): "netops_admin.state",
}


# Members whose role name is not the member name with or without a leading underscore.
RENAMED = {("execute", "preview_plan"): "_preview", ("execute", "device_lock"): "_target_lock",
           # plugin_host.host() stores the value of this function
           ("execute", "EXPIRY_WAIT_LIMIT_SECONDS"): "_expiry_wait_limit_seconds"}


def groups(interface):
    return get_type_hints(interface)


def fixture_host(interface, calls=None, *, omit=()):
    """A complete test implementation: every member exists, functions record their call."""
    namespace = {}
    for name, protocol in groups(interface).items():
        members = {}
        for member in get_protocol_members(protocol):
            if (name, member) in omit:
                continue
            if inspect.isfunction(getattr(protocol, member, None)):
                members[member] = (lambda key: lambda *args, **kwargs: calls.append((key, args, kwargs)))(
                    f"{name}.{member}")
            else:
                members[member] = type(member, (), {}) if member[:1].isupper() and not member.isupper() else member
        if (name, None) not in omit:
            namespace[name] = SimpleNamespace(**members)
    return SimpleNamespace(**namespace)


def to_admin(error):
    """Test implementation of the Admin boundary: same class, text, codes and details.

    Codes and details are copied after construction in every case, because role code sets
    them on the error after constructing it (exec_fortiadc, fortios_redact). AuditSessionLost
    is checked before its base AccessError, so its failure class survives.
    """
    from netops_admin import access, errors, gate, oneshot

    if isinstance(error, api.SnapshotRejected):
        converted = errors.SnapshotRejected(error.reasons, error.category)
    elif isinstance(error, api.Refused):
        converted = gate.Refused.__new__(gate.Refused)
        errors.Rejected.__init__(converted, error.reasons)
        converted.plan = error.plan
    elif isinstance(error, api.Rejected):
        kind = errors.StateUnreadable if isinstance(error, api.StateUnreadable) else errors.Rejected
        converted = kind(error.reasons)
    elif isinstance(error, api.AuditSessionLost):
        return access.AuditSessionLost(error.failure)
    elif isinstance(error, api.AccessError):
        return access.AccessError(str(error), error.accepted_lines)
    elif isinstance(error, api.NotSent):
        return oneshot.NotSent(*error.args)
    else:
        raise TypeError(type(error).__name__)
    converted.reason_codes, converted.reason_details = list(error.reason_codes), list(error.reason_details)
    return converted


def from_admin(error):
    """Test implementation of an Admin host service: a role error leaves as the api error with the same fields."""
    from netops_admin import access, errors, gate, oneshot

    if isinstance(error, errors.SnapshotRejected):
        converted = api.SnapshotRejected(error.reasons, error.category)
    elif isinstance(error, gate.Refused):
        converted = api.Refused(error.reasons, plan=error.plan)
    elif isinstance(error, errors.Rejected):
        kind = api.StateUnreadable if isinstance(error, errors.StateUnreadable) else api.Rejected
        converted = kind(error.reasons)
    elif isinstance(error, access.AuditSessionLost):
        return api.AuditSessionLost(error.failure)
    elif isinstance(error, access.AccessError):
        return api.AccessError(str(error), error.accepted_lines)
    elif isinstance(error, oneshot.NotSent):
        return api.NotSent(*error.args)
    else:
        raise TypeError(type(error).__name__)
    converted.reason_codes, converted.reason_details = list(error.reason_codes), list(error.reason_details)
    return converted


# Typed errors -----------------------------------------------------------------------------

def coded(error, codes, details=None):
    """A refusal whose code is set after construction, as the role code does (exec_fortiadc, fortios_redact)."""
    error.reason_codes = codes
    if details is not None:
        error.reason_details = details
    return error


@pytest.mark.parametrize(("make", "role_error"), [
    (lambda e: e.Rejected(["one", 2]), "Rejected"),
    (lambda e: e.Rejected(["one"], reason_codes=["plan_changed"], reason_details=[{"x": 1}]), "Rejected"),
    (lambda e: e.StateUnreadable(["the plan has no valid admin_version"]), "StateUnreadable"),
    (lambda e: e.StateUnreadable(["unread"], reason_codes=["other"]), "StateUnreadable"),
    (lambda e: e.SnapshotRejected(["cut"], e.SNAPSHOT_INCOMPLETE), "SnapshotRejected"),
    (lambda e: coded(e.SnapshotRejected(["could not read the FortiADC configuration section x"],
                                        e.SNAPSHOT_UNREADABLE), ["fortiadc_profile_read_timeout"]), "SnapshotRejected"),
    (lambda e: coded(e.SnapshotRejected(["secret"], e.SNAPSHOT_INCOMPLETE), ["snapshot_secret_unredacted"],
                     [{"code": "snapshot_secret_unredacted", "table": "system admin"}]), "SnapshotRejected"),
])
def test_admin_refusals_convert_with_the_same_text_codes_and_details(make, role_error):
    from netops_admin import errors

    plugin = make(api)
    expected = make(errors)
    converted = to_admin(plugin)
    assert type(converted) is getattr(errors, role_error)
    assert isinstance(plugin, api.PluginError) and not isinstance(plugin, errors.Rejected)
    for field in ("reasons", "reason_codes", "reason_details"):
        assert getattr(plugin, field) == getattr(expected, field) == getattr(converted, field)
    assert str(plugin) == str(expected) == str(converted)
    assert getattr(converted, "category", None) == getattr(expected, "category", None)


def test_snapshot_categories_and_default_codes_match_admin():
    from netops_admin import errors

    assert api.SNAPSHOT_CATEGORIES == errors.SNAPSHOT_CATEGORIES
    assert api.Rejected.default_code == "unspecified_refusal"
    assert api.StateUnreadable.default_code == errors.StateUnreadable.default_code
    with pytest.raises(ValueError):
        api.SnapshotRejected(["cut"], "snapshot lost")


def test_gate_refusal_crosses_both_ways_with_its_plan():
    from netops_admin import gate

    decision = {"refusal": {gate.AXIS: "fortios", "firmware_support": {"status": "untested"},
                            "remedy": "measure the build first"}}
    role = gate.Refused(decision, {"steps": []})
    # A host service raises the contract error, the plugin catches it and may hand it back.
    plugin = api.Refused(role.reasons, plan=role.plan, reason_codes=role.reason_codes,
                         reason_details=role.reason_details)
    back = to_admin(plugin)
    assert type(back) is gate.Refused and back.plan is role.plan
    for error in (plugin, back):
        assert (str(error), error.reasons, error.reason_codes, error.reason_details) == (
            str(role), role.reasons, role.reason_codes, role.reason_details)


def test_access_and_oneshot_errors_keep_their_fields():
    access = to_admin(api.AccessError("write failed", 3))
    assert (str(access), access.accepted_lines) == ("write failed", 3)
    lost = api.AuditSessionLost("read-timeout")
    assert isinstance(lost, api.AccessError) and lost.failure == "read-timeout" and lost.accepted_lines == 0
    assert api.AuditSessionLost().failure == "session-lost"
    assert type(to_admin(api.NotSent())).__name__ == "NotSent"


def role_errors():
    """Role errors that host services raise, made by the role code itself where it has a constructor."""
    from netops_admin import access, errors, gate, oneshot, plugin_host
    from netops_core.plugins.ft.disclosure import fortios_redact
    from netops_admin.fortinet_execution import exec_fortiadc

    def timed_out(command):
        raise TimeoutError("timed out")

    try:
        exec_fortiadc._profile_listing(timed_out, "system admin")
    except errors.SnapshotRejected as refused:
        profile = refused
    decision = {"refusal": {gate.AXIS: "fortios", "firmware_support": {"status": "untested"}, "remedy": "r"}}
    return [profile, plugin_host.to_role(fortios_redact.SecretUnredacted()), plugin_host.to_role(fortios_redact.UnknownTable()),
            errors.SnapshotRejected(["cut"], errors.SNAPSHOT_FIRMWARE_MISMATCH),
            errors.redaction_changed(), errors.StateUnreadable(["unread"], reason_details=[{"x": 1}]),
            access.fortiadc_audit_rejected("timeout"), gate.Refused(decision, {"steps": []}),
            access.AccessError("write failed", 3), access.AuditSessionLost(), access.AuditSessionLost("timeout"),
            oneshot.NotSent()]


FIELDS = ("reasons", "reason_codes", "reason_details", "category", "plan", "accepted_lines", "failure")


@pytest.mark.parametrize("index", range(12))
def test_role_errors_cross_to_the_contract_and_back_unchanged(index):
    role = role_errors()[index]
    plugin = from_admin(role)
    assert isinstance(plugin, api.PluginError)
    back = to_admin(plugin)
    from netops_admin import errors, plugin_host

    base = errors.SnapshotRejected if type(role) in (plugin_host.UnknownTable, plugin_host.SecretUnredacted) else type(role)
    assert type(back) is base
    for error in (plugin, back):
        assert str(error) == str(role)
        for field in FIELDS:
            assert getattr(error, field, None) == getattr(role, field, None), field


@pytest.fixture
def admin_configuration():
    """Supply the Admin configuration group for one test and give the process back its previous state: the supplier
    list as it was before and a host assembled again on its next use, so later tests see the Admin host unchanged."""
    from netops.bootstrap import provide_admin_configuration
    from netops_admin import plugin_host

    saved = list(plugin_host._CONFIGURATION)
    provide_admin_configuration()
    yield
    plugin_host._CONFIGURATION[:] = saved
    plugin_host.host.cache_clear()


@pytest.mark.parametrize("failure", ["session-lost", "timeout"])
def test_audit_session_lost_reaches_the_admin_audit_refusal(failure, admin_configuration):
    """A plugin passes the host's lost session on; Admin answers fortiadc_audit_unreadable with its class."""
    from netops_admin import access, errors
    from netops_admin.fortinet_execution import exec_fortiadc
    from netops_core.plugins.ft.adapter.device_access_fortinet import FORTIADC_AUDIT_UNREADABLE

    # The Admin host is complete only with the configuration group that the application boundary supplies (as in
    # netops-admin/tests/conftest.py); the admin_configuration fixture supplies it for this test only.

    plugin = api.AuditSessionLost(failure)

    class Lost:
        def fortiadc_audit_read(self):
            raise to_admin(plugin)

    with pytest.raises(errors.Rejected) as refused:
        exec_fortiadc.action_snapshot(Lost())
    assert refused.value.reason_codes == [FORTIADC_AUDIT_UNREADABLE]
    assert refused.value.reason_details == [{"code": FORTIADC_AUDIT_UNREADABLE, "class": failure}]
    role = access.AuditSessionLost(failure)
    assert isinstance(plugin, api.AccessError) and (str(plugin), plugin.failure) == (str(role), role.failure)


def test_helper_and_auditor_errors_behave_like_the_role_errors():
    from netops_auditor.collect import CollectError
    from netops_helper import auth, configuration, triage_health, wifi_parse

    for plugin, role in ((api.Unparsed, triage_health.Unparsed), (api.UnsupportedPlatform,
                         triage_health.UnsupportedPlatform), (api.UndatedEvent, wifi_parse.UndatedEvent)):
        assert issubclass(plugin, ValueError) and issubclass(role, ValueError)
        assert str(plugin("no rows")) == str(role("no rows"))
    assert api.PolicyScopeError.error_code == auth.PolicyScopeError.error_code
    assert issubclass(api.PolicyScopeError, ValueError) and issubclass(auth.PolicyScopeError, ValueError)
    for event, events in ((None, None), ("e1", None), ("e1", ["e0", "e1"])):
        plugin, role = api.CollectError("login", event, events), CollectError("login", event, events)
        assert (str(plugin), plugin.event, plugin.events) == (str(role), role.event, role.events)
    supported = (("7.6.8", "3744"), ("8.0.2", "0251"))
    cases = [((), ()), (("7.6.8", "3744"), supported), (("7.6", "3744"), supported), (("7.6.8", "37"), supported),
             (("7.6.8", "3744"), ()), ((), supported), ([], ()), (("7.6.8", "3744"), supported * 9)]
    for detected, known in cases:
        outcomes = []
        for kind in (api.UnsupportedConfigurationFirmware, configuration.UnsupportedConfigurationFirmware):
            try:
                error = kind("config_platform_not_supported", detected=detected, supported=known)
            except ValueError:
                outcomes.append(None)
            else:
                outcomes.append((str(error), error.detected, error.supported))
        assert outcomes[0] == outcomes[1], (detected, known)


# Operation context and interfaces ---------------------------------------------------------

@pytest.mark.parametrize("interface", [HelperHost, AuditorHost, AdminHost])
def test_each_role_interface_is_a_protocol_of_role_groups(interface):
    assert host.HOSTS[{HelperHost: Role.HELPER, AuditorHost: Role.AUDITOR, AdminHost: Role.ADMIN}[interface]] \
        is interface
    assert groups(interface)
    assert {name for owner, name in ROLE_MODULES if owner is interface} == set(groups(interface))
    for name, protocol in groups(interface).items():
        assert get_protocol_members(protocol), name


@pytest.mark.parametrize(("interface", "group"), sorted(ROLE_MODULES, key=lambda key: (key[0].__name__, key[1])))
def test_members_can_bind_the_role_function_directly(interface, group):
    """Every member exists in its role module (name, _name or RENAMED), and calls keep the role's parameters."""
    protocol = groups(interface)[group]
    engine = importlib.import_module("netops_helper.engine") if group == "configuration" else None
    for member in sorted(get_protocol_members(protocol)):
        if engine is not None and member in {"read_from_device", "cli_refused", "transport_cause", "transport_failure"}:
            module = engine
        else:
            module = importlib.import_module(ROLE_MODULES[(interface, group)])
        source = RENAMED.get((group, member), member)
        role = getattr(module, source, None)
        if role is None:
            role = getattr(module, "_" + member)
        declared = getattr(protocol, member, None)
        if not inspect.isfunction(declared):
            continue
        wanted = list(inspect.signature(declared).parameters.values())[1:]
        offered = inspect.signature(role).parameters
        for parameter in wanted:
            assert parameter.name in offered, (group, member, parameter.name)
            assert parameter.kind == offered[parameter.name].kind, (group, member, parameter.name)


def test_admin_host_offers_the_services_of_operations_with_their_own_journal():
    """The Linux and ZoneFlex operations run their own preview, apply, undo and doctor outside execute's pipeline."""
    for group, members in (
            ("execute", {"known", "target", "gate_plan", "gate_refused", "REUSED_REQUEST", "UNDO_DONE"}),
            ("audit", {"now_utc"}), ("readiness", {"OK", "result"})):
        assert members <= get_protocol_members(groups(AdminHost)[group]), group


def test_helper_host_offers_the_normalization_that_the_linux_reads_use():
    """The Linux tables and overview take the MAC spelling and the identity record from the role."""
    from netops_helper import normalization, plugin_host

    assert {"normalize_mac", "normalize_port", "output_status", "parse_identity",
            "response_envelope"} == get_protocol_members(groups(HelperHost)["normalization"])
    group = plugin_host.host().normalization
    assert group.normalize_mac is normalization.normalize_mac and group.parse_identity is normalization.parse_identity


def test_helper_host_offers_the_services_that_the_ruckus_reads_use():
    """The Ruckus reads take the response envelope, the log rules and the shared wireless triage rules from the role."""
    from netops_helper import normalization, plugin_host, sanitize, triage_wifi

    helper = plugin_host.host()
    for group, module, members in (
            ("normalization", normalization, {"normalize_mac", "output_status", "response_envelope"}),
            ("sanitize", sanitize, {"DYNAMIC_PSK_STATE", "redact_device_log", "redact_log_secrets"}),
            ("triage_wifi", triage_wifi, {"LOCATE_NOT_CORRELATED", "full_page", "source", "valid_ip", "valid_mac",
                                          "validate_history"})):
        assert members <= get_protocol_members(groups(HelperHost)[group]), group
        for member in members:
            role = getattr(module, member, None) or getattr(module, "_" + member)
            assert getattr(getattr(helper, group), member) is role, (group, member)


def test_context_carries_one_complete_role_host():
    calls = []
    admin = fixture_host(AdminHost, calls)
    context = operation_context(APPLY, admin)
    assert context.role is Role.ADMIN and context.operation is APPLY and context.host is admin
    assert repr(context) == f"OperationContext(operation={APPLY!r})"
    with pytest.raises(FrozenInstanceError):
        context.host = None
    with pytest.raises(TypeError, match="incomplete helper host"):
        operation_context(READ, admin)
    with pytest.raises(TypeError, match="execute"):
        operation_context(APPLY, fixture_host(AdminHost, calls, omit={("execute", "step")}))
    with pytest.raises(TypeError, match="port_guard"):
        operation_context(APPLY, fixture_host(AdminHost, calls, omit={("port_guard", None)}))
    with pytest.raises(TypeError):
        operation_context("apply", admin)
    with pytest.raises(ValueError):
        OperationContext(APPLY, None)
    assert operation_context(READ, fixture_host(HelperHost)).role is Role.HELPER
    assert operation_context(Operation(Role.AUDITOR, "fortiswitch", "collect"),
                             fixture_host(AuditorHost)).role is Role.AUDITOR


def test_context_check_reads_stored_groups_without_running_a_getter():
    """Groups and members are plain stored attributes; a property or __getattr__ is never run by the check."""
    reads = []
    complete = fixture_host(AdminHost)

    class PropertyHost(SimpleNamespace):
        @property
        def execute(self):
            reads.append("execute")
            return complete.execute

    class DynamicHost:
        def __getattr__(self, name):
            reads.append(name)
            return getattr(complete, name)

    class PropertyGate(SimpleNamespace):
        @property
        def MAINTENANCE(self):
            reads.append("gate.MAINTENANCE")
            return "maintenance"

    by_property = PropertyHost(**{name: value for name, value in vars(complete).items() if name != "execute"})
    with pytest.raises(TypeError, match="execute"):
        operation_context(APPLY, by_property)
    with pytest.raises(TypeError, match="incomplete admin host"):
        operation_context(APPLY, DynamicHost())
    gate_members = {name: value for name, value in vars(complete.gate).items() if name != "MAINTENANCE"}
    stored = SimpleNamespace(**{**vars(complete), "gate": PropertyGate(**gate_members)})
    assert operation_context(APPLY, stored).host is stored
    assert reads == []


def apply_step(resources, request):
    """Plugin code: role services only from the context, only api errors raised."""
    services = resources.services.host
    services.execute.step(None, request, "observe")
    if request == "unreadable":
        raise api.StateUnreadable(["the observed state is unreadable"])
    return resources.target


def test_registry_passes_the_context_to_the_plugin_and_the_role_converts(monkeypatch):
    from netops_admin import errors

    step = Capability(Role.ADMIN, CapabilityKind.STEP_ADAPTER, APPLY.name, handler=apply_step)
    system = OperatingSystem(APPLY.os, RoleKeys(admin="fortios"), (step,))
    # The converter imports Admin modules that need the complete native registry.
    with monkeypatch.context() as patch:
        patch.setitem(vars(registry), "PLUGINS", (PluginV1(Family.FORTINET, "1", "Example", (system,)),))
        view = registry.Registry(Role.ADMIN)
    calls = []
    resources = PluginResources("edge", services=operation_context(APPLY, fixture_host(AdminHost, calls)))
    with view.pin(APPLY, nullcontext(resources)) as invoke:
        assert invoke("ok") == "edge"
        with pytest.raises(api.StateUnreadable) as refused:
            invoke("unreadable")
    assert [call[0] for call in calls] == ["execute.step", "execute.step"]
    converted = to_admin(refused.value)
    assert type(converted) is errors.StateUnreadable
    assert (converted.reason_codes, str(converted)) == (["state_unreadable"], "the observed state is unreadable")


# Boundaries ------------------------------------------------------------------------------

def test_contract_modules_import_only_core_contracts_and_stdlib():
    allowed = {"netops_core.api", "netops_core.domain", "netops_core.profile_request", "netops_core.profiles"}
    tree = ast.parse((CORE / "src/netops_core/host.py").read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            names = ["netops_core." + node.module] if node.level else [node.module]
            assert node.level <= 1
        elif isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        else:
            continue
        for name in names:
            assert name.split(".")[0] in sys.stdlib_module_names or name in allowed, (node.lineno, name)


SKELETON = ("__init__.py", *(f"{name}/__init__.py" for name in
                             ("adapter", "audit", "disclosure", "identity", "plan", "read")))


def skeleton_problems(package):
    """What the Fortinet package lacks: every initializer of the skeleton must exist (modules may be added)."""
    return [name for name in SKELETON if not (package / name).is_file()]


def test_fortinet_package_has_the_skeleton_and_passes_the_gates():
    assert skeleton_problems(CORE / "src/netops_core/plugins/ft") == []
    results = gates.check(CORE)
    assert results["core_stdlib"] == [] and results["runtime"] == []


@pytest.fixture
def core(tmp_path):
    root = tmp_path / "components/netops-core"
    (tmp_path / "src/netops").mkdir(parents=True)
    (tmp_path / "src/netops/__init__.py").write_text("__version__ = '1'")
    package = root / "src/netops_core"
    package.mkdir(parents=True)
    for name in ("api", "domain", "host"):
        source = CORE / f"src/netops_core/{name}.py"
        (package / f"{name}.py").write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    (package / "__init__.py").write_text("from netops import __version__")
    for name in ("plugins", "plugins/ft", "plugins/ft/adapter"):
        (package / name).mkdir(parents=True, exist_ok=True)
        (package / name / "__init__.py").write_text("")
    return root


def test_isolated_skeleton_is_exact_and_empty_and_a_first_module_keeps_it_valid(core):
    package = core / "src/netops_core/plugins/ft"
    for name in SKELETON:
        (package / name).parent.mkdir(parents=True, exist_ok=True)
        (package / name).write_bytes(b"")
    files = sorted(path.relative_to(package).as_posix() for path in package.rglob("*") if path.is_file())
    assert files == sorted(SKELETON) and all((package / name).read_bytes() == b"" for name in files)
    assert [error for gate in ("core_stdlib", "runtime") for error in gates.GATES[gate](core)] == []
    (package / "identity/fortios.py").write_text("MAX_DEPTH = 64\n", encoding="utf-8")
    assert skeleton_problems(package) == []
    assert [error for gate in ("core_stdlib", "runtime") for error in gates.GATES[gate](core)] == []


PLUGIN_SOURCE = (
    "from netops_core.api import StateUnreadable\n"
    "from netops_core.host import AdminHost\n\n"
    "def apply(resources, request):\n"
    "    services: AdminHost = resources.services.host\n"
    "    services.execute.step(None, request, 'observe')\n"
    "    raise StateUnreadable(['unreadable'])\n"
)


@pytest.mark.parametrize(("source", "allowed"), [
    (PLUGIN_SOURCE, True),
    ("from netops_admin.errors import Rejected\n", False),
    ("from netops_admin import execute\n", False),
    ("def apply(resources, request):\n    from netops_helper.tables import record\n", False),
    ("from importlib import import_module\nexecute = import_module('netops_admin.execute')\n", False),
])
def test_plugin_uses_the_host_contract_and_never_a_role(core, source, allowed):
    (core / "src/netops_core/plugins/ft/adapter/step.py").write_text(source, encoding="utf-8")
    errors = [error for gate in ("core_stdlib", "runtime") for error in gates.GATES[gate](core)]
    assert (errors == []) is allowed, errors


def test_fortinet_host_surface():
    """Only protocol members are present, including the read and post-audit services."""
    from netops_core.plugins.ft.read.config_read import FortinetConfiguration

    helper = fixture_host(HelperHost)
    admin = fixture_host(AdminHost)
    for service in (helper.configuration, admin.configuration):
        assert get_protocol_members(FortinetConfiguration) <= vars(service).keys()
    assert get_protocol_members(host.AdminPrediction) == vars(admin.prediction).keys()
    assert {"step", "finish", "spec", "fire_at", "Deadline"} <= vars(admin.execute).keys()
    assert callable(admin.request.parse_request) and callable(admin.enrollment.verify_oneshot)
    assert not hasattr(helper.wifi_parse, "fortios_station_signal")
    assert callable(helper.tables.request)
    assert callable(helper.triage_health.sdwan_health)
    assert callable(helper.triage_routing.arp_table)
    assert get_type_hints(host.AdminAccess.fortiadc_audit_rejected)["return"] is api.Rejected
    assert {"evaluate", "plan_tables", "new_blocking", "rule_count", "finding_count",
            "unevaluated_note", "NOT_EVALUATED", "AUDIT_UNREADABLE", "Incomplete"} <= vars(admin.audit_gate).keys()


def test_fortinet_host_references_are_declared():
    """Resolve host.group.member and local group aliases on a protocol-only fixture."""
    from netops_core.plugins.ft.adapter.backup import BackupHost
    from netops_core.plugins.ft.adapter.bindings import CertificateHost
    from netops_core.plugins.ft.adapter.fortiadc_snmp import SnmpHost

    root = CORE / "src/netops_core/plugins/ft"
    roles = {"adapter": AdminHost, "plan": AdminHost, "audit": AuditorHost}
    extensions = {cls.__name__: cls for cls in (BackupHost, SnmpHost, CertificateHost)}
    for path in root.rglob("*.py"):
        interface = roles.get(path.relative_to(root).parts[0], HelperHost)
        fixture = fixture_host(interface)
        service_groups = groups(interface)

        def extended(annotation):
            extension = extensions.get(annotation.rsplit(".", 1)[-1])
            if extension is None:
                return fixture
            return SimpleNamespace(**vars(fixture), **dict.fromkeys(extension.__annotations__))

        tree = ast.parse(path.read_text(encoding="utf-8"))
        functions = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
        for function in (n for n in ast.walk(tree) if isinstance(n, functions)):
            arguments = function.args.posonlyargs + function.args.args + function.args.kwonlyargs
            bindings = {}
            for arg in arguments:
                annotation = ast.unparse(arg.annotation) if arg.annotation else ""
                if annotation.rsplit(".", 1)[-1] in extensions:
                    bindings[arg.arg] = extended(annotation)
                elif annotation == "HelperTriageHealth":
                    bindings[arg.arg] = fixture.triage_health
                elif arg.arg == "host":
                    # These functions take an address or the overview's local read services.
                    if path.stem != "backup" and getattr(function, "name", None) != "overview_ssh":
                        bindings[arg.arg] = fixture
            for node in ast.walk(function):
                if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Attribute):
                    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                    if ast.unparse(node.value).endswith(".host"):
                        annotation = ast.unparse(node.annotation) if isinstance(node, ast.AnnAssign) else ""
                        for target in targets:
                            if isinstance(target, ast.Name):
                                bindings[target.id] = extended(annotation)
                    elif isinstance(node.value.value, ast.Name) and node.value.value.id in bindings:
                        for target in targets:
                            if isinstance(target, ast.Name) and node.value.attr in service_groups:
                                bindings[target.id] = getattr(fixture, node.value.attr)
                if not isinstance(node, ast.Attribute):
                    continue
                parent = node.value
                if isinstance(parent, ast.Name):
                    service = bindings.get(parent.id)
                elif isinstance(parent, ast.Attribute) and parent.attr == "host":
                    service = fixture
                elif isinstance(parent, ast.Attribute) and (
                    isinstance(parent.value, ast.Name) and parent.value.id in bindings
                    and parent.attr in service_groups
                    or isinstance(parent.value, ast.Attribute) and parent.value.attr == "host"
                ):
                    service = getattr(fixture, parent.attr)
                else:
                    continue
                if service is not None:
                    assert hasattr(service, node.attr), (path, node.lineno, ast.unparse(node))


def test_protocol_only_hosts_bind_native_adapters_per_operation():
    from netops_core.plugins.ft.adapter import exec_schema_fortios, fortios_maintenance, exec_fortios
    from netops_core.plugins.ft.plan import schema_runtime

    def invoke(role, os, name, host, request):
        op = Operation(role, os, name)
        resources = PluginResources("edge", services=operation_context(op, host))
        with registry.Registry(role).pin(op, nullcontext(resources)) as run:
            return run(request)

    helper = fixture_host(HelperHost)
    parsers = {}
    invoke(Role.HELPER, "fortios", "tables.register", helper, dict(parsers=parsers))
    assert len(parsers) == 12 and all(callable(parser) for parser in parsers.values())
    assert invoke(Role.HELPER, "fortios", "switch_mclag_icl", helper, dict(text="", refused=True)) == {
        "state": "not_supported"}
    with pytest.raises(ValueError, match="unknown diagnostic recipe"):
        invoke(Role.HELPER, "fortios", "diagnostics.validate", helper,
               dict(recipe="unknown", address="", interface="", count=1, timeout=1, max_bytes=1024))
    with pytest.raises(TypeError):
        invoke(Role.HELPER, "fortios", "tables.register", helper, dict(parsers={}, tables=None))
    for admin in (fixture_host(AdminHost), fixture_host(AdminHost)):
        schema = invoke(Role.ADMIN, "fortios", "execution", admin, {"format": schema_runtime.FORMAT})
        assert schema.accounts_check.func is exec_schema_fortios.accounts_check
        assert schema.accounts_check.keywords["host"] is admin
        adapter = invoke(Role.ADMIN, "fortios", "execution", admin, {})
        assert adapter.accounts_check.func is exec_fortios.accounts_check
        assert adapter.accounts_check.keywords["host"] is admin
        assert fortios_maintenance._ap_prompt_spec() is adapter.prompt_spec
        adc = invoke(Role.ADMIN, "fortiadc", "execution", admin, {})
        assert adc.plan_prechecks.keywords["host"] is admin
        assert adc.action_snapshot.keywords["host"] is admin
        plan = invoke(Role.ADMIN, "fortios", "planning", admin, {})
        assert plan.load.keywords["requests"] is admin.request
        assert plan.service_support.keywords["profiles"] is admin.profiles
        for operation, request in (("secret_bundle.create", dict(refs={}, values={})),
                                   ("secret_bundle.load", dict(access=None, refs={}))):
            bundle = invoke(Role.ADMIN, "fortios", operation, admin, request)
            assert bundle._profiles is admin.profiles
