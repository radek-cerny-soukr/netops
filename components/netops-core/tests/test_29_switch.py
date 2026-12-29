"""Registry and host contracts for native Arista and Juniper plugins."""

from contextlib import contextmanager, nullcontext
from dataclasses import replace
import subprocess
import sys
from types import SimpleNamespace
from typing import get_protocol_members, get_type_hints
from unittest.mock import Mock

import pytest

from netops_core import api, host, plugins, registry
from netops_core.api import Family
from netops_core.domain import Operation, Role, Variant
from netops_core.plugins import ar, ju


@pytest.mark.parametrize("family", [Family.ARISTA, Family.JUNIPER])
def test_first_lookup_uses_only_the_named_package(family):
    script = f"""
import sys
from netops_core import plugins, registry
from netops_core.api import Family
from netops_core.domain import Role

family = Family({family.value!r})
module = registry.layer(family, "identity.ksys")
assert module.__name__ == "netops_core.plugins." + family.value + ".identity.ksys"
assert registry.login_patterns(next(iter(module.CONNECTION))) is not None
assert not {{"PACKAGES", "PLUGINS"}}.intersection(vars(plugins)) and not plugins._ROLES
assert not {{"netops_helper", "netops_auditor", "netops_admin"}}.intersection(sys.modules)
assert {{n.split(".")[2] for n in sys.modules if n.startswith("netops_core.plugins.")}} == {{family.value}}
plugins.PACKAGES = ()
assert registry.role_family(next(iter(module.CONNECTION)), Role.HELPER) is None
try:
    registry.layer(family, "identity.ksys")
except KeyError as error:
    assert error.args == ((family, "identity.ksys"),)
else:
    raise AssertionError("an empty package list must take precedence")
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=120)


@pytest.mark.parametrize(("package", "os", "auditor", "admin"), [
    (ar, "arista_eos", "arista-eos", "eos"),
    (ju, "juniper_junos", "juniper-junos", "junos"),
    (ju, "juniper_junos_els", "juniper-junos", None),
])
def test_manifest_and_os_contributions(package, os, auditor, admin):
    assert registry.role_family(os, Role.HELPER) is package.FAMILY
    assert registry.role_family(auditor, Role.AUDITOR) is package.FAMILY
    if admin is not None:
        assert registry.role_family(admin, Role.ADMIN) is package.FAMILY
    assert registry.role_family("ios", Role.ADMIN) is Family.CISCO
    with pytest.raises(KeyError):
        registry.role_family("unknown", Role.AUDITOR)
    ksys = registry.layer(package.FAMILY, "identity.ksys")
    assert registry.login_patterns(os) is ksys.LOGIN_PATTERNS[os]
    assert registry.firmware_records(os) is ksys.FIRMWARE_RECORDS[os]
    assert package.strict_grammars() == ()
    assert registry.strict_grammars() == plugins.ft.strict_grammars()
    with pytest.raises(KeyError):
        registry.snapshot_parser(os, "identity")


@pytest.mark.parametrize("package", [ar, ju])
def test_host_binding_is_scoped_and_refusal_runs_no_other_handler(package):
    plugin = package.declaration(Role.ADMIN)
    view = registry.Registry(Role.ADMIN)
    op = Operation(Role.ADMIN, plugin.systems[0].name, "disclosure")
    assert view.select(op).requires_host
    events = []

    class Refused(Exception):
        pass

    def response(document):
        events.append(document)
        raise Refused("refused")

    def to_api(error):
        return api.Rejected([str(error)], reason_codes=[api.VALUE_INVALID], reason_details=[{"index": 1}])

    def to_role(error):
        result = Refused(str(error))
        result.codes, result.details = error.reason_codes, error.reason_details
        return result

    def wrap(function):
        return host.role_service(function, to_api, role_argument=lambda value: value)

    groups = {}
    for name, protocol in get_type_hints(host.AdminHost).items():
        source = SimpleNamespace(**{key: Mock() for key in get_protocol_members(protocol)})
        if name == "public_output":
            source.response = response
        groups[name] = host.bind_group(protocol, source, wrap=wrap)
    admin = SimpleNamespace(**groups)
    context = host.operation_context(op, admin)
    with pytest.raises(TypeError):
        host.operation_context(replace(op, role=Role.HELPER), admin)

    @contextmanager
    def scope():
        events.append("open")
        try:
            yield api.PluginResources("target", services=context)
        finally:
            events.append("close")

    with pytest.raises(Refused) as refused:
        with host.converting_errors(to_role, to_api=to_api, host=lambda: admin, role=Role.ADMIN):
            with view.pin(op, scope()) as invoke:
                invoke(api.AdminDisclosure("document"))
    assert events == ["open", "document", "close"]
    assert str(refused.value) == "refused"
    assert refused.value.codes[0] is api.VALUE_INVALID
    assert refused.value.details == [{"index": 1}]
    with pytest.raises(RuntimeError):
        invoke(None)
    with pytest.raises(host.HostUnavailable):
        host.current_host(Role.ADMIN)
    with pytest.raises(api.MissingOperation):
        with view.pin(replace(op, name="unknown"), scope()):
            pytest.fail("unknown operation selected")
    assert events[-2:] == ["open", "close"]
    with pytest.raises(ValueError, match="handler override"):
        registry.Registry(Role.ADMIN, {(op, Variant().name): Mock()})


@pytest.mark.parametrize("package", [ar, ju])
@pytest.mark.parametrize("role", list(Role))
def test_pin_rejects_mismatched_context_before_dispatch(package, role):
    plugin = package.declaration(role)
    view = registry.Registry(role)
    op = Operation(role, plugin.systems[0].name, "disclosure")
    assert view.select(op).requires_host is (role is Role.ADMIN)
    other = Role.HELPER if role is Role.ADMIN else Role.ADMIN
    invalid = [api.OperationContext(wrong, object()) for wrong in (
        replace(op, role=other), replace(op, name="unknown"), replace(op, os="another"))]
    if role is Role.ADMIN:
        invalid.extend((None, object()))
    for context in invalid:
        with pytest.raises(api.MissingOperation) as error:
            with view.pin(op, nullcontext(api.PluginResources("target", services=context))):
                pytest.fail("invalid operation context accepted")
        assert error.value.operation == op


def test_junos_comparison_masks_credential_leaves():
    from netops_core.plugins.ju.read import config_junos_adapter as adapter

    header = "[edit system services telemetry-agent]"
    lines, counts = adapter.compare_lines(f'{header}\n+  api-token "{{value}}";\n-  description example;')
    assert lines == [header, f'+  api-token "{adapter.MASK}";', "-  description example;"]
    assert counts == dict(added_lines=1, removed_lines=1, hidden_added_lines=1,
                          hidden_removed_lines=0, unparsed_lines=0)


def test_additional_execution_services_are_bound_only_for_the_operation():
    source = SimpleNamespace(_measured=Mock(), _restarted_end=Mock(), PromptSpec=type, cycle_margin=object())
    clock = SimpleNamespace(sleep=Mock())
    common = host.bind_group(host.AdminExecution, source)
    assert not vars(common)
    junos = host.bind_group(host.JunosExecution, source, sources={"sleep": clock})
    assert vars(junos) == dict(measured=source._measured, restarted_end=source._restarted_end,
                               PromptSpec=type, sleep=clock.sleep)
    eos = host.bind_group(host.EosExecution, source)
    assert vars(eos) == dict(measured=source._measured, cycle_margin=source.cycle_margin)
