"""Schema execution using the existing simulated FortiOS and Admin account transcripts."""
from contextlib import nullcontext
from dataclasses import replace
from types import SimpleNamespace

import pytest

from ft_admin_pins import pin

from netops_admin import access, admin_accounts, enrollment, execute, readiness
from netops_admin.config import Config, DEFAULT_LIMITS
from netops_core import api
from netops_core.domain import Operation, Role
from netops_core.registry import Registry
from test_mutation_admin_exec_fortios import ADMINS, PROFILE
from test_plugin_ft_schema import host  # noqa: F401
from test_schema_execute import Lab
from test_schema_runtime import setup


class SchemaSession(Lab):
    profile = PROFILE

    def query(self, command):
        # Lab serves guard tables directly, bypassing the base transport check.
        self._connect()
        if command == "show system admin":
            return ADMINS
        if command == "show full-configuration system accprofile":
            return self.profile
        return super().query(command)

    raw_query = query


def test_doctor_checks_administrator_accounts(tmp_path, host):
    library, device = setup(tmp_path, True)
    device = replace(device, accounts=("operator",))
    session = SchemaSession(library)
    config = Config(str(tmp_path / "state"), str(tmp_path / "audit"), None, None,
                    dict(DEFAULT_LIMITS), {device.name: device})
    runtime = execute.Runtime(config, lambda _: session, sleep=session.advance)
    from netops_core.plugins.ft.adapter.bindings import schema_execution
    expected = admin_accounts.observe(runtime, schema_execution(host), session, device, session.snapshot())
    admin_accounts.save_baseline(runtime, device.name, expected)
    runtime.store.save_enrollment(device.name, {
        "protocol": enrollment.PROTOCOL, "binding": enrollment.binding(device, expected, device.firmware, config),
    })

    def observe(runtime, adapter, reader, target, text):
        observed = admin_accounts.observe(runtime, adapter, reader, target, text)
        assert adapter.legacy_accounts_match(reader, target, text, observed.legacy)
        assert adapter.prechecks.keywords["host"] is host
        assert adapter.hostname(reader, text) == reader.hostname
        return observed

    host = SimpleNamespace(**vars(host))
    host.access = SimpleNamespace(operation=access.operation, SchemaAccess=lambda base, device: base)
    host.admin_accounts = SimpleNamespace(observe=observe, check_baseline=admin_accounts.check_baseline)
    host.enrollment = enrollment
    report = readiness._Report()
    resources = api.PluginResources(device.name, services=SimpleNamespace(host=host))
    operation = Operation(Role.ADMIN, "fortios", "schema_runtime.doctor")
    with Registry(Role.ADMIN).pin(operation, nullcontext(resources)) as doctor:
        doctor(dict(runtime=runtime, device=device, report=report))
    checks = {item["check"]: item for item in report.checks}
    for name in ("administrator accounts", "enrollment"):
        assert checks[name]["status"] == readiness.OK, checks[name]
    assert session.applied_blocks == []


def test_account_profiles_inventory_and_legacy_match(tmp_path, host):
    from netops_core.plugins.ft.adapter import exec_schema_fortios as adapter

    library, device = setup(tmp_path)
    session = SchemaSession(library)
    text = session.snapshot()
    dev = replace(device, accounts=("operator",))
    for key in (None, b"x" * 32):
        actual = adapter.accounts_check(session, dev, text, tag_key=key, host=host)
        pin(actual)
    legacy = actual[2]
    assert adapter.legacy_accounts_match(session, dev, text, legacy, host=host)
    session.profile = PROFILE.replace("read", "read-write")
    assert not adapter.legacy_accounts_match(session, dev, text, legacy, host=host)
    with pytest.raises(api.Rejected, match="unexpected administrator inventory"):
        adapter.accounts_check(session, replace(dev, accounts=("other",)), text, host=host)
    session.profile = "config system global\nend\n"
    with pytest.raises(api.Rejected, match="profiles are not visible"):
        adapter.accounts_check(session, dev, text, host=host)


@pytest.mark.parametrize("partial_cleanup", [False, True])
def test_safeguard_install_and_verified_removal(tmp_path, partial_cleanup):
    from netops_core.plugins.ft.adapter import exec_schema_fortios as adapter

    library, device = setup(tmp_path)
    session = SchemaSession(library)
    spec = adapter.prompt_spec(adapter.hostname(session, session.snapshot()))
    assert spec.anchor == ("\n" + session.hostname).encode()
    assert spec.ends == (b"$ ", b"# ") and spec.continuation == b"\n> "
    assert spec.error("end") is None
    assert spec.error("Command fail. Return code -3")
    assert spec.typed("show ?") == "show \x16?"
    record = {"change_id": "a" * 32, "safeguard": {"fire_at": "2026-09-23 12:03:00"}}
    plan = {"inverse": ["config global", "config system global", 'set hostname "fixture"', "end", "end"]}
    assert adapter.plan_prechecks(session, device, plan) == []
    assert adapter.install_safeguard(session, record, plan, device, spec) == []
    assert not adapter.safeguard_absent(session, record)
    assert not adapter.safeguard_disarmed(session, record)
    if partial_cleanup:
        session.stitches.clear()
        assert adapter.safeguard_disarmed(session, record)
        assert adapter.remove_remaining(session, record, spec)
        assert "config system automation-stitch" not in session.applied_blocks[-1]
    else:
        assert adapter.remove_safeguard(session, record, spec)
    assert adapter.safeguard_absent(session, record)
    session.unreachable = True
    assert not adapter.safeguard_absent(session, record)
    assert not adapter.safeguard_disarmed(session, record)
    with pytest.raises(api.Rejected) as refused:
        adapter.plan_prechecks(session, device, {"inverse": ["x" * (adapter.fortios.SAFEGUARD_SCRIPT_LIMIT + 1)]})
    assert refused.value.reason_codes == ["safeguard_script_limit"]


def test_lost_session_during_cleanup_is_propagated_without_readback(tmp_path):
    from netops_core.plugins.ft.adapter import exec_schema_fortios as adapter

    session = SchemaSession(setup(tmp_path)[0])

    def lost(device, lines):
        raise api.AuditSessionLost()

    session.on_apply = lost
    with pytest.raises(api.AuditSessionLost):
        adapter.remove_safeguard(session, {"change_id": "a" * 32}, adapter.prompt_spec(session.hostname))
    assert len(session.applied_blocks) == 1
