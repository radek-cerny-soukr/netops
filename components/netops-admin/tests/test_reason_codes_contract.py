import re
import unittest
from pathlib import Path

import pytest
from test_issue5_admin import delivery_bench

from netops_admin import execute
from netops_admin.errors import Rejected, BudgetExhausted, StateUnreadable
from approved_apply import approved_apply


class ReasonCodesTest(unittest.TestCase):
    def test_codes_are_explicit_and_independent_of_text(self):
        for message in ('blocked', 'odmítnuto'):
            self.assertEqual(Rejected([message], reason_codes=['device_blocked']).reason_codes, ['device_blocked'])
        self.assertEqual(Rejected(['other']).reason_codes, ['unspecified_refusal'])
        self.assertEqual(BudgetExhausted(['limit']).reason_codes, ['budget_exhausted'])
        self.assertEqual(StateUnreadable(['bad']).reason_codes, ['state_unreadable'])

    def test_state_unreadable_code_does_not_make_the_class_state_unreadable(self):
        coded = Rejected(['lock'], reason_codes=['state_unreadable'])
        self.assertEqual(coded.reason_codes, ['state_unreadable'])
        self.assertNotIsInstance(coded, StateUnreadable)
        self.assertIs(type(coded), Rejected)
        self.assertTrue(issubclass(StateUnreadable, Rejected))


def test_unusable_device_lock_is_a_plain_rejection_with_the_code(tmp_path):
    runtime, change = delivery_bench(tmp_path)
    lock = runtime.store.locks / 'lab.lock'
    lock.unlink(missing_ok=True)
    lock.symlink_to(tmp_path / 'elsewhere')
    with pytest.raises(Rejected) as caught:
        with runtime.store.lock('lab'):
            pass
    assert type(caught.value) is Rejected
    assert caught.value.reason_codes == ['state_unreadable']


def test_refresh_delivery_returns_the_record_when_the_lock_is_unusable(tmp_path):
    runtime, change = delivery_bench(tmp_path)
    record = runtime.store.operation(change)
    assert record['audit_delivery'] == 'pending'
    lock = runtime.store.locks / 'lab.lock'
    lock.unlink(missing_ok=True)
    lock.symlink_to(tmp_path / 'elsewhere')
    assert execute.refresh_delivery(runtime, record) == record
    assert runtime.store.operation(change)['audit_delivery'] == 'pending'


def test_plan_changed_carries_its_code_and_both_hashes(tmp_path):
    from fake_fortios import FakeFortiOS
    from test_execute import make_runtime, request

    device = FakeFortiOS()
    runtime = make_runtime(tmp_path, device)
    approved = request(op='update', key='spare-host', changes={'comment': 'approved'}, request_id='req-code-0001')
    expected = execute.preview(runtime, 'lab', approved)['plan_sha256']
    device.addresses['spare-host']['comment'] = 'changed meanwhile'
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, 'lab', approved, expected_plan_sha256=expected)
    assert type(caught.value) is Rejected
    assert caught.value.reason_codes == ['plan_changed']
    assert [set(detail) for detail in caught.value.reason_details] == [{'code', 'expected', 'actual'}]
    assert caught.value.reason_details[0]['expected'] == expected


def test_schema_transaction_is_bound_to_its_preview_like_every_apply():
    from types import SimpleNamespace
    from netops_core.plugins.ft.plan.schema_request import Transaction

    transaction = Transaction('lab', [], 'reason', 'request', 'req-code-0002')
    assert execute._expected_plan(transaction, 'a' * 64) == 'a' * 64
    with pytest.raises(Rejected) as caught:
        execute._expected_plan(transaction, 'A' * 64)
    assert '64 lowercase hexadecimal' in caught.value.reasons[0]
    device = SimpleNamespace(platform='fortios', name='lab')
    with pytest.raises(Rejected) as caught:
        execute._plan_required(device, transaction, None)
    assert caught.value.reason_codes == ['plan_changed']
    assert 'schema transaction' in caught.value.reasons[0]
    execute._plan_required(device, transaction, 'a' * 64)
    execute._plan_required(device, transaction, None, undo=True)


def test_undo_preview_after_an_undo_is_undo_already_done(tmp_path):
    from fake_fortios import FakeFortiOS
    from test_execute import make_runtime, request

    device = FakeFortiOS()
    runtime = make_runtime(tmp_path, device)
    first = approved_apply(runtime, 'lab', request(op='update', key='spare-host', changes={'comment': 'mine'}))
    assert execute.undo(runtime, first['change_id'], 'investigated')['result'] == 'confirmed'
    for reason in ('investigated', 'another reason'):
        with pytest.raises(Rejected) as caught:
            execute.preview_undo(runtime, first['change_id'], reason)
        assert caught.value.reason_codes == ['undo_already_done']
        assert caught.value.reasons == [execute.UNDO_DONE]


PORT_AND_POE_CODES = {
    "port_protected", "port_management_vlan", "port_uplink", "port_lag_member", "port_lldp_neighbor",
    "port_learned_mac", "port_usage_unreadable", "poe_not_capable", "poe_unsupported",
    "poe_disabled", "poe_device_not_powered", "poe_state_unreadable", "action_only_table", "action_unsupported", "undo_not_applicable",
}
CODE_PATTERNS = (
    re.compile(r'reason_codes=\["([a-z_]+)"'),
    re.compile(r'reason_code="([a-z_]+)"'),
    re.compile(r'"code": "([a-z_]+)"'),
    re.compile(r'default_code = "([a-z_]+)"'),
    re.compile(r'\["reason_codes"\] = \["([a-z_]+)"\]'),
    re.compile(r'_reject\("(backup_[a-z_]+)"'),
    re.compile(r'refuse\("(linux_[a-z_]+)"'),
    re.compile(r'"(fortios_restore_[a-z_]+)"'),
)


# The native plugin packages whose plan and adapter layers raise the Admin refusals (1.0.25: the Extreme
# plan moved from netops_admin.exos to netops_core.plugins.xt.plan, the FortiOS layers to netops_core.plugins.ft;
# 1.0.27: the Linux and Ruckus layers to lx and ru).
PLUGIN_PACKAGES = ("ft", "xt", "lx", "ru")


def _source_roots() -> list:
    import netops_core.plugins

    plugins = Path(netops_core.plugins.__file__).parent
    return [Path(execute.__file__).parent, *(plugins / name for name in PLUGIN_PACKAGES)]


def _source_codes() -> set:
    """The reason codes of the Admin source, its subpackages (netops_admin.changeset) included, of the plugin
    packages that hold the Admin layers (PLUGIN_PACKAGES), and the codes that A-REG founded for the 1.0.14 groups
    (netops_admin.slots), which hold from the commit that founded them."""
    from netops_admin import changeset, port_guard, slots

    codes = set(slots.REASON_CODES) | set(changeset.CODES) | set(port_guard.CODES)
    for path in sorted(path for root in _source_roots() for path in root.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        for pattern in CODE_PATTERNS:
            codes.update(pattern.findall(text))
    return codes


def test_the_source_scan_reaches_the_subpackages_and_the_slots():
    from netops_admin import changeset, slots

    assert (Path(changeset.__file__).parent / "__init__.py").is_file()
    assert set(slots.REASON_CODES) <= _source_codes()
    # a code of a subpackage is found by the patterns, not only through the catalogue
    assert "changeset_input_invalid" in {code for path in Path(execute.__file__).parent.rglob("*.py")
                                         if path.name == "cli.py"
                                         for pattern in CODE_PATTERNS for code in pattern.findall(path.read_text())}


def test_the_source_scan_reaches_the_plugin_packages():
    roots = _source_roots()
    assert all((root / "__init__.py").is_file() for root in roots)
    # poe_unsupported is raised only in the Extreme plan layer of the plugin
    plan = (roots[PLUGIN_PACKAGES.index("xt") + 1] / "plan" / "exos.py").read_text(encoding="utf-8")
    assert "poe_unsupported" in {code for pattern in CODE_PATTERNS for code in pattern.findall(plan)}


def test_port_and_poe_refusals_carry_named_codes():
    assert PORT_AND_POE_CODES <= _source_codes()


def test_the_version_gate_codes_are_gone_and_t1_has_its_technical_code():
    # STARTUP-1: no refusal names an untested firmware; the technical limit T1 has its own code
    codes = _source_codes()
    assert "port_action_not_measured" not in codes
    assert "safeguard_no_rest_inverse" in codes
    # Admin 1.0.14: no refusal for a missing live verification, an unverified build or the downstream-switch path
    for removed in ("profile_not_measured", "fortios_sae_stability_unverified", "port_stp_root", "port_stp_unreadable",
                    "port_upstream_path", "port_upstream_path_unreadable"):
        assert removed not in codes, removed


# admin_gate enforce (1.0.19): the port check before a one-shot action (port_guard)
PORT_CHECK_CODES = {
    "port_neighbor_switch", "port_neighbor_router", "port_neighbor_unreadable", "port_neighbor_ambiguous",
    "port_neighbor_unidentified", "port_spanning_tree_root", "port_management_path",
    "port_management_path_unreadable",
}


def test_the_port_check_codes_are_named_and_documented():
    from netops_admin import port_guard

    assert set(port_guard.CODES) == PORT_CHECK_CODES
    assert PORT_CHECK_CODES <= _source_codes()
    # the port check reuses the existing codes of a LAG member, a routed port and a tagged port
    assert {port_guard.LAG_MEMBER, port_guard.ROUTED, port_guard.UPLINK} <= _source_codes()


# Every reason code of the source has its row in docs/admin-configuration.md; a new code needs its row
# in the same change. Keep this set empty outside a wave whose public texts follow at its integration.
DOCUMENTATION_PENDING = {
    "fortios_restore_request_invalid", "fortios_restore_identity_mismatch", "fortios_restore_not_standalone",
    "fortios_restore_reboot_disabled", "fortios_restore_upload_failed", "fortios_restore_readback_mismatch",
    "fortios_restore_undo_unavailable", "fortios_restore_restart_pending", "backup_serial_unproven",
}


def test_every_reason_code_of_the_source_is_documented():
    docs = Path(__file__).resolve().parents[3] / "docs" / "admin-configuration.md"
    if not docs.is_file():
        pytest.skip("the monorepo documentation is not part of this tree")
    documented = set()
    for row in re.findall(r"^\| (`[a-z_]+`(?:, `[a-z_]+`)*) \|", docs.read_text(encoding="utf-8"), re.MULTILINE):
        documented.update(re.findall(r"`([a-z_]+)`", row))
    assert _source_codes() - documented <= DOCUMENTATION_PENDING


def test_endpoint_impact_on_an_object_without_impact_semantics_is_action_unsupported(tmp_path):
    from fake_fortios import FakeFortiOS
    from test_execute import make_runtime, request

    runtime = make_runtime(tmp_path, FakeFortiOS())
    refused = execute.preview(runtime, 'lab', request(op='update', key='spare-host', changes={'comment': 'x'},
                                                      endpoint_impact='spare-host', request_id='req-code-0002'))
    assert refused['result'] == 'rejected'
    assert refused['reason_codes'] == ['action_unsupported']
    assert any('endpoint_impact is not supported' in reason for reason in refused['reasons'])
