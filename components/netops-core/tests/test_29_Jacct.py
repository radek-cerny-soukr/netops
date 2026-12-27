"""Junos account, access and platform plans without Admin or device access."""

from secrets import token_bytes, token_hex
import subprocess
import sys
from types import SimpleNamespace

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import pytest

from netops_core.api import AccessError, Rejected
from netops_core.domain import Role
from netops_core.host import converting_errors
from netops_core.plugins.ju.adapter import family_junos_build_input, family_junos_prepare
from netops_core.plugins.ju.plan import (
    junos_aaa as aaa, junos_access_profiles as access, junos_management_profiles as management,
    junos_platform_profiles as platform, junos_profile_leaves as leaves,
)


def test_profiles_run_without_registration_or_other_families():
    script = """
import sys
from netops_core import plugins
from netops_core.plugins.ju.plan import (
    junos_aaa, junos_access_profiles, junos_management_profiles, junos_platform_profiles, junos_profile_leaves,
)

order = junos_management_profiles.OBJECTS[junos_aaa.ORDER]
assert order.entries([])["system"].attributes == {}
assert "netops_core.plugins.ju.adapter.exec_junos" not in sys.modules
assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins) and not plugins._ROLES
assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
assert {name.split(".")[2] for name in sys.modules if name.startswith("netops_core.plugins.")} == {"ju"}
"""
    result = subprocess.run([sys.executable, "-B", "-c", script], capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("table", ["authentication-order", "radius-target", "tacplus-target"])
def test_aaa_dispatch_and_batch_refusal(table):
    assert aaa.TABLES == ("authentication-order", "radius-target", "tacplus-target")
    assert table in management.OBJECTS
    profile = SimpleNamespace(table=table)
    plan = SimpleNamespace(platform="junos", profile=profile, batch_step=False)
    family_junos_build_input.check_operation(plan)
    assert plan.junos_target == (table != "authentication-order")
    assert family_junos_prepare.binds_authorization(plan, profile) == plan.junos_target
    plan.batch_step = True
    with pytest.raises(Rejected) as refused:
        family_junos_build_input.check_operation(plan)
    assert refused.value.reason_codes == ["action_unsupported"]
    assert refused.value.reasons == ["Junos AAA changes require an individual operation"]


def test_order_preserves_method_sequence_and_requires_local_access():
    order = management.OBJECTS[aaa.ORDER]
    line = "set system authentication-order [ tacplus radius password ]"
    after = order.entries([line])["system"].attributes
    assert after == {"methods": "tacplus radius password"}
    assert order.edits("system", {"methods": "password"}, after) == ["delete system authentication-order", line]
    with pytest.raises(Rejected) as refused:
        management.prechecks(SimpleNamespace(lines=[]), aaa.ORDER, "system", after, {"methods": "radius"},
                             {}, "system", False)
    assert refused.value.reason_codes == ["junos_profile_scope"]
    assert refused.value.reasons == ["authentication order must include local password and each method at most once"]


def test_target_binding_and_private_undo_envelope():
    plan = dict(device="switch", table=aaa.RADIUS, key="192.0.2.1", op="delete", request_sha256="a" * 64)
    target = management.OBJECTS[aaa.RADIUS]
    root = "set " + target.path(plan["key"])
    assert target.edits(plan["key"], None, {"timeout": "4"}) == [
        root + " secret " + aaa.TOKEN, root + " timeout 4",
    ]
    value = "$9$" + token_hex(12)
    text = root + ' secret "' + value + '"'
    key = token_bytes(32)
    session = SimpleNamespace()
    host = SimpleNamespace(aesgcm=AESGCM, invalid_tag=InvalidTag)
    with converting_errors(lambda error: error, host=lambda: host, role=Role.ADMIN):
        aaa.bind(session, key, plan, None, text, None, applying=True)
        assert aaa.public_document([plan])[0][aaa.STATE] == {"tag": aaa.tag(key, plan, value)}
        assert aaa._open(key, plan) == value
        with pytest.raises(Rejected) as refused:
            aaa._open(key, dict(plan, device="other"))
        assert refused.value.reason_codes == ["secret_readback_unverified"]
    spec = aaa.spec_for_secret(session, SimpleNamespace())
    assert spec.answer_filter(text) == root + ' secret "<redacted>"'
    assert spec.sensitive_errors


def test_vault_failure_becomes_a_public_refusal():
    def unavailable(slot):
        raise AccessError("unavailable")

    with pytest.raises(Rejected) as refused:
        aaa.bind(SimpleNamespace(secret_value=unavailable), token_bytes(32), {"op": "create"},
                 SimpleNamespace(changes={aaa.REF: "slot"}), "", None, applying=False)
    assert refused.value.reasons == ["the AAA secret vault slot is not usable"]
    assert refused.value.reason_codes == ["secret_ref_unusable"]


def test_poe_preserves_unmanaged_fields_and_rejects_ambiguous_values():
    poe = access.OBJECTS[access.POE]
    port = "ge-0/0/1"
    prefix = "set poe interface " + port
    power = prefix + " maximum-power 12.00"
    lines = [prefix + " disable", power]
    entry = poe.entries(lines)[port]
    assert entry.attributes == {"maximum-power": "12"} and not entry.unsupported
    assert poe.own(lines, port) == {power}
    assert poe.entries(lines + [power])[port].unsupported == ["unmanaged or ambiguous statement"]
    with pytest.raises(Rejected) as refused:
        leaves.require_impact(port, None, False, required=True)
    assert refused.value.reason_codes == ["endpoint_impact_required"]


def test_firmware_reads_in_order_and_checks_staging_mount():
    calls = []
    answers = {
        platform.VERSION: "Model: ex4400\nJunos: 24.4R1\n",
        platform.STORAGE: "Filesystem Size Used Avail Capacity Mounted on\n"
                          "/dev/disk 2G 1G 1G 50% /\n/dev/disk 1G 1G 512K 99% /var/tmp\n",
    }

    def query(command):
        calls.append(command)
        return answers[command]

    result = platform.firmware_preflight(query, 513)
    assert calls == ["show version | no-more", "show system storage | no-more"]
    assert result == {"model": "ex4400", "version": "24.4R1", "staging_mount": "/var/tmp",
                      "available_kib_approximate": 512, "minimum_available_kib": 513, "space_check": "insufficient"}
