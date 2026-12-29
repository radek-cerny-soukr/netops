"""EOS decisions shared with Cisco and the registered families."""

import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest

from netops_core.api import Rejected
from netops_core.plugins.ar.adapter import acs
from netops_core.plugins.ar.plan import eos_identity


@pytest.fixture
def profiles_loaded_once():
    """Direct layer checks need no role profiles."""


@pytest.fixture
def approval_off_unless_set():
    """Direct layer checks need no approval store."""


@pytest.fixture
def admin_gate_warn_unless_set():
    """Direct layer checks need no Admin gate."""


def test_layer_in_isolation():
    script = """
import sys
from netops_core import plugins
from netops_core.plugins.ar.adapter import acs
assert acs.family_cisco_prepare__undoes_account("account-ssh-key")
assert not {"PACKAGES", "PLUGINS"}.intersection(vars(plugins))
assert not plugins._ROLES
assert not {"netops_admin", "netops_helper", "netops_auditor"}.intersection(sys.modules)
assert all(name.split(".")[2] == "ar" for name in sys.modules if name.startswith("netops_core.plugins."))
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=60)


def test_inactive_families():
    """The formerly inactive families must now be native. Keep the original regression ID."""
    script = """
from netops_core import plugins
from netops_core.api import Family
assert tuple(p.FAMILY.value for p in plugins.PACKAGES) == ("ft", "xt", "lx", "ru", "ar", "ju", "cs")
from netops_core import registry
assert registry.native_families() == set(Family)
"""
    subprocess.run([sys.executable, "-B", "-c", script], check=True, timeout=60)


@pytest.fixture
def logins(monkeypatch):
    checks = Mock()
    monkeypatch.setattr(eos_identity, "verify_remote_logins", checks.verify)
    monkeypatch.setattr(eos_identity, "fresh_logins", checks.fresh)
    return checks


@pytest.mark.parametrize("remote", [True, False])
def test_change_and_recovery_login_order(logins, remote):
    reader, device, plan = object(), SimpleNamespace(platform="eos"), {}
    logins.verify.return_value = remote
    expected = [call.verify(reader, plan, "after")]
    if not remote:
        expected.append(call.fresh(reader))
    assert acs.family_cisco_change__new_login(reader, device, plan, "after") is (not remote)
    assert logins.mock_calls == expected
    logins.reset_mock()
    assert acs.family_cisco_recover__account_after(reader, device, plan, "after") is True
    assert logins.mock_calls == expected


@pytest.mark.parametrize("login", [acs.family_cisco_change__new_login, acs.family_cisco_recover__account_after])
@pytest.mark.parametrize("failure", ["verify", "fresh"])
def test_failed_proof_stops_the_login(logins, login, failure):
    refusal = eos_identity.refuse("unverified", "eos_identity_login_unverified")
    logins.verify.return_value = False
    getattr(logins, failure).side_effect = refusal
    with pytest.raises(Rejected) as caught:
        login(object(), SimpleNamespace(platform="eos"), {}, "after")
    assert caught.value is refusal
    assert logins.fresh.call_count == int(failure == "fresh")


@pytest.mark.parametrize("platform", ["ios", "iosxe", "nxos", "junos"])
def test_other_platforms_keep_their_own_logins_and_digest(logins, platform):
    device = SimpleNamespace(platform=platform)
    assert acs.family_cisco_change__new_login(None, device, {}, "") is NotImplemented
    assert acs.family_cisco_recover__account_after(None, device, {}, "") is False
    assert not logins.mock_calls
    bound = {"account": "original"}
    acs.family_cisco_state__bind_profile({"platform": platform}, bound)
    assert bound == {"account": "original"}


def test_only_the_key_extends_shared_account_undo():
    assert acs.family_cisco_prepare__undoes_account("account-ssh-key")
    for table in ("local-account", "management-aaa", "management-role"):
        assert not acs.family_cisco_prepare__undoes_account(table)


@pytest.mark.parametrize("options", [{}, {"endpoint_impact": "demo"}])
def test_account_digest_binds_request_and_impact(options):
    plan = dict(platform="eos", request_sha256="a" * 64, **options)
    bound = {"account": "original"}
    acs.family_cisco_state__bind_profile(plan, bound)
    assert list(bound.items()) == [
        ("account", "original"), ("request_sha256", plan["request_sha256"]),
        ("endpoint_impact", options.get("endpoint_impact")),
    ]
