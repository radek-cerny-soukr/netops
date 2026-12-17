"""Pinned Admin 1.0.23 plan results. Synthetic excerpts follow test_ft_plan_fortios."""
from dataclasses import replace
from types import SimpleNamespace
import re

import pytest

import ft_redact_service
from netops_core import api, plan_state as core
from netops_core.plugins.ft.plan import digest, fortios, normalize as ft
from netops_core.profiles import Profile
from ft_plan_inputs import HEADER, POLICY, Requests, attr


PROFILE = Profile("fortios", "firewall policy", (), (), re.compile(".+"), (), {
    "srcaddr": attr("srcaddr", "name-list", required=True),
    "schedule": attr("schedule"), "status": attr("status", default="enable"),
    "comment": attr("comment"), "mac": attr("mac", "mac-address"),
}, {"mode": "fixed"}, ("uuid",), {"status": ("reserved",)}, {}, "",
    create_values={"status": "enable"}, isolated_update=("comment",),
    value_requires={"status": {"enable": ("schedule",)}})
GROUPS = """config firewall addrgrp
edit Parent
set member East
next
edit East
set member Child
next
end
"""
BASE = dict(device="edge", platform="fortios", firmware="7.6.8 build3744", table="firewall address",
            key="office", op="update", commands=["change"], inverse=["restore"],
            predicted={"before": {"comment": "á"}, "after": {"comment": "new"}},
            request_sha256="req", snapshot_sha256="snap", rest_sha256="rest")
TLS = dict(BASE, platform="fortiadc", table="tls-session-counters", op="clear", endpoint_impact=True)
PLANS = [
    (BASE, False),
    (dict(BASE, device="other"), False),
    (dict(BASE, table="firewall policy", vdom="root", policy_order=["1", "2"], policy_uuid_generated=True,
          inverse_identity_changes={}, policy_move_sha256="move", snapshot_input="public",
          secret_digest="tags", security_modes={"mode": "strict"}, firmware_support={"status": "untested"}), False),
    (dict(BASE, batch_steps=[dict(BASE, plan_sha256="step")], batch_snapshots=["snap"],
          snapshot_input="public", security_modes={}), False),
    (dict(BASE, table="system admin", accounts_fp="fp", trust_before=[], trust_after=["net"],
          host_key_fingerprint="fingerprint"), False),
    (dict(BASE, table="user local", secret_operation="secret-remove", request_id="request",
          secret_identity="identity", undo_of="create"), False),
    (dict(BASE, table="port-bounce", oneshot=True, rest_scope="switch", port_impact=True), False),
    (dict(BASE, table="wireless-controller wtp", wireless_impact={"client_count": 2, "radio": 1}), False),
    (dict(BASE, table="banned-ip", op="clear"), False),
    (dict(BASE, platform="fortiadc", table="ha-failover", op="failover", fortiadc_ha_role="primary"), False),
    (TLS, False), (TLS, True),
]
HASHES = [
    "d457859f80c6760fcdef0cfc1e21541fb2313e5e243a4e8b05f67dddb1cc865f",
    "9c8a089e33691e88faa3500eafe8c546a83838413c4b12829c6d2fcb411c05f5",
    "2ece8b53641262cb988d22d79bbb290724e18320c9e8719a2258bdddc3d52a37",
    "624830f8e060aa9f21620653849f618a238da665d973d7bdc74fc2689c894866",
    "6a1efd5ec5ba43a087899afc7a554d95aa19f8b9f9879a63d8bfae65aa4ebf9e",
    "8713890c7c1e235950e29b808e996e1cf43ba8278d2d3a5b04bc6e88816783b6",
    "36b7e5b4db58f0305ed3d0f1b02fa273a334741f49eebc2c8a5ff675165c2277",
    "4a6d702f3173f28776ab42b7d8882b79ff7ba6735fbfc6b89d8070723efcdf50",
    "cb62b69c8a23b7fa94e89fe5966110409347a16be15a1d2632dc4ff01492e2a4",
    "1d39e567a81e2245b110df1dd5216afe4b4832c8aa7e251690a3ccb6ed85ab92",
    "3973d33df48b758f65c7ace5db72da213a3a3d5dd01a6405bcefd31a66bfd0cb",
    "142c624e313b5b1f3bc5099a985098b039d3ea02e7730f2019b596595dc2413b",
]


@pytest.mark.parametrize("plan,legacy,expected", [(p, old, h) for (p, old), h in zip(PLANS, HASHES, strict=True)])
def test_digest(plan, legacy, expected):
    assert digest.plan_digest(plan, legacy_adc_tls=legacy) == expected


def test_snapshot_and_selection():
    assert core.adapter_for("fortios", adapters={"fortios": fortios}) is fortios
    with pytest.raises(api.Rejected, match="unknown platform 'other'"):
        core.adapter_for("other", adapters={})
    assert core.decode_snapshot(b"\xc3\xa1") == "á"
    for raw, reason in [(b"\xff", "snapshot is not UTF-8"),
                        (b"x" * 16777217, "snapshot is larger than 16777216 bytes")]:
        with pytest.raises(api.SnapshotRejected) as error:
            core.decode_snapshot(raw)
        assert error.value.category == "snapshot unreadable"
        assert error.value.reasons == [reason]
    assert core._find_entry({"Office": 1}, "Office") == 1
    assert core._find_entry({}, "office") is None
    with pytest.raises(api.Rejected, match="key 'office' differs only in letter case from an existing object"):
        core._find_entry({"Office": 1}, "office")
    assert core._difference("x", {"x": "old"}, {}, mask="<redacted-secret>") == "x: expected str (length 3), found NoneType"


def test_state():
    values = {"uuid": "id", "status": "enable",
              "mode": "other", "mac": "AA:BB:CC:DD:EE:FF", "extra": "á"}
    assert core.full_state(PROFILE, values, normalize=ft.normalize, opaque=True) == {
        "mac": "aa:bb:cc:dd:ee:ff",
        "mode": "d448c0e0f65da7948e3edb7805b5272b54f75f427c33333157324b626f5ca51f",
        "extra": "3fb72e2031b2faa1f4a88407284e1cd7fb5f031e8728bf4a620f138a1c8306a0"}
    assert core.is_isolated_plan(PROFILE, dict(BASE, predicted={"before": values})) is True
    assert core.is_isolated_plan(PROFILE, BASE) is False
    assert core.tracks_policy_uuid(dict(BASE, policy_order=[], predicted={"before": values})) is True
    assert core.tracks_policy_uuid(BASE) is False
    assert core._without_defaults(PROFILE, {"status": "enable", "schedule": None, "comment": "x"}) == {"comment": "x"}
    assert core.unmeasured_fields("fortios", "switch-controller managed-switch/ports", fields=ft.UNMEASURED_FIELDS) == {
        "poe-status", "allowed-vlans-all"}
    keys = {("example", "route"): ("ipv6", lambda key: ":" in key)}
    assert core.unmeasured_key("example", "route", "::", keys=keys) is True
    assert core.unmeasured_key("example", "route", None, keys=keys) is False


@pytest.mark.parametrize("after,before,expected", [(True, True, "after"), (False, True, "before"), (False, False, None)])
def test_observed_side(after, before, expected):
    def verify(plan, raw, *, expect):
        assert plan is BASE and raw == b"snapshot"
        return {"result": "match" if {"before": before, "after": after}[expect] else "different"}

    assert core.observed_side(BASE, b"snapshot", engine=SimpleNamespace(verify=verify)) == expected


def test_requirements():
    valid = {"srcaddr": "East", "status": "enable", "schedule": "always"}
    assert core._check_create_values(PROFILE, valid) is None
    assert core._check_value_requirements(PROFILE, valid) is None
    with pytest.raises(api.Rejected, match="create needs srcaddr"):
        core._check_create_values(PROFILE, {})
    with pytest.raises(api.Rejected, match="create needs status enable"):
        core._check_create_values(PROFILE, {"srcaddr": "East"})
    with pytest.raises(api.Rejected, match="status enable needs schedule in the same request"):
        core._check_value_requirements(PROFILE, {"status": "enable"})


def test_changes():
    assert ft.canonical_changes(PROFILE, {"srcaddr": ["West LAN", "East"], "comment": 'say "hi"'},
                                requests=Requests) == {"srcaddr": 'East "West LAN"', "comment": 'say "hi"'}
    adc = replace(PROFILE, platform="fortiadc", attributes={"net": attr("net", "ipv4-network")})
    assert ft.canonical_changes(adc, {"net": "192.0.2.0 255.255.255.0"}, requests=Requests) == {"net": "192.0.2.0/24"}
    with pytest.raises(api.Rejected) as error:
        ft.canonical_changes(PROFILE, {"status": "reserved", "comment": "á", "unknown": None}, requests=Requests)
    assert error.value.reasons == ["attribute comment may hold printable ASCII only",
                                   "attribute status: value reserved is reserved on this platform",
                                   "attribute unknown is not in the profile"]
    with pytest.raises(api.Rejected) as error:
        ft.canonical_changes(PROFILE, {"comment": "vault-secret"}, requests=Requests)
    assert error.value.reason_codes == ["secret_ref_unusable"]


def test_registered_table():
    profile = replace(PROFILE, table="system snmp community", fixed={"query-v1-status": "disable"})
    assert ft.normalize(profile, {"query-v1-status": "enable", "other": 1}) == ({"query-v1-status": "enable"}, ["other"])
    assert ft.without_secret_attrs(profile, {"name": None, "status": "disable"}) == {"status": "disable"}
    assert ft.default_restorations(profile, {"status": None}, op="update", undo=True) == frozenset({"status"})
    assert ft.default_restorations(profile, {"status": None}, op="update", undo=False) == frozenset()
    profiles = SimpleNamespace(find_profile=lambda platform, table, firmware: replace(PROFILE, table=table))
    assert ft.tracks_registered_fortios_uuid(dict(BASE, op="create", table="firewall address6"), profiles=profiles)
    assert not ft.tracks_registered_fortios_uuid(BASE, profiles=profiles)


def test_references():
    snapshot = fortios.load(HEADER + POLICY + GROUPS, None, requests=Requests)
    entry = snapshot.entries("firewall policy")["7"]
    assert ft._entry_state(snapshot, PROFILE, entry) == ({"srcaddr": 'East "West LAN"'}, [])
    state = {"srcaddr": 'East "West LAN"', "schedule": "business hours"}
    assert ft._referenced(PROFILE, state, requests=Requests) == {"East", "West LAN", "business hours"}
    assert ft._linked(snapshot, replace(PROFILE, table="firewall addrgrp"), "East", {}, {}, set()) == {"Parent"}
    assert ft._protected_references(snapshot, PROFILE, {"names": ["CHILD", "west lan", "business hours"]},
                                    "7", {}, state, requests=Requests) == ["West LAN", "business hours", "child"]


def test_public_input():
    raw = (HEADER + POLICY).encode()
    public = ft._fortios_plan_input(raw, None, configuration=ft_redact_service)
    assert public == raw
    assert ft._fortios_plan_input(public, "root", configuration=ft_redact_service) is public
    with pytest.raises(api.Rejected) as error:
        ft._fortios_plan_input(raw, "root", configuration=ft_redact_service)
    assert error.value.reason_codes == ["fortios_vdom_scope"]


def test_reference_and_explicit_default():
    profile = replace(PROFILE, table="user local", attributes={
        "passwd-ref": attr("passwd-ref", "secret-ref"), "status": attr("status", default="enable")})
    assert ft.canonical_changes(profile, {"passwd-ref": "EXAMPLE", "status": None}, frozenset({"status"}),
                                requests=Requests, undo=True) == {"passwd-ref": "EXAMPLE", "status": None}
    with pytest.raises(api.Rejected) as error:
        ft.canonical_changes(profile, {"passwd-ref": "invalid", "status": None}, requests=Requests)
    assert error.value.reasons == [
        "attribute passwd-ref must name a vault entry (A-Z, 0-9 and _, starting with a letter)",
        "attribute status cannot be removed; set its default enable explicitly",
    ]
    assert error.value.reason_codes == ["secret_ref_unusable"]
