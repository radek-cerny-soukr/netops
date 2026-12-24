"""Legacy rest digests of Ruckus plans from before the redacted-v2 snapshot (1.0.17 and older).

A plan without ``snapshot_input`` was hashed over the 1.0.17 snapshot form. That form masked the value of every
line whose label names a passphrase, key, secret or similar (also ``Key Index`` and ``Key Type``). Only
``Dynamic PSK= Disabled`` stayed, and a WLAN plan without security fields (``mask_disabled``) masked that line too.
Today's snapshot masks only exact secret labels. The ``legacy=True`` paths of the WLAN listing, the radio profiles
(``wlan_lines``) and the management profiles (``_LEGACY_SECRET_LABEL``) rebuild the 1.0.17 form from it.

``LEGACY_1017`` holds the digests that the Admin code of 1.0.17 (commit ``3d066f61``) computed for the listings
of ``_legacy_target`` (the fake device of this tree, with the WLAN listing as the device prints it).
"""
from __future__ import annotations

import pytest
from fake_ruckus_e23 import FakeRuckusE23
from test_ruckus_wireless_wlans import request

from netops_admin.errors import Rejected
from netops_admin import engine, plugin_host

exec_ruckus = plugin_host.ru_layer("adapter.exec_ruckus")
ruckus = plugin_host.ru_layer("plan.ruckus")
management = plugin_host.ru_layer("plan.ruckus_management_profiles")

LEGACY_1017 = {  # (table, key of the plan, mask_disabled) -> rest digest of 1.0.17
    ("wlan", "last", True): "08f70469751a39dcb30e67bff0d130f8384e75abf6316b74de9f14cba98940de",
    ("wlan", "last", False): "8c903926adb31ff7642fe567df4d9f46e8d4886937b78917ac22f9c3776bf873",
    ("dhcp-relay", "first", False): "c1a40f3c30f2832cbe4db9b06a3f2df0d997fb467d07b71525e9ad42ad69ac77",
    ("wlan-tuning", "first", False): "56610d5f2c3e0b066de90660aafe5163769200ee2d6a086934d54c765e798cac",
    ("wlan-roaming", "first", False): "33c2f07a47a579eeeb4fc39eb357860f27d553585904c5c11209034e48477e18",
    ("aaa-server", "radius-auth", False): "0a0e7d23b6dec4978b3754bf464be89ceae2ef6aadc507253f430b5e75134501",
    ("snmpv2-agent", "agent", False): "c25deab57089366fd6e218052224c22fabdcf7a5b166b1cf88177cd0c0fee957",
    ("snmp-trap", "trap", False): "a635ae1a35e021ec7ce622a4b53be7c0c9cf470bdd949990b99328415af48cf2",
}
PUBLIC_KEY_LINES = ("      Authentication Server Key Index= 1", "      Encryption Key Type= AES")


def _legacy_target(*, agent=None):
    target = FakeRuckusE23()
    listing = target._listing
    target._listing = lambda **options: listing(reveal_passphrases=True)
    first, second = list(target.wlans)[:2]
    target.wlans[first] += [*PUBLIC_KEY_LINES, "      WEP Key= FAKE-SECRET-77", "      Mesh Passphrase= FAKE-SECRET-78",
                            "      Guest Friendly Key= Enabled", "      Backup Secret="]
    target.wlans[second] += ["      Key Index= 3", "      Dynamic PSK= Enabled"]
    target._set(target.wlans[first], "Dynamic PSK", "Disabled")
    target.agent.update({"Contact": "Network keyholder", "Location": "Office 2", **(agent or {})})
    return target


def _key(target, key):
    return {"first": list(target.wlans)[0], "last": list(target.wlans)[-1]}.get(key, key)


def _snapshot(target, table):
    return ruckus.load(exec_ruckus.with_table(target, target.snapshot(), table), None)


def _legacy(target, table, key, mask_disabled=False):
    return _snapshot(target, table).rest_digest(table, _key(target, key), legacy=True, mask_disabled=mask_disabled)


@pytest.mark.parametrize("table,key,mask_disabled", sorted(LEGACY_1017))
def test_legacy_rest_digest_is_the_one_of_1017(table, key, mask_disabled):
    target = _legacy_target()
    assert _legacy(target, table, key, mask_disabled) == LEGACY_1017[table, key, mask_disabled]
    # today's form keeps the public key index and type lines, so its digest is another one
    assert _snapshot(target, table).rest_digest(table, _key(target, key)) != LEGACY_1017[table, key, mask_disabled]


def test_legacy_wlan_lines_mask_values_and_keep_labels_and_disabled():
    target = _legacy_target()
    snapshot = _snapshot(target, ruckus.TABLE)
    first = list(target.wlans)[0]
    lines = list(snapshot.wlan_lines(first, legacy=True))
    assert lines[-6:] == ["      Authentication Server Key Index= <redacted>", "      Encryption Key Type= <redacted>",
                          "      WEP Key= <redacted>", "      Mesh Passphrase= <redacted>",
                          "      Guest Friendly Key= <redacted>", "      Backup Secret="]
    assert "      Dynamic PSK = Disabled" in lines
    assert "      Dynamic PSK = <redacted>" in list(snapshot.wlan_lines(first, legacy=True, mask_disabled=True))
    assert "FAKE-SECRET" not in "\n".join(lines)
    # today's lines keep the public values; the legacy flag is what masks them
    current = list(snapshot.wlan_lines(first))
    assert all(line in current for line in PUBLIC_KEY_LINES)
    assert "      Guest Friendly Key= Enabled" in current


def _digests(target):
    return {case: _legacy(target, case[0], case[1], case[2]) for case in LEGACY_1017}


def test_legacy_digests_do_not_depend_on_masked_values():
    base = _digests(_legacy_target())
    assert _digests(_changed_values()) == base


def _changed_values():
    target = _legacy_target(agent={"RO Community": "FAKE-SECRET-91", "RW Community": "FAKE-SECRET-92"})
    target.aaa_servers["radius-auth"]["secret"] = "FAKE-SECRET-93"
    for name in list(target.wlans)[:2]:
        block = target.wlans[name]
        for index, line in enumerate(block):
            for label, value in (("Authentication Server Key Index", "4"), ("Encryption Key Type", "TKIP"),
                                 ("WEP Key", "FAKE-SECRET-94"), ("Key Index", "5")):
                if line.startswith("      %s=" % label):
                    block[index] = "      %s= %s" % (label, value)
    return target


@pytest.mark.parametrize("variant", ["label", "blank", "disabled"])
def test_legacy_digests_see_labels_blank_values_and_disabled(variant):
    base = _digests(_legacy_target())
    if variant == "label":  # a renamed label of a masked line
        target = _legacy_target()
        block = target.wlans[list(target.wlans)[0]]
        block[block.index(PUBLIC_KEY_LINES[1])] = "      Encryption Key Kind= AES"
    elif variant == "blank":  # a blank secret value stays blank, a set one is masked
        target = _legacy_target()
        block = target.wlans[list(target.wlans)[0]]
        block[block.index("      Backup Secret=")] = "      Backup Secret= FAKE-SECRET-95"
    else:  # Dynamic PSK Disabled -> Enabled
        target = _legacy_target()
        block = target.wlans[list(target.wlans)[0]]
        index = next(index for index, line in enumerate(block) if line.replace(" ", "") == "DynamicPSK=Disabled")
        block[index] = "      Dynamic PSK = Enabled"
    changed = _digests(target)
    differs = {case for case in LEGACY_1017 if changed[case] != base[case]}
    if variant == "disabled":
        # the masked Disabled line of a plan without security fields reads the same as Enabled
        assert differs == set(LEGACY_1017) - {("wlan", "last", True)}
    else:
        assert differs == set(LEGACY_1017)


def test_legacy_management_rows_keep_public_snmp_fields_visible():
    base = _legacy(_legacy_target(), management.AAA_TABLE, "radius-auth")
    # Contact and Location are public in every form; a change is seen even though "keyholder" names a key
    assert _legacy(_legacy_target(agent={"Contact": "Other keyholder"}), management.AAA_TABLE, "radius-auth") != base
    assert _legacy(_legacy_target(agent={"Location": "Office 3"}), management.AAA_TABLE, "radius-auth") != base


@pytest.mark.parametrize("masked", [True, False])
def test_legacy_wlan_plan_without_security_fields_is_refused_even_with_the_1017_digest(masked):
    """The historical digest cannot authorize a comparison with an older Admin plan."""
    target = _legacy_target()
    snapshot = exec_ruckus.with_table(target, target.snapshot(), ruckus.TABLE).encode()
    key = _key(target, "last")
    plan = engine.build_plan("ruckus", snapshot, request(op="update", key=key, changes={"description": "legacy-1017"},
                                                         request_id="req-ruckus-legacy-1017"))
    # an Admin plan before 1.0.16 binds no rest digest (ruckus_rest_bound) and before 1.0.18 no snapshot form
    legacy = {name: value for name, value in plan.items() if name not in ("snapshot_input", "ruckus_rest_bound")}
    legacy["admin_version"] = "1.0.15"
    legacy["predicted"] = {side: None if state is None else {
        name: value for name, value in state.items() if name not in ruckus.SECURITY_FIELDS}
        for side, state in plan["predicted"].items()}
    legacy["rest_sha256"] = LEGACY_1017["wlan", "last", masked]
    legacy["plan_sha256"] = engine.plan_digest(legacy)
    with pytest.raises(Rejected, match="new preview"):
        engine.verify(legacy, snapshot, "before")
