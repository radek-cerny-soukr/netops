"""Public Admin profile, enrollment and readiness contracts with synthetic inputs."""
from types import SimpleNamespace

import pytest

from netops_admin import import_state, profiles, readiness
from netops_admin.errors import ACTION_UNSUPPORTED, ANSWER_UNREADABLE, Rejected


def test_import_bindings_in_command_order():
    assert list(import_state._OWN_ENROLLMENT.items()) == [
        ("linux", ("--linux", ())),
        ("ruckus_zoneflex", ("--zoneflex", ("ruckus-zoneflex-",))),
        ("fabric_engine", ("--fabric-engine", ("fabric-engine-",))),
    ]
    files = ("ruckus-zoneflex-demo.json", "fabric-engine-demo.json", "exos-demo.json")
    for platform, expected in (("linux", []), ("ruckus_zoneflex", [files[0]]),
                               ("fabric_engine", [files[1]]), ("junos", [files[2]])):
        assert [name for name in files if import_state._binds(platform, name)] == expected
    assert import_state.platform("unknown") is None
    assert import_state.enrollment_option("unknown") == "--probe VALUE"


def test_key_only_tables_and_actions_in_catalogue_order():
    assert list(profiles.KEY_ONLY_TABLES.items()) == [
        ("exos", ("ntp-server", "dns-server", "dns-suffix", "virtual-router", "dhcp-trusted-port", "netlogin-port")),
        ("ios", ("dhcp-exclusion", "dhcp-relay")),
        ("iosxe", ("dhcp-exclusion", "dhcp-relay")),
        ("linux", ("ip-address", "vlan", "ntp-server", "ssh-key")),
    ]
    assert list(profiles.MAINTENANCE) == ["exos"]
    assert list(profiles.MAINTENANCE["exos"].items()) == [
        ("exos-restore", ("restore",)), ("exos-maintenance", ("status", "download", "select-image", "restart")),
    ]
    assert list(profiles.ACTIONS.items()) == [
        ("poe-cycle", ("exos", "eos", "fortios", "junos", "ios", "iosxe")),
        ("port-bounce", ("exos", "eos", "fortios", "junos", "nxos", "ios", "iosxe")),
    ]


def test_unknown_profile_is_rejected():
    with pytest.raises(Rejected) as caught:
        profiles.find_profile("exos", "unknown", None)
    assert caught.value.reason_codes == [ACTION_UNSUPPORTED]
    assert caught.value.reasons == ["no profile for exos table 'unknown'"]


def test_cli_alphabets_and_character_boundaries():
    assert list(profiles.SECRET_ALPHABETS) == [
        "junos-token", "cisco-token", "eos-ed25519-key", "fortios-printable", "wpa-passphrase", "exos-word",
    ]
    attribute = SimpleNamespace(type=profiles.SECRET_REF, length=(1, 128))
    for code in range(129):
        char = chr(code)
        printable = 33 <= code <= 126 and char not in '"\\?'
        attribute.alphabet = "fortios-printable"
        assert profiles.secret_value_valid(attribute, char) == printable, code
        attribute.alphabet = "wpa-passphrase"
        assert profiles.secret_value_valid(attribute, char * 8) == printable, code
        attribute.alphabet = "exos-word"
        word = char.isascii() and (char.isalnum() or char in "_.,:;@%+=~^*!-")
        assert profiles.secret_value_valid(attribute, char) == word, code


@pytest.mark.parametrize("size,character,allowed", [
    (7, "a", False), (8, "~", True), (63, "!", True), (64, "F", True), (64, "g", False), (65, "0", False),
])
def test_wpa_length_and_hex_boundary(size, character, allowed):
    attribute = SimpleNamespace(type=profiles.SECRET_REF, alphabet="wpa-passphrase", length=(1, 128))
    assert profiles.secret_value_valid(attribute, character * size) is allowed


def test_identity_probe_order_and_missing_object():
    assert list(readiness.IDENTITY_PROBES.items()) == [
        ("fortios", ("firewall address", "all")), ("exos", ("vlan", "Default")),
        ("eos", ("interface", "Ethernet1")), ("nxos", ("interface", "Ethernet1/1")),
        ("ios", ("interface", "description table")), ("iosxe", ("interface", "description table")),
        ("junos", ("interface", "ge-0/0/0")), ("fortiadc", ("system status", "hostname")),
        ("ruckus", ("wlan", "*")),
    ]
    observations = []
    adapter = SimpleNamespace(observe=lambda access, request: observations.append(request))
    with pytest.raises(Rejected) as caught:
        readiness._identity(adapter, None, *readiness.IDENTITY_PROBES["fortiadc"])
    assert observations == [{"table": "system status", "key": "hostname"}]
    assert caught.value.reason_codes == [ANSWER_UNREADABLE]
    assert caught.value.reasons == ["the check account does not see the built-in system status hostname"]


@pytest.mark.parametrize("platform,field,area", [("fortios", "accprofile", "sysgrp"),
                                                 ("fortiadc", "access-profile", "pool")])
def test_account_selection_query_order_and_refusal(platform, field, area):
    assert list(readiness.RIGHTS_CHECKS) == ["fortios", "fortiadc"]
    calls = []
    answers = iter([f"set {field} editor", f"set {field} viewer", f"set {area} read", "Permission denied"])

    def query(command, *, check):
        calls.append((check, command))
        return next(answers)

    access = SimpleNamespace(credential=SimpleNamespace(login="writer"), check_credential=SimpleNamespace(login="reader"),
                             own_query=query)
    write, check = readiness.RIGHTS_CHECKS[platform]
    assert write(access, None) == ("ok", "access profile editor")
    assert check(access) == ("ok", "access profile viewer: read only")
    with pytest.raises(Rejected) as caught:
        check(access)
    assert caught.value.reason_codes == ["account_rights_unreadable"]
    assert calls == [(False, 'show system admin "writer"'), (True, 'show system admin "reader"'),
                     (True, 'show system accprofile "viewer"'), (True, 'show system admin "reader"')]
