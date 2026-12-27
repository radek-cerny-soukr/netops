"""Rule outcomes over redacted live captures of IOS, NX-OS, EOS and Junos.

Every body below is a device answer recorded read-only from the admin account of a lab
device (see the PROVENANCE files next to the captures). A test names any derived line.
"""
from pathlib import Path

import json

import pytest

from netops_auditor import cli, engine, l1_cli
from netops_auditor.management import validate_intent
from netops_auditor.platforms import AuditContext
from netops_core.plugins.ju.audit import checks_juniper_junos, family_junos, l1_junos
from test_channel_events_on_failure import DEVICE, LOGIN, TENANT
from test_multiplatform_collect import FIXTURES, Transport, session


ROOT = Path(__file__).parent / "fixtures"
IOS = ROOT / "cisco-ios-taxonomy" / "iosv-15.9"
NXOS = ROOT / "cisco-nxos-taxonomy" / "nexus9000v-9.3.12"
EOS = ROOT / "arista-eos-taxonomy" / "ceos-4.36.1F"
JUNOS = ROOT / "juniper-junos-taxonomy" / "vjunos-26.2R1.7"


def _rules(catalog):
    return {rule.id.removeprefix(catalog + "."): rule for rule in engine.load_catalog(catalog)}


def _evaluate(catalog, metadata, names, intent=None):
    rules = _rules(catalog)
    context = AuditContext(validate_intent(intent or {}, catalog), metadata, live=True)
    selected = [rules[name] for name in names]
    findings, states = engine.evaluate(metadata.tree, TENANT, DEVICE, selected, context=context)
    hits = {}
    for item in findings:
        hits.setdefault(item.rule_id.removeprefix(catalog + "."), []).append((item.object_key, dict(item.evidence)))
    return {name: sorted(found, key=repr) for name, found in hits.items()}, {name: states[rules[name].id] for name in names}


# IOS ---------------------------------------------------------------------------------------

IOS_RUNNING = (IOS / "show-running-config.txt").read_bytes()
IOS_ROOT = {
    "show privilege": b"Current privilege level is 15\n",
    # The real IOSv 15.9 answer for a privilege-level session without a parser view.
    "show parser view": b"No view is active ! Currently in Privilege Level Context\n",
    "show snmp user": b"%SNMP agent not enabled\n",
    "show ip ssh": (IOS / "show-ip-ssh.txt").read_bytes(),
}


def _ios(body, answers):
    snapshot, _ = Transport(l1_cli.RUNNING, body, answers).collect("cisco_ios")
    assert snapshot.metadata.complete
    return snapshot.metadata


def test_ios_capture_vty_timeout_lockout_and_defaults_at_privilege_15():
    names = ("mgmt.telnet-enabled", "mgmt.ssh-v2", "mgmt.idle-timeout", "mgmt.lockout", "mgmt.http-enabled",
             "time.no-ntp-source", "snmp.v3-auth-priv", "aaa.local-password-storage")
    metadata = _ios(IOS_RUNNING, IOS_ROOT)
    assert metadata.visibility("ipv6 access-list").reason == "verified-profile"
    hits, states = _evaluate("cisco-ios", metadata, names)
    # vty 0 4 prints `exec-timeout 15 0`; vty 5 15 omits the 10 minute default.
    assert hits == {
        "mgmt.idle-timeout": [(f"vty:{line}", {"seconds": 900}) for line in range(5)],
        "mgmt.lockout": [("global", {"state": "missing"})],
    }
    assert set(states.values()) == {(engine.EVALUATED, "")}


def test_ios_capture_at_a_lower_privilege_keeps_only_printed_evidence():
    # The same text read at privilege 1 cannot prove omitted defaults or the absence of lines.
    lower = {**IOS_ROOT, "show privilege": b"Current privilege level is 1\n",
             "show parser view": b"% Authorization failed.\n"}
    metadata = _ios(IOS_RUNNING, lower)
    assert metadata.visibility("ipv6 access-list").state == "unproven"
    hits, states = _evaluate("cisco-ios", metadata, ("mgmt.idle-timeout", "mgmt.lockout", "time.no-ntp-source"))
    assert hits == {"mgmt.idle-timeout": [(f"vty:{line}", {"seconds": 900}) for line in range(5)]}
    assert states["mgmt.idle-timeout"][0] == engine.NOT_EVALUATED
    assert states["mgmt.lockout"][0] == engine.NOT_EVALUATED
    assert states["time.no-ntp-source"] == (engine.NOT_EVALUATED, "unproven: external NTP source visibility")


def test_ios_offline_without_any_ntp_section_is_not_evaluated(tmp_path, capsys):
    config = tmp_path / "ios.conf"
    config.write_text("version 15.9\nend\n")
    assert cli.main(["run", "--platform", "cisco-ios", "--tenant", TENANT, "--device", DEVICE,
                     "--config", str(config), "--json"]) == cli.EXIT_INCOMPLETE
    status = json.loads(capsys.readouterr().out)["rule_status"]["cisco-ios.time.no-ntp-source"]
    assert (status["status"], status["reason"]) == (engine.NOT_EVALUATED, "unproven: external NTP source visibility")


def test_ios_hidden_transport_cannot_prove_the_vty_timeout_applies():
    # Derived: the first VTY group is disabled. Its timeout stays visible after RBAC hides transport.
    full = IOS_RUNNING.replace(b"transport input ssh", b"transport input none", 1)
    partial = full.replace(b" transport input none\n", b"", 1)
    assert partial != full
    names = ("mgmt.idle-timeout",)
    hits, states = _evaluate("cisco-ios", _ios(full, IOS_ROOT), names)
    assert hits == {} and states[names[0]] == (engine.EVALUATED, "")
    lower = {**IOS_ROOT, "show privilege": b"Current privilege level is 1\n"}
    hits, states = _evaluate("cisco-ios", _ios(partial, lower), names)
    assert hits == {} and states[names[0]] == (engine.NOT_EVALUATED, "unproven: effective VTY ranges")


def _with_ntp(lines):
    return IOS_RUNNING.replace(b"ntp server 198.51.100.7\n", lines)


@pytest.mark.parametrize("lines", [
    # IOSv 15.9 prints the family keyword before a resolved host name (lab capture).
    b"ntp server ip ntp-a.example\nntp server ip ntp-b.example\nno ntp server ip ntp-a.example\n",
    b"ntp server ipv6 ntp6-a.example\nntp server ip ntp-a.example\nno ntp server ip ntp-a.example\n",
    b"ntp server vrf blue ip ntp-a.example\nntp server vrf blue ip ntp-b.example\n"
    b"no ntp server vrf blue ip ntp-a.example\n",
], ids=["ip", "ipv6", "vrf"])
def test_ios_ntp_family_keyword_is_not_the_server_identity(lines):
    hits, states = _evaluate("cisco-ios", _ios(_with_ntp(lines), IOS_ROOT), ("time.no-ntp-source",))
    assert hits == {}
    assert states["time.no-ntp-source"] == (engine.EVALUATED, "")


def test_ios_ntp_auth_reads_the_key_after_a_host_name():
    lines = (b"ntp authentication-key 1 md5 SECRET-DATA 7\nntp authenticate\nntp trusted-key 1\n"
             b"ntp server ip ntp-a.example key 1\nntp server vrf blue ip ntp-b.example\n")
    hits, states = _evaluate("cisco-ios", _ios(_with_ntp(lines), IOS_ROOT), ("time.ntp-auth",),
                             {"ntp_auth_required": True})
    assert hits == {"time.ntp-auth": [("ntp-sources", {"count": 1, "state": "authentication-missing"})]}
    assert states["time.ntp-auth"] == (engine.EVALUATED, "")


def test_ios_l2_capture_correlates_running_config_with_switchport_readback():
    captures = FIXTURES / "ios_ios_switchports"
    port = "GigabitEthernet1/0"
    edge, trunk = "l2.default-vlan", "l2.trunk-native"
    access_mode = (captures / "switchport-before.txt").read_bytes()
    assert b"Administrative Mode: static access" in access_mode and b"Access Mode VLAN: 1" in access_mode
    hits, states = _evaluate("cisco-ios", _ios((captures / "baseline.conf").read_bytes(), IOS_ROOT), (edge,),
                             {"ports": {port: {"role": "edge", "default_vlan_allowed": False}}})
    assert hits == {} and states[edge] == (engine.EVALUATED, "")  # Administratively shut down.
    trunk_mode = (captures / "switchport-trunk.txt").read_bytes()
    assert b"Administrative Mode: trunk" in trunk_mode and b"Trunking Native Mode VLAN: 3780" in trunk_mode
    hits, states = _evaluate("cisco-ios", _ios((captures / "trunk.full.conf").read_bytes(), IOS_ROOT), (trunk,),
                             {"ports": {port: {"role": "trunk", "native_vlan": 1}}})
    assert hits == {trunk: [(port, {"vlan": 3780, "expected": 1})]}
    assert states[trunk] == (engine.EVALUATED, "")


# NX-OS -------------------------------------------------------------------------------------

NXOS_RUNNING = (NXOS / "show-running-config.txt").read_bytes()
NXOS_SNMP = (NXOS / "show-snmp-user.txt").read_bytes()


def _nxos(snmp=NXOS_SNMP, body=NXOS_RUNNING, *, full=True):
    # The device lists the collecting account; the capture's account name is replaced by the test login.
    accounts = (NXOS / "show-user-account.txt").read_bytes().replace(b"example-admin", LOGIN.encode())
    if not full:
        accounts = session("cisco_nxos", full=False)["show user-account"]
    answers = {"show snmp user": snmp, "show user-account": accounts,
               "show nxapi": b"                  ^\n% Incomplete command at '^' marker.\n"}
    snapshot, _ = Transport(l1_cli.RUNNING, body, answers).collect("cisco_nxos")
    assert snapshot.metadata.complete
    return snapshot.metadata


def test_nxos_capture_ends_with_the_documented_blank_lines_and_proves_the_profile():
    assert NXOS_RUNNING.endswith(b"\n\n\n\n\n")
    assert _nxos().visibility("aaa").reason == "verified-profile"


def test_nxos_capture_defaults_match_running_config_all():
    # show-running-config-all-excerpts.txt: a bare Ethernet port is `switchport mode access`,
    # `switchport access vlan 1`, `switchport trunk native vlan 1`, `no spanning-tree bpduguard`,
    # `storm-control broadcast level 100.00` and `no shutdown`; line vty has `exec-timeout 30`;
    # login is `aaa authentication login default local` with no `aaa authentication rejected`.
    edge = {"role": "edge", "default_vlan_allowed": False, "storm_control_required": True}
    intent = {"ports": {"Ethernet1/3": edge, "Ethernet1/2": edge, "Ethernet1/4": {"role": "unused"},
                        "Ethernet1/1": {"role": "trunk", "native_vlan": 10}}}
    names = ("l2.default-vlan", "l2.bpdu-guard", "l2.storm-control", "l2.trunk-native", "ports.unused-up",
             "mgmt.idle-timeout", "mgmt.lockout", "snmp.v3-auth-priv")
    hits, states = _evaluate("cisco-nxos", _nxos(), names, intent)
    assert hits == {
        "l2.default-vlan": [("Ethernet1/3", {"vlan": 1})],
        "l2.bpdu-guard": [("Ethernet1/2", {"state": "unprotected"}), ("Ethernet1/3", {"state": "unprotected"})],
        "l2.storm-control": [("Ethernet1/2", {"state": "disabled"}), ("Ethernet1/3", {"state": "disabled"})],
        "l2.trunk-native": [("Ethernet1/1", {"vlan": 1, "expected": 10})],
        "ports.unused-up": [("Ethernet1/4", {"state": "admin-up"})],
        "mgmt.lockout": [("global", {"state": "disabled"})],
        "snmp.v3-auth-priv": [("des", {"privacy": "des", "count": 3})],
    }
    assert set(states.values()) == {(engine.EVALUATED, "")}


def test_nxos_lockout_default_needs_the_proven_profile():
    hits, states = _evaluate("cisco-nxos", _nxos(full=False), ("mgmt.lockout",))
    assert hits == {} and states["mgmt.lockout"][0] == engine.NOT_EVALUATED


def test_nxos_notification_target_users_are_not_login_users():
    # Derived: one row under the captured, otherwise empty, inform-user header.
    snmp = NXOS_SNMP.rstrip(b"\n") + b"\ninform-user                   md5       des           \n"
    hits, states = _evaluate("cisco-nxos", _nxos(snmp=snmp), ("snmp.v3-auth-priv",))
    assert hits == {"snmp.v3-auth-priv": [("des", {"privacy": "des", "count": 3})]}
    assert states["snmp.v3-auth-priv"] == (engine.EVALUATED, "")


def test_nxos_vlan_one_needs_effective_switchport_mode():
    # Derived: an access VLAN saved on a trunk. RBAC hides the explicit trunk mode.
    trunk = b"interface Ethernet1/3\n  switchport\n  switchport mode trunk\n  switchport access vlan 1\n"
    body = NXOS_RUNNING.replace(b"interface Ethernet1/3\n", trunk, 1)
    assert body != NXOS_RUNNING
    intent = {"ports": {"Ethernet1/3": {"role": "edge", "default_vlan_allowed": False}}}
    name = "l2.default-vlan"
    assert _evaluate("cisco-nxos", _nxos(body=body), (name,), intent) == ({}, {name: (engine.EVALUATED, "")})
    partial = body.replace(trunk, trunk.replace(b"  switchport mode trunk\n", b""))
    assert _evaluate("cisco-nxos", _nxos(body=partial, full=False), (name,), intent) == (
        {}, {name: (engine.NOT_EVALUATED, "visibility-unproven")})


@pytest.mark.parametrize("table", ["header-only", "framed-subset", "unknown-row"])
def test_nxos_snmp_requires_a_complete_recognized_user_table(table):
    header = next(row for row in NXOS_SNMP.splitlines() if row.startswith(b"User "))
    if table == "header-only":
        output = header + b"\n"
    else:
        # Derived: a role-filtered table can retain framing. An unfamiliar algorithm can occur even
        # in an administrator's table and must not be treated as an absent or compliant account.
        row = next(row for row in NXOS_SNMP.splitlines() if row.startswith(b"admin "))
        output = NXOS_SNMP.replace(row, b"admin unknown unknown network-admin")
        if table == "framed-subset":
            output = b"".join(line for line in NXOS_SNMP.splitlines(keepends=True)
                              if not line.startswith((b"admin ", b"example-ro ", b"example-admin ")))
    body = b"".join(line for line in NXOS_RUNNING.splitlines(keepends=True)
                    if not line.startswith(b"snmp-server user "))
    name = "snmp.v3-auth-priv"
    hits, states = _evaluate("cisco-nxos", _nxos(snmp=output, body=body, full=(table == "unknown-row")), (name,))
    assert states[name] == (engine.NOT_EVALUATED, "visibility-unproven")
    if table != "unknown-row":
        assert hits == {}


@pytest.mark.parametrize("method", [b"", b"aaa authentication login default local\n"], ids=["implicit", "explicit"])
def test_nxos_fallback_is_not_the_login_method(method):
    defaults = (NXOS / "show-running-config-all-excerpts.txt").read_bytes()
    fallback = next(row for row in defaults.splitlines(keepends=True) if row.startswith(
        b"aaa authentication login default fallback "))
    body = NXOS_RUNNING.replace(b"line vty\n", method + fallback + b"line vty\n", 1)
    name = "mgmt.lockout"
    assert _evaluate("cisco-nxos", _nxos(body=body), (name,)) == (
        {name: [("global", {"state": "disabled"})]}, {name: (engine.EVALUATED, "")})


# EOS ---------------------------------------------------------------------------------------

EOS_RUNNING = (EOS / "show-running-config.txt").read_bytes()
EOS_SECTIONS = (EOS / "snmp-and-standard-acl.txt").read_text()


def _eos_part(command):
    """The lines that answered one command in the capture."""
    blocks = EOS_SECTIONS.split("# ")[1:]
    block = next(item for item in blocks if item.startswith(command + "\n"))
    return block[len(command) + 1:]


def _eos(extra, *, snmp=b"", full=True):
    body = EOS_RUNNING.replace(b"!\nend", b"!\n" + extra + b"!\nend")
    answers = {"show snmp user": snmp, **session("arista_eos", full=full, login=LOGIN)}
    snapshot, _ = Transport(l1_cli.RUNNING, body, answers).collect("arista_eos")
    assert snapshot.metadata.complete
    return snapshot.metadata


SNMP_SECTION = _eos_part("show running-config section snmp").encode()
SNMP_USERS = _eos_part("show snmp user").encode()


@pytest.mark.parametrize("auxiliary", [b"", SNMP_USERS], ids=["running-config", "show-snmp-user"])
def test_eos_v3_users_with_localized_keys_and_the_real_user_table(auxiliary):
    hits, states = _evaluate("arista-eos", _eos(SNMP_SECTION, snmp=auxiliary), ("snmp.v3-auth-priv",))
    assert [(key, evidence["count"]) for key, evidence in hits["snmp.v3-auth-priv"]] == [("users", 1)]
    assert states["snmp.v3-auth-priv"] == (engine.EVALUATED, "")


def test_eos_real_user_table_proves_privacy_when_the_line_hides_it():
    # Derived: the priv user's line without its key material, so only the device table proves privacy.
    section = SNMP_SECTION.replace(b" auth sha SECRET-DATA priv aes SECRET-DATA\n", b"\n")
    section = b"\n".join(line for line in section.split(b"\n") if b"example-auth" not in line)
    for auxiliary, expected in ((b"", engine.NOT_EVALUATED), (SNMP_USERS, engine.EVALUATED)):
        hits, states = _evaluate("arista-eos", _eos(section, snmp=auxiliary), ("snmp.v3-auth-priv",))
        assert hits == {} and states["snmp.v3-auth-priv"][0] == expected


ACL_SECTION = _eos_part("show running-config section access-list").encode()


@pytest.mark.parametrize(("prefixes", "expected"), [
    (["192.0.2.0/24", "198.51.100.7/32", "2001:db8::/32"], {}),
    (["192.0.2.0/24", "2001:db8::/32"], {"mgmt.access-acl": [("default:ipv4", {"reason": "ssh-acl-admits-other-sources"})]}),
])
def test_eos_standard_acl_bound_to_management_ssh(prefixes, expected):
    # Derived binding lines; the standard lists are the captured section.
    binding = b"management ssh\n   ip access-group EXAMPLE-STD in\n   ipv6 access-group EXAMPLE-STD6 in\n"
    hits, states = _evaluate("arista-eos", _eos(ACL_SECTION + b"!\n" + binding), ("mgmt.access-acl",),
                             {"management_prefixes": prefixes})
    assert hits == expected
    assert states["mgmt.access-acl"] == (engine.EVALUATED, "")


def test_eos_filtered_standard_acl_can_hide_a_preceding_deny():
    # Derived binding and ACE action; the ACL body and tested line order come from the capture.
    binding = b"management ssh\n   ip access-group EXAMPLE-STD in\n"
    full = ACL_SECTION.replace(b"ip access-list standard EXAMPLE-STD\n",
                               b"ip access-list standard EXAMPLE-STD\n   1 deny host 198.51.100.7\n")
    partial = b"".join(line for line in full.splitlines(keepends=True) if b"1 deny host 198.51.100.7" not in line)
    assert partial != full
    name = "mgmt.access-acl"
    intent = {"management_prefixes": ["192.0.2.0/24"]}
    assert _evaluate("arista-eos", _eos(full + b"!\n" + binding), (name,), intent) == (
        {}, {name: (engine.EVALUATED, "")})
    assert _evaluate("arista-eos", _eos(partial + b"!\n" + binding, full=False), (name,), intent) == (
        {}, {name: (engine.NOT_EVALUATED, "ssh-acl-contents-unproven")})


def test_eos_visible_secure_v3_user_does_not_prove_other_users_are_secure():
    # Derived RBAC subset: keep the secure user and an explicit active VRF, hiding the weak user.
    section = b"".join(line for line in SNMP_SECTION.splitlines(keepends=True)
                       if not line.startswith(b"snmp-server user example-auth "))
    assert section != SNMP_SECTION
    name = "snmp.v3-auth-priv"
    assert _evaluate("arista-eos", _eos(section + b"snmp-server vrf default\n", full=False), (name,)) == (
        {}, {name: (engine.NOT_EVALUATED, "snmp-v3-users-unproven")})


def test_eos_community_without_explicit_vrf_uses_the_verified_default():
    name = "snmp.v1v2c-community"
    # Derived replay of the committed capture's experiment (see PROVENANCE).
    assert _eos_part("show snmp").strip() == "SNMP agent enabled in VRFs: default"
    community = b"snmp-server community SECRET-DATA ro\n"
    assert _evaluate("arista-eos", _eos(community), (name,)) == (
        {name: [("communities", {"reason": "v1v2c-communities-configured", "count": 1})]},
        {name: (engine.EVALUATED, "")})


def test_eos_capture_accounts_use_sha512_secrets():
    hits, states = _evaluate("arista-eos", _eos(b""), ("aaa.local-password-storage",))
    assert hits == {} and states["aaa.local-password-storage"] == (engine.EVALUATED, "")


# Junos -------------------------------------------------------------------------------------

JUNOS_CONFIG = (JUNOS / "show-configuration-display-set.txt").read_text()
RANGE_CAPTURE = (JUNOS / "interface-range.txt").read_text()


def _junos_range_config():
    """The full capture with its interfaces hierarchy replaced by the committed interface-range capture."""
    interfaces = [line for line in RANGE_CAPTURE.split("\n") if line.startswith("set interfaces ")]
    lines = [line for line in JUNOS_CONFIG.split("\n") if not line.startswith("set interfaces ")]
    at = next(index for index, line in enumerate(lines) if line.startswith("set multi-chassis"))
    return "\n".join(lines[:at] + interfaces + lines[at:])


def _junos(config=JUNOS_CONFIG, *, full=True):
    alias = "juniper_junos_els"
    # Place derived statements ahead of the captured final hierarchy, as in display set output.
    lines = config.splitlines()
    vlans = [line for line in lines if line.startswith("set vlans ")]
    preceding = [line for line in lines if not line.startswith("set vlans ")]
    body = ("\n".join(preceding + vlans) + "\n").encode()
    answers = {family_junos.JUNOS_INHERITANCE: body, **session(alias, full=full)}
    snapshot, _ = Transport(family_junos.JUNOS_CONFIG, body, answers).collect(alias)
    assert snapshot.metadata.complete
    assert (snapshot.metadata.visibility("interfaces").reason == "verified-profile") is full
    return snapshot.metadata


@pytest.mark.parametrize("full", [True, False])
def test_junos_interface_range_members_take_the_range_statements(full):
    # Operational answers in interface-range.txt: ge-0/0/5 is an untagged member of D20 and
    # ge-0/0/8 is administratively down; ge-0/0/6 adds only its own description.
    edge = {"role": "edge", "default_vlan_allowed": False}
    intent = {"ports": {"ge-0/0/5": edge, "ge-0/0/6": edge, "ge-0/0/7": {"role": "unused"},
                        "ge-0/0/8": {"role": "unused"}}}
    hits, states = _evaluate("juniper-junos", _junos(_junos_range_config(), full=full),
                             ("l2.default-vlan", "ports.unused-up"), intent)
    if full:
        assert hits == {"ports.unused-up": [("ge-0/0/7", {"state": "unused-port-not-disabled"})]}
        assert set(states.values()) == {(engine.EVALUATED, "")}
    else:
        assert hits == {}
        assert set(states.values()) == {(engine.NOT_EVALUATED, "visibility-unproven")}


def test_junos_wildcard_member_stays_unresolved():
    wildcard = RANGE_CAPTURE.replace("member ge-0/0/5", "member ge-0/0/*")
    tree = l1_junos.parse("\n".join(line for line in wildcard.split("\n") if line.startswith("set ")))
    assert checks_juniper_junos._ranges(tree, "ge-0/0/5") == ([], True)
    assert checks_juniper_junos._ranges(_junos(_junos_range_config()).tree, "ge-0/0/5") == (["EXAMPLE-R"], False)
    assert checks_juniper_junos._ranges(_junos(_junos_range_config()).tree, "ge-0/0/9") == ([], False)


def test_junos_access_port_outside_vlan_one_with_the_real_session_proof():
    # The live super-user session proves every family except the end of the last `vlans` hierarchy.
    metadata = _junos()
    assert metadata.visibility("interfaces").reason == "verified-profile"
    assert metadata.visibility("vlans").reason != "verified-profile"
    edge = {"role": "edge", "default_vlan_allowed": False}
    hits, states = _evaluate("juniper-junos", metadata, ("l2.default-vlan",), {"ports": {"ge-0/0/1": edge}})
    assert hits == {} and states["l2.default-vlan"] == (engine.EVALUATED, "")
    # `vlan members default` names a VLAN without a visible vlan-id: still not evaluated.
    hits, states = _evaluate("juniper-junos", metadata, ("l2.default-vlan",), {"ports": {"ge-0/0/2": edge}})
    assert hits == {} and states["l2.default-vlan"][0] == engine.NOT_EVALUATED


@pytest.mark.parametrize("switching_owner", ["ge-0/0/1", "interface-range EXAMPLE-SWITCH"])
def test_junos_native_vlan_can_come_from_a_different_range(switching_owner):
    # Derived from the range and switching captures: keep membership and switching on separate owners.
    config = "\n".join(line for line in _junos_range_config().splitlines()
                       if not line.startswith("set interfaces ge-0/0/1 ")) + "\n"
    if switching_owner.startswith("interface-range "):
        config += f"set interfaces {switching_owner} member ge-0/0/1\n"
    config += (
        "set interfaces interface-range EXAMPLE-NATIVE member ge-0/0/1\n"
        "set interfaces interface-range EXAMPLE-NATIVE native-vlan-id 20\n"
        f"set interfaces {switching_owner} unit 0 family ethernet-switching interface-mode trunk\n"
        f"set interfaces {switching_owner} unit 0 family ethernet-switching vlan members D20\n"
    )
    rule = "l2.trunk-native"
    intent = {"ports": {"ge-0/0/1": {"role": "trunk", "native_vlan": 20}}}
    assert _evaluate("juniper-junos", _junos(config), (rule,), intent) == ({}, {rule: (engine.EVALUATED, "")})
    conflict = config + ("set interfaces interface-range EXAMPLE-OTHER member ge-0/0/1\n"
                         "set interfaces interface-range EXAMPLE-OTHER native-vlan-id 10\n")
    assert _evaluate("juniper-junos", _junos(conflict), (rule,), intent) == (
        {}, {rule: (engine.NOT_EVALUATED, "interface-range-unproven")})


def test_junos_disabled_irb_unit_zero_does_not_hide_other_units():
    # Derived: replace the management path with a filtered fxp0/inet and deactivate only unit 0.
    config = "\n".join(line for line in JUNOS_CONFIG.splitlines()
                       if not line.startswith(("set interfaces fxp0 ", "set interfaces lo0 "))) + "\n"
    config += """set interfaces fxp0 unit 0 family inet address 192.0.2.2/24
set interfaces fxp0 unit 0 family inet filter input EXAMPLE-MGMT
set firewall family inet filter EXAMPLE-MGMT term allow from source-address 192.0.2.0/24
set firewall family inet filter EXAMPLE-MGMT term allow from protocol tcp
set firewall family inet filter EXAMPLE-MGMT term allow from destination-port ssh
set firewall family inet filter EXAMPLE-MGMT term allow then accept
"""
    rule = "mgmt.access-acl"
    intent = {"management_prefixes": ["192.0.2.0/24"]}
    gap = ({}, {rule: (engine.NOT_EVALUATED, "in-band-management-unproven")})
    assert _evaluate("juniper-junos", _junos(config), (rule,), intent) == gap
    config += "set interfaces irb unit 0 family inet address 192.0.2.3/24\ndeactivate interfaces irb unit 0\n"
    assert _evaluate("juniper-junos", _junos(config), (rule,), intent) == gap
    lo0 = ("set interfaces lo0 unit 0 family inet address 192.0.2.6/32\n"
           "set interfaces lo0 unit 0 family inet filter input EXAMPLE-MGMT\n")
    assert _evaluate("juniper-junos", _junos(config + lo0), (rule,), intent) == (
        {}, {rule: (engine.EVALUATED, "")})


@pytest.mark.parametrize("disabled", [False, True])
def test_junos_visible_ntp_server_needs_complete_system_hierarchy(disabled):
    # Reuse the captured server; the disable and role-filtered combinations are derived.
    rule = "time.no-ntp-source"
    source = (FIXTURES / "junos_26_2R1_7" /
              "show-configuration-system-ntp-display-set__junos_port_ownership.txt").read_text()
    server = next(line for line in source.splitlines() if line.startswith("set system ntp server "))
    config = JUNOS_CONFIG + server + "\n"
    assert _evaluate("juniper-junos", _junos(config, full=False), (rule,)) == (
        {}, {rule: (engine.NOT_EVALUATED, "visibility-unproven")})
    if disabled:
        config += "set system ntp disable\n"
    hits = {rule: [("ntp", {"state": "no-active-source"})]} if disabled else {}
    assert _evaluate("juniper-junos", _junos(config), (rule,)) == (hits, {rule: (engine.EVALUATED, "")})
    if disabled:
        assert _evaluate("juniper-junos", _junos(config, full=False), (rule,)) == (
            {}, {rule: (engine.NOT_EVALUATED, "visibility-unproven")})


def test_junos_captured_filter_with_policer_count_and_terminal_accept():
    intent = {"management_prefixes": ["192.0.2.0/24"]}
    rule = "mgmt.access-acl"
    # Derived binding to the real filter on a single addressed management path.
    config = "\n".join(line for line in JUNOS_CONFIG.splitlines()
                       if not line.startswith(("set interfaces fxp0 ", "set interfaces irb "))) + "\n"
    config += "set interfaces lo0 unit 0 family inet filter input example-test\n"
    hits, states = _evaluate("juniper-junos", _junos(config), (rule,), intent)
    assert hits == {rule: [("lo0.0/inet", {"state": "management-prefixes-differ"})]}
    assert states[rule] == (engine.EVALUATED, "")
    config = config.replace("t1 from protocol icmp\n", "t1 from protocol tcp\n"
                            "set firewall family inet filter example-test term t1 from destination-port ssh\n"
                            "set firewall family inet filter example-test term t1 from source-address 192.0.2.0/24\n")
    config = config.replace("term rest then accept", "term rest then discard")
    assert _evaluate("juniper-junos", _junos(config), (rule,), intent) == ({}, {rule: (engine.EVALUATED, "")})
    config = config.replace("term t1 then accept", "term t1 then next term")
    assert _evaluate("juniper-junos", _junos(config), (rule,), intent) == (
        {}, {rule: (engine.NOT_EVALUATED, "management-filter-terms-unproven")})


def test_junos_stp_storm_and_ssh_variants_against_the_verified_capture():
    stp, storm, ssh = "l2.bpdu-guard", "l2.storm-control", "mgmt.lockout"
    names = (stp, storm, ssh)
    intent = {"ports": {"ge-0/0/1": {"role": "edge", "storm_control_required": True}}}
    # Derived leaves in the documented hierarchies on the captured access port.
    config = JUNOS_CONFIG + """set protocols rstp interface ge-0/0/1 edge
set protocols rstp bpdu-block-on-edge
set interfaces ge-0/0/1 unit 0 family ethernet-switching storm-control example-limit
set forwarding-options storm-control-profiles example-limit all bandwidth-percentage 10
set system services ssh no-passwords
set system services ssh no-challenge-response
"""
    assert _evaluate("juniper-junos", _junos(config), names, intent) == (
        {}, dict.fromkeys(names, (engine.EVALUATED, "")))
    config = config.replace("set protocols rstp bpdu-block-on-edge\n", "")
    config = config.replace("bandwidth-percentage 10", "bandwidth-percentage 0")
    config = config.replace("set system services ssh no-passwords\n", "")
    hits, states = _evaluate("juniper-junos", _junos(config), names, intent)
    assert hits == {stp: [("ge-0/0/1", {"state": "edge-without-bpdu-guard"})],
                    ssh: [("remote-login", {"state": "no-timed-lockout"})]}
    assert states == {stp: (engine.EVALUATED, ""), storm: (engine.NOT_EVALUATED, "storm-profile-unproven"),
                      ssh: (engine.EVALUATED, "")}
