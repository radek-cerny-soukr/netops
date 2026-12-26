from pathlib import Path
import json

import pytest

from netops_core import inventory, platforms, port_protection, prompt, tested
from netops_core.plugins.xt.identity import fabric_engine as fe
from netops_core.plugins.xt.identity.fabric_engine_config import Context, parse_config

FIXTURES = Path(__file__).parent / "fixtures" / "fabric-engine-9.3.1.0"


def capture(name):
    return (FIXTURES / (name + ".txt")).read_bytes()


def test_platform_registration_uses_the_inventory_normalizer(tmp_path):
    source = tmp_path / "inventory.json"
    device = dict(name="example", platform="VOSS", address=None, port=None, role="internal",
                  credential=None, host_key_fingerprint=None, legacy_ssh=None, auditor={}, helper=None)
    source.write_text(json.dumps({"version": 2, "devices": [device]}))
    assert inventory.load(source)[0].platform == "fabric_engine"
    assert platforms.normalize("Fabric Engine") == platforms.normalize("VSP") == "fabric_engine"
    assert platforms.require_identity("fabric_engine", capture("sys-info")) == "fabric_engine"


def test_identity_and_unique_image_from_live_vm():
    identity = fe.identity(capture("sys-info"), capture("software"))
    assert identity == fe.Identity("5520-24T", "9.3.1.0", "FEGNS3.9.3.1.0.GA")
    assert identity.firmware_support()["status"] == tested.TESTED


HW = Path(__file__).parent / "fixtures" / "fabric-engine-9.3.3.0"


def test_hardware_release_without_image_prefix_is_the_build():
    sys_info, software = (HW / "sys-info.txt").read_bytes(), (HW / "software.txt").read_bytes()
    identity = fe.identity(sys_info, software)
    assert identity == fe.Identity("5320-48T-8XE", "9.3.3.0", "9.3.3.0.GA")
    assert identity.firmware_support()["status"] == tested.TESTED
    assert fe.identity(sys_info, (HW / "software-reset.txt").read_bytes()).build == "9.3.3.0.GA"
    # The release must still belong to the version in SysDescr.
    assert fe.identity(sys_info, software.replace(b"9.3.3.0.GA", b"9.3.1.0.GA")).build is None
    assert fe.identity(capture("sys-info"), software).build is None


def test_hardware_4220_primary_release_is_the_build_beside_a_backup_release():
    # A physical 4220-12P-4X on 9.3.3.0 keeps the release it was converted with as Backup Release.
    sys_info = (HW / "sys-info-4220.txt").read_bytes()
    software = (HW / "software-4220.txt").read_bytes()
    identity = fe.identity(sys_info, software)
    assert identity == fe.Identity("4220-12P-4X", "9.3.3.0", "9.3.3.0.GA")
    assert identity.firmware_support()["status"] == tested.TESTED
    assert fe.identity(sys_info, (HW / "software-reset-4220.txt").read_bytes()).build == "9.3.3.0.GA"


def test_verbose_running_flag_gives_the_measured_classic_mode_only():
    config = b"no boot config flags hsecure\nno boot config flags enhancedsecure-mode\nboot config flags sshd\n"
    result = fe.capabilities(capture("cli-info"), config, login="ro-sample", accounts=capture("accounts"))
    assert (result.role, result.security_mode, result.read, result.write) == ("ro", "classic", True, False)
    for other in (b"boot config flags enhancedsecure-mode\n", b"boot config flags enhancedsecure-mode jitc\n",
                  config + b"boot config flags enhancedsecure-mode\n"):
        assert fe.capabilities(capture("cli-info"), other, login="ro-sample",
                               accounts=capture("accounts")).security_mode == "unknown"


def test_vsp_power_model_is_identified_from_vendor_sysdescr():
    assert fe.identity(capture("sys-info-vsp-pwr-vendor")) == fe.Identity("VSP-4850GTS-PWR+", "4.1.0.0", None)


def test_vsp_power_model_prompt_is_recognized():
    text = "VSP-4850GTS-PWR+:1>show sys-info\nVSP-4850GTS-PWR+:1>\n"
    assert prompt.cleaned(text, "fabric_engine") == "show sys-info\n"


def test_active_image_overrides_primary_and_unknown_on_conflict():
    sys_info = b"SysDescr : 5520-24T-FabricEngine (9.3.3.0)\n"
    release = b"FE.9.3.3.0.GA (Primary Release)\nFE.9.3.3.0.BETA (Active Release)\n"
    identity = fe.identity(sys_info, release)
    assert identity.build == "FE.9.3.3.0.BETA"
    assert identity.firmware_support()["status"] == tested.UNTESTED
    assert fe.identity(sys_info, release.replace(b"Active", b"Backup")).build is None
    assert fe.identity(sys_info, capture("software")).build is None
    assert fe.identity(sys_info, release.replace(b"FE.9.3.3.0.BETA", b"FE.9.3.2.0.BETA")).build is None


@pytest.mark.parametrize("line", [
    b"SysDescr : Arista Networks EOS (9.3.1.0)",
    b"SysDescr : Extreme Switch Engine (9.3.1.0)",
    b"SysDescr : VSP-not-a-model",
    capture("sys-info") * 2,
])
def test_unrelated_or_ambiguous_platform_is_refused(line):
    assert fe.identity(line, capture("software")) is None
    with pytest.raises(platforms.PlatformError):
        platforms.require_identity("fabric_engine", line)


@pytest.mark.parametrize("login, role, write", [
    ("ro-sample", "ro", False), ("l1", "l1", True), ("l2", "l2", True),
    ("l3", "l3", True), ("rw", "rw", True), ("admin-sample", "rwa", True),
])
def test_classic_roles_using_real_account_and_flag_projections(login, role, write):
    result = fe.capabilities(capture("cli-info"), capture("boot-flags"), login=login,
                             accounts=capture("accounts"))
    assert (result.role, result.security_mode, result.read, result.write) == (role, "classic", True, write)
    assert bool(result.write_scopes) == write


def test_missing_flags_and_conflicting_evidence_remain_undetermined():
    result = fe.capabilities(capture("cli-info"), capture("refused"), login="ro-sample",
                             accounts=capture("accounts"))
    assert result == fe.Capabilities("ro", "unknown", None, None)
    conflict = fe.capabilities("Access Level: rwa", capture("boot-flags"), login="ro-sample",
                               accounts=capture("accounts"))
    assert conflict == fe.Capabilities(None, "classic", None, None)
    with pytest.raises(ValueError):
        fe.account_query("ro | no-more")


@pytest.mark.parametrize("role", ["admin", "priv", "operator", "security", "auditor"])
@pytest.mark.parametrize("mode", ["jitc", "non-jitc"])
def test_enhanced_secure_modes_identify_role_without_classic_capability(role, mode):
    result = fe.capabilities(f"User Role: {role}", f"flags enhancedsecure-mode {mode}")
    assert result == fe.Capabilities(role, mode, None, None)


def test_port_selection_and_prompt_cleaning():
    assert port_protection.valid_protected_port("fabric_engine", "1/2/3")
    assert port_protection.port_protected("fabric_engine", "1/2/3", ["1/2/3"])
    for logical in ("Vlan 2", "mlt 2", "mgmt", "1:2", "1/2/3.1"):
        assert not port_protection.valid_protected_port("fabric_engine", logical)
    assert port_protection.port_protected("fabric_engine", "1/2/3", ["1/2"])
    assert port_protection.port_protected("fabric_engine", "1/2", ["1/2/3"])
    assert not port_protection.port_protected("fabric_engine", "1/2/3", ["1/2/4"])
    assert prompt.cleaned("example:1#show software\nexample:1#\n", "fabric_engine") == "show software\n"


@pytest.mark.parametrize("alias", ["VOSS", " Fabric Engine ", "EXTREME_FABRIC_ENGINE"])
def test_prompt_cleaning_accepts_normalized_fabric_engine_aliases(alias):
    assert platforms.normalize(alias) == "fabric_engine"
    assert prompt.cleaned("example:1#show software\nexample:1#\n", alias) == "show software\n"


def test_parse_live_configuration_projection():
    snapshot = parse_config(capture("running-port-excerpt"), origin="running", scope="excerpt")
    port = snapshot.section((Context("gigabitethernet", "1/1"),))
    assert port.state == "present"
    assert port.entries[1].verb == "no shutdown"
    assert port.entries[1].origin == "running"
    assert snapshot.unparsed == ()
    assert not snapshot.complete and not port.complete
    assert snapshot.comparison_key() is None
    isis = parse_config(capture("running-isis-excerpt"), origin="running", scope="excerpt")
    router = isis.section((Context("router", "isis"),))
    assert len(router.entries) == 2 and router.state == "unavailable"
    assert "ISIS CONFIGURATION" in isis.headings


def test_running_and_startup_preserve_same_order_and_context():
    running = parse_config(capture("running-structure-derived"), origin="running")
    startup = parse_config(capture("startup-structure-derived"), origin="startup")
    assert running.complete and startup.complete
    assert running.issues == startup.issues == running.unparsed == startup.unparsed == ()
    assert running.comparison_key() == startup.comparison_key() is not None
    interface = running.section((Context("gigabitethernet", "1/1"),))
    assert interface.state == "present"
    assert interface.entries[1].arguments == ('"example  link"',)
    assert running.section((Context("gigabitethernet", "1/1/2"),)).state == "empty"
    assert running.section((Context("gigabitethernet", "1/2"),)).state == "absent"
    assert running.section((Context("vlan", "101"),)).entries[0].verb == "vlan create"
    assert running.section((Context("mlt", "5"),)).entries[0].verb == "mlt"
    assert running.section((Context("i-sid", "300"),)).entries[1].verb == "c-vid"
    assert running.section((Context("vrf", "tenant"),)).entries[-2].verb == "i-sid"
    assert all(entry.origin == "startup" for entry in startup.entries)
    verbose = parse_config(capture("running-structure-derived"), origin="running-verbose")
    assert verbose.complete and verbose.comparison_key() is None


@pytest.mark.parametrize("capture_id", ("01", "02", "03", "04"))
def test_full_live_running_and_startup_comparison(capture_id):
    running = parse_config(capture(f"snapshot-{capture_id}-running"), origin="running")
    startup = parse_config(capture(f"snapshot-{capture_id}-startup"), origin="startup")

    for snapshot in (running, startup):
        assert snapshot.complete
        assert snapshot.issues == ()
        assert snapshot.unparsed == ()
        assert snapshot.comparison_key() is not None
    assert running.comparison_key() == startup.comparison_key()


@pytest.mark.parametrize(("selector", "key"), (("vlan i-sid 10102", "i-sid 10102"), ('clip vrf "example"', "clip")))
def test_management_context_with_selector(selector, key):
    text = (
        "config terminal\n"
        f"mgmt {selector}\n"
        "# comment inside the mode\n"
        "ip address 192.0.2.12/24\n"
        "enable\n"
        "exit\n"
        "qos queue-profile 3 member add 1/5-1/8\n"
        "end\n"
    )
    snapshot = parse_config(text, origin="running")

    assert snapshot.comparison_key() is not None
    management, address, enable, qos = snapshot.entries
    assert management.kind == "context"
    assert management.path == address.path == enable.path == (Context("management", key),)
    assert enable.verb == "enable"
    assert qos.path == ()
    changed = parse_config(text.replace("192.0.2.12", "192.0.2.13"), origin="startup")
    assert changed.comparison_key() is not None
    assert changed.comparison_key() != snapshot.comparison_key()


def test_full_configuration_keeps_unexpected_lines_visible():
    text = "config terminal\nmgmt oob\nunknown-mode-command\nexit\n********\nexit\nend\n"
    snapshot = parse_config(text, origin="running")

    assert [entry.text for entry in snapshot.unparsed] == ["unknown-mode-command", "********", "exit"]
    assert snapshot.unparsed[0].path == (Context("management", "oob"),)
    assert snapshot.issues == ("invalid_framing:5", "invalid_framing:6")
    assert snapshot.comparison_key() is None


@pytest.mark.parametrize("command", (
    "password rwa {secret}",
    "password hash {secret}",
    'username sample password "{secret}"',
    "cli password sample encrypted {secret}",
    "snmp-server community {secret} group sample",
    "snmp-server user sample sha {secret} aes synthetic-privacy-value",
    "snmp-server host 192.0.2.1 v2c {secret}",
    "ntp authentication-key 5 type md5 {secret}",
))
def test_comparison_key_conceals_credentials_but_detects_changes(command):
    def parse(value, origin):
        line = command.format(secret=value)
        return parse_config(f"config terminal\npassword hash sha2\n{line}\nend\n", origin=origin)

    running = parse("synthetic-value", "running")
    key = running.comparison_key()
    assert key is not None
    assert "synthetic-value" not in repr(key)
    assert "synthetic-privacy-value" not in repr(key)
    assert "sha2" in key[0][3]
    assert "synthetic-value" in running.entries[1].text
    assert key == parse("synthetic-value", "startup").comparison_key()
    changed = parse("different-synthetic-value", "startup").comparison_key()
    assert changed is not None and changed != key
    short = parse("x", "startup").comparison_key()
    assert short is not None and {"x", '"x"'}.isdisjoint(short[1][3])


def test_parse_name_and_numbered_management_vlan_context():
    snapshot = parse_config(
        'config terminal\nprompt "example-name"\nmgmt vlan 4048\nexit\nend\n', origin="running",
    )
    assert snapshot.comparison_key() is not None
    name, management = snapshot.entries
    assert (name.path, name.verb, name.arguments) == ((), "prompt", ('"example-name"',))
    assert management.path == (Context("management", "4048"),)
    assert management.arguments == ("4048",)


def test_unparsed_and_incomplete_inputs_do_not_establish_absence():
    text = "config terminal\ninterface GigabitEthernet 1/1\n control-never-seen 'kept here'\nexit\nend"
    snapshot = parse_config(text, origin="running-verbose")
    unknown, = snapshot.unparsed
    assert (unknown.line, unknown.text, unknown.path) == (
        3, "control-never-seen 'kept here'", (Context("gigabitethernet", "1/1"),))
    assert unknown.text not in repr(snapshot)
    assert snapshot.complete and snapshot.comparison_key() is None
    assert snapshot.section((Context("vlan", "2"),)).state == "unavailable"
    assert not parse_config(text.removesuffix("end"), origin="startup").complete
    assert not parse_config(text, origin="startup", transport_complete=False).complete
    refused = parse_config(capture("refused"), origin="running")
    assert not refused.complete and refused.unparsed
    assert not parse_config(text.replace("exit", "--More-- (q = quit) "), origin="running").complete
    assert not parse_config(text + "\nno shutdown", origin="running").complete


def test_completed_module_can_confirm_explicit_empty_context_only():
    snapshot = parse_config("config terminal\nrouter isis\nexit\nend", origin="running", scope="module")
    assert snapshot.complete
    assert snapshot.section((Context("router", "isis"),)).state == "empty"
    assert snapshot.section((Context("router", "bgp"),)).state == "unavailable"
    assert snapshot.comparison_key() is None


@pytest.mark.parametrize(("selector", "port"), [("1/1-1/24", "1/5"), ("1/1,1/3", "1/3"), ("all", "1/3")])
def test_port_selector_prevents_confirming_physical_section_completeness(selector, port):
    text = (f"config terminal\ninterface GigabitEthernet {selector}\nno shutdown\nexit\n"
            "interface GigabitEthernet 1/1\nexit\n"
            "interface GigabitEthernet 1/3\ndescription sample\nexit\nend\n")
    snapshot = parse_config(text, origin="running")
    assert snapshot.complete and snapshot.comparison_key() is not None
    assert snapshot.section((Context("port-selector", selector),)).state == "present"
    assert snapshot.section((Context("gigabitethernet", "1/1"),)).state == "unavailable"
    explicit = snapshot.section((Context("gigabitethernet", "1/3"),))
    assert explicit.state == "present" and not explicit.complete
    assert snapshot.section((Context("gigabitethernet", port),)).complete is False
    assert snapshot.section((Context("vlan", "1"),)).state == "absent"


def test_vist_and_smlt_running_excerpt_preserves_operands_and_context():
    config = parse_config(capture("running-vist-smlt-excerpt"), origin="running", scope="excerpt")
    assert not config.unparsed
    assert [(row.verb, row.arguments) for row in config.section((Context("router", "isis"),)).entries] == [
        ("router isis", ()),
        ("spbm", ("1", "smlt-virtual-bmac", "00:00:5e:00:53:11")),
        ("spbm", ("1", "smlt-peer-system-id", "02ff.0000.0020")),
    ]
    assert [(row.verb, row.arguments) for row in config.section((Context("mlt", "63"),)).entries] == [
        ("mlt", ("63", "enable")), ("interface mlt", ("63",)), ("smlt", ()),
    ]
    assert [(row.path, row.arguments) for row in config.entries if row.verb == "virtual-ist"] == [
        ((), ("peer-ip", "198.51.100.2", "vlan", "3993")),
    ]


def test_vist_related_contexts_and_unrecognized_smlt_forms():
    config = parse_config(
        "config terminal\nrouter isis\n system-id 02ff.0000.0010\nexit\n"
        "mgmt vlan 4048\n ip address 192.0.2.1/24\nexit\n"
        "interface mlt 63\n no smlt\n smlt unsupported\nexit\nsmlt\nend",
        origin="running",
    )
    assert [row.text for row in config.unparsed] == ["smlt unsupported", "smlt"]
    mgmt_vlan = config.section((Context("management", "4048"),))
    assert [(row.verb, row.arguments) for row in mgmt_vlan.entries] == [
        ("mgmt vlan", ("4048",)), ("ip address", ("192.0.2.1/24",)),
    ]
    assert config.section((Context("router", "isis"),)).entries[-1].arguments == ("02ff.0000.0010",)
    assert config.section((Context("mlt", "63"),)).entries[1].verb == "no smlt"


def test_management_vlan_selectors_have_distinct_comparison_paths():
    config = parse_config(
        "config terminal\nmgmt vlan 10\n enable\nexit\nmgmt vlan 20\n no enable\nexit\n"
        "mgmt vlan\nexit\nmgmt vlan i-sid 10\nexit\nend", origin="running")
    key = config.comparison_key()
    assert key is not None
    assert [row[0][-1].key for row in key] == ["10", "10", "20", "20", "vlan", "i-sid 10"]
    assert [row.verb for row in config.section((Context("management", "10"),)).entries] == ["mgmt vlan", "enable"]


def test_hardware_running_lines_are_typed():
    # Line forms from the normal running configuration of a physical 5320-48T-8XE on 9.3.3.0,
    # with documentation values.
    text = "\n".join((
        "config terminal", "#", "# SYSTEM CONFIGURATION", "#", 'ip domain-name "example.net"',
        "ip name-server primary 192.0.2.53", "#", "# ACCESS-POLICY CONFIGURATION", "#", "access-policy",
        "no access-policy 1 enable", "access-policy 10 ", 'access-policy 10 name "runner" network 192.0.2.66 32',
        "access-policy 10 ssh", "interface GigabitEthernet 1/52", "no auto-negotiate", "auto-sense enable",
        "no shutdown", "exit", "#", "#  APPLICATION CONFIGURATION  ", "#", "application", "no iqagent enable",
        "exit", "end", ""))
    snapshot = parse_config(text, origin="running")
    assert snapshot.complete and snapshot.unparsed == () and snapshot.comparison_key() is not None
    port = snapshot.section((Context("gigabitethernet", "1/52"),))
    assert [entry.verb for entry in port.entries[1:]] == ["no auto-negotiate", "auto-sense", "no shutdown"]


def test_hardware_4220_running_lines_are_typed():
    # Line forms from the normal running configuration of a physical 4220-12P-4X on 9.3.3.0
    # (SONMP off, a tagged port that discards untagged frames), with documentation values.
    text = "\n".join((
        "config terminal", "#", "# SYSTEM CONFIGURATION", "#", 'ip domain-name "example.net"',
        "ip name-server primary 192.0.2.53", "no autotopology", "#", "# PORT CONFIGURATION - PHASE I", "#",
        "interface GigabitEthernet 1/12", "encapsulation dot1q", "exit", "#", "# PORT CONFIGURATION - PHASE II",
        "#", "interface GigabitEthernet 1/12", "untagged-frames-discard", "default-vlan-id 3995", "no shutdown",
        "exit", "end", ""))
    snapshot = parse_config(text, origin="running")
    assert snapshot.complete and snapshot.unparsed == () and snapshot.comparison_key() is not None
    port = snapshot.section((Context("gigabitethernet", "1/12"),))
    assert [entry.verb for entry in port.entries if entry.kind == "command"] == [
        "encapsulation", "untagged-frames-discard", "default-vlan-id", "no shutdown"]


REDISTRIBUTED = capture("running-ip-redistribute").decode()
APPLY = "isis apply redistribute direct"


def test_apply_commands_after_the_end_belong_to_the_configuration():
    assert REDISTRIBUTED.index("\nend\n") < REDISTRIBUTED.index(APPLY)
    snapshot = parse_config(REDISTRIBUTED, origin="running")
    assert snapshot.complete and snapshot.issues == snapshot.unparsed == ()
    apply = snapshot.entries[-1]
    assert (apply.path, apply.verb, apply.arguments) == ((), "isis", ("apply", "redistribute", "direct"))
    key = snapshot.comparison_key()
    without = parse_config(REDISTRIBUTED.replace(APPLY, ""), origin="startup")
    assert without.complete and without.comparison_key() == key[:-1]
    assert parse_config(REDISTRIBUTED + "example:1#", origin="startup").comparison_key() == key


@pytest.mark.parametrize("line", [
    # Forms of the vendor user guide.
    "ip rip apply redistribute isis", "ip ospf apply redistribute isis", "isis apply redistribute ospf vrf vrfred",
    "ip bgp apply redistribute isis vrf vrfred", "ip ospf apply redistribute direct vrf 30 vrf-src 10",
])
def test_documented_apply_commands_after_the_end(line):
    snapshot = parse_config(REDISTRIBUTED.replace(APPLY, line), origin="running")
    assert snapshot.complete and snapshot.unparsed == () and snapshot.entries[-1].text == line


@pytest.mark.parametrize("line", [
    "isis apply redistribute", "isis apply redistribute dir", "isis apply redistribute direct vrf",
    "isis apply redistribute direct extra", "isis apply unknown", "isis enable", "no shutdown", "router isis",
    "config terminal", "end", "exit", "vlan create 101 type port-mstprstp 0", "--More-- (q = quit) ",
])
def test_other_or_cut_content_after_the_end_stays_a_framing_error(line):
    snapshot = parse_config(REDISTRIBUTED.replace(APPLY, line), origin="running")
    assert not snapshot.complete and snapshot.comparison_key() is None
    assert [issue.partition(":")[0] for issue in snapshot.issues] == ["invalid_framing"]


def test_apply_commands_do_not_replace_the_end():
    cut = parse_config(REDISTRIBUTED.replace("\nend\n", "\n"), origin="running")
    assert cut.issues == ("missing_config_end",) and cut.comparison_key() is None
    assert not parse_config(REDISTRIBUTED, origin="running", transport_complete=False).complete


def test_the_isis_source_address_is_a_known_command():
    snapshot = parse_config(capture("running-isis-source-address"), origin="running")
    assert snapshot.complete and snapshot.unparsed == () and snapshot.comparison_key() is not None
    router = snapshot.section((Context("router", "isis"),))
    assert [(row.verb, row.arguments) for row in router.entries[1:3]] == [
        ("ip-source-address", ("203.0.113.2",)), ("is-type", ("l1",))]
    outside = parse_config("config terminal\nip-source-address 203.0.113.2\nend\n", origin="running")
    assert [row.text for row in outside.unparsed] == ["ip-source-address 203.0.113.2"]
