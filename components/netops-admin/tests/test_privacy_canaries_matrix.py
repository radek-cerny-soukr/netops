"""Admin canaries by secret class and platform, and Admin network-fact canaries (docs/security/secret-classes.md).

Extends test_privacy_canaries.py (end-to-end FortiOS and ExtremeXOS runs over output, journal, audit and
notifications) with the class x platform matrix of netops_core.secret_classes over the Admin redaction that
produces public text or state: FortiOS snapshots and plan inputs, ExtremeXOS answers, IOS, IOS XE, EOS, NX-OS
and Fabric Engine save diffs, Junos AAA answers and login projections, FortiADC SNMPv3 state and Ruckus listings.
It also checks the ExtremeXOS text redactor in isolation on synthetic configuration forms. Only tests call
`exos_secrets.redact`; the RADIUS plan-input case exercises the snapshot and structured state separately.
No form of a marker may remain. A form that leaks today is a strict xfail in KNOWN_GAPS with its work package.

Network-fact canaries cover FortiOS text and the save and plan inputs of the other supported platforms.
"""
from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace

import pytest

from netops_admin import plugin_host
from netops_core.secret_classes import CLASSES
from test_privacy_canaries import forms

ADMIN_PLATFORMS = ("fortios", "exos", "eos", "nxos", "junos", "ruckus", "ios", "iosxe", "fabric_engine", "fortiadc")


def marker(class_id: str, platform: str, index: int) -> str:
    return "Ka%s%s%02dZw" % (re.sub(r"[^a-z]", "", class_id)[:8], platform, index)


def fortios_block(text: str) -> str:
    """A complete FortiOS configuration block around the lines of one syntax form."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if not lines[0].startswith("config "):
        return "config system global\n" + "".join("    %s\n" % line for line in lines) + "end\n"
    table = any(line.startswith("edit ") for line in lines[1:])
    body = ["    " + line if line.startswith("edit ") else ("        " if table else "    ") + line for line in lines[1:]]
    return "\n".join([lines[0], *body, *(["    next"] if table else []), "end"]) + "\n"


def _fortios_snapshot(block: str) -> str:
    from netops_core.plugins.ft.disclosure import fortios_redact
    public, marks, tags = fortios_redact.redact("#config-version=FGT60F-7.6.8-FW-build3744-250101:opmode=0\n"
                                                + block, key=b"k" * 32,
                              configuration=plugin_host.host().configuration)
    return "\n".join((str(public), repr(marks), repr(tags)))


def _fortios(text: str) -> str:
    return _fortios_snapshot(fortios_block(text))


def _exos_kept(text: str) -> str:
    exos_secrets = plugin_host.xt_layer("plan.exos_secrets")
    return exos_secrets.redact(text)


def _exos_answer(text: str) -> str:
    exos_aaa = plugin_host.xt_layer("plan.exos_aaa")

    access = SimpleNamespace(check_query_status=lambda _: (0, text))
    return exos_aaa._read(access, "radius-server", "show radius")


def _eos(text: str) -> str:
    eos_save = plugin_host.family_layer("eos", "adapter.eos_save")
    return "\n".join(eos_save._public_line("+" + line) for line in text.splitlines())


def _nxos(text: str) -> str:
    exec_nxos = plugin_host.cisco_layer("adapter.exec_nxos")
    return "\n".join(exec_nxos._public_save_row("+ " + line, ()) for line in text.splitlines())


def _junos_aaa(text: str, monkeypatch) -> str:
    from netops_admin import access

    handle = access.DeviceAccess.__new__(access.DeviceAccess)
    address = "192.0.2.56"
    handle.device = SimpleNamespace(name="fixture", legacy_ssh=None, address=address, port=22, platform="junos")
    handle._host_key_lines = {address: address + " ssh-ed25519 AAAA"}
    handle.credential = object()
    family = text.split()[2]
    command = f"show configuration system {family} | display set"

    def run_command(*arguments, **_options):
        assert arguments[-1] == command
        return SimpleNamespace(rc=0, stdout=(text + f"\nset system {family} 192.0.2.50 timeout 5\n").encode())

    monkeypatch.setattr(access.ssh, "run_command", run_command)
    public = handle.query(command)
    assert f"set system {family} 192.0.2.50 timeout 5" in public
    return public


def _junos_login(text: str) -> str:
    from netops_core.plugins.ju.plan.junos_management_profiles import LOGIN, OBJECTS

    entry = OBJECTS[LOGIN].entries([text, "set system login user operator uid 1400"])["operator"]
    assert entry.attributes["uid"] == "1400"
    return repr(entry)


def _ios(text: str, firmware: str) -> str:
    ios = plugin_host.cisco_layer("plan.ios")
    ios_save = plugin_host.cisco_layer("adapter.ios_save")

    version = f"!\nversion {ios.release_of(firmware)}\n!\nhostname fixture\n"
    header = "Building configuration...\n\nCurrent configuration : 512 bytes\n" + version
    startup = "Using 512 out of 4096 bytes\n" + version + "end\n"
    fake = SimpleNamespace(query_status=lambda _: (0, startup))
    report = ios_save.read(fake, firmware, running=header + text + "\n!\nend\n")
    assert report["diff"]
    return "\n".join(report["diff"])


def _ios_classic(text: str) -> str:
    return _ios(text, "15.9(3)M12")


def _iosxe(text: str) -> str:
    return _ios(text, "17.12.1")


def _fortiadc_snmp(text: str) -> str:
    from netops_admin.fortinet_execution import fortiadc_snmp
    from netops_admin import plugin_host

    fortiadc_plan = plugin_host.capability("planning", "fortiadc")

    other_slot = next(slot for slot in fortiadc_snmp.SLOTS if f"set {slot} " not in text)
    text += (f"\nset {other_slot} ENC FixtureCiphertext\nset security-level authpriv\nset auth-proto sha256\n"
             "config host\nedit 1\nset ip 192.0.2.61/32\nnext\nend\nnext\nend\n")
    entry = fortiadc_plan.parse_listing(text).entries(fortiadc_snmp.TABLE)["netops-ro"]
    assert entry.attributes["manager"] == "192.0.2.61"
    return repr(entry)


def _ruckus_wlan(text: str) -> str:
    return plugin_host.ru_layer("plan.ruckus").redact(text)


def _ruckus_management(text: str) -> str:
    return plugin_host.ru_layer("plan.ruckus_management_profiles").redact(text)


def _voss(text: str) -> str:
    """The Fabric Engine save diff (public text of the plan) and the backup preview of ``text``."""
    backup_fabric_engine = plugin_host.xt_layer("adapter.backup_fabric_engine")
    fabric_engine_save = plugin_host.xt_layer("adapter.fabric_engine_save")
    from netops_core.plugins.xt.identity.fabric_engine_config import parse_config
    data = "config terminal\n" + text + "end\n"
    before = parse_config("config terminal\nend\n", origin="running")
    after = parse_config(data, origin="running")
    report = fabric_engine_save.diff(before, after)
    assert report["changed_lines"] > 0
    diff = report["diff"]
    preview = backup_fabric_engine.redact_configuration(
        backup_fabric_engine.Configuration("running", data.encode(), after))
    return "\n".join(diff + preview)


def admin_path(class_id: str, platform: str, form: str):
    """The Admin step that stores or shows text of this form, or None where no Admin path carries it (the
    Helper matrix covers that form)."""
    stripped = form.strip()
    if platform == "fortios":
        return None if class_id == "ipsec-sa-key" or stripped.startswith("access_token") else _fortios
    if platform == "exos":
        if stripped.startswith("<"):
            return None
        return _exos_answer if stripped.startswith("Shared secret") else _exos_kept
    if platform == "eos":
        return _eos
    if platform == "nxos":
        return None if stripped.startswith("{secret}") else _nxos
    if platform == "junos":
        if class_id == "aaa-shared-secret":
            return _junos_aaa
        return _junos_login if stripped.startswith("set system login user ") else None
    if platform in ("ios", "iosxe"):
        # Negotiated SA keys and private keys are show output; the configured keys of manual SAs (OSPFv3 ipsec spi,
        # crypto map set session-key) are configuration lines of the save diff.
        if class_id == "private-key" or (class_id == "ipsec-sa-key" and "esp sas" in stripped) or \
                re.match(r"Community |user:", stripped):
            return None
        if platform == "ios" and re.match(r"security wpa (?:akm )?psk set-key ", stripped):
            return None
        return _iosxe if platform == "iosxe" else _ios_classic
    if platform == "fortiadc":
        return _fortiadc_snmp if stripped.startswith("config system snmp user / ") else None
    if platform == "ruckus":
        if re.search(r"(?i)community|pass phrase|privacy phrase|admin|token|shared secret|radius", stripped):
            return _ruckus_management
        return _ruckus_wlan
    if platform == "fabric_engine":
        return _voss
    return None


CASES = [(item.id, platform, index, syntax.form)
         for item in CLASSES if item.id != "known-target-secret"
         for index, syntax in enumerate(item.syntax)
         for platform in (("ios", "iosxe") if syntax.platform == "ios" else (syntax.platform,))
         if platform in ADMIN_PLATFORMS and "{secret}" in syntax.form
         and admin_path(item.id, platform, syntax.form) is not None]
# Forms that leak today (measured), with the package that closes them. W3 closed the ExtremeXOS ones:
# exos_secrets.redact masks the value by the dialect rules (secret_syntax_exos of the Extreme plugin), also without
# the word `encrypted`. W2 closed the Cisco URL credentials (the save diffs use the Cisco dialect rules) and the
# integration round r2 the MACsec CAK of NX-OS and EOS (key-octet-string, mac security profile key).
KNOWN_GAPS: dict[tuple[str, str], str] = {}


def value_for(class_id: str, platform: str, index: int) -> str:
    value = marker(class_id, platform, index)
    # Junos prints login secrets only as $9$ or $6$ hashes.
    return "$9$" + value if platform == "junos" and class_id == "password-hash" else value


class SecretLeak(AssertionError):
    """The canary reached Admin public text or state."""


@pytest.mark.parametrize("case", [
    pytest.param(case, marks=pytest.mark.xfail(strict=True, raises=SecretLeak,
                                                reason="secret leaks today; closed by " + KNOWN_GAPS[case[1], case[3]]))
    if (case[1], case[3]) in KNOWN_GAPS else case for case in CASES], ids=lambda case: "%s-%s-%d" % case[:3])
def test_admin_public_text_hides_every_secret_class_value(case, monkeypatch):
    class_id, platform, index, form = case
    value = value_for(class_id, platform, index)
    text = form.replace("{secret}", value).replace(" / ", "\n")
    path = admin_path(class_id, platform, form)
    public = path(text, monkeypatch) if path is _junos_aaa else path(text)
    found = [found for found in forms(marker(class_id, platform, index)) if found and found in public]
    if found:
        raise SecretLeak((class_id, platform, form))


def test_the_admin_matrix_covers_every_admin_platform():
    assert {case[1] for case in CASES} == set(ADMIN_PLATFORMS)
    assert {case[0] for case in CASES} >= {"password-hash", "snmp-community", "psk", "aaa-shared-secret"}


def test_ruckus_fixture_secrets_stay_out_of_admin_preview(monkeypatch):
    from netops_core.plugins.ru.adapter import exec_ruckus as plugin

    exec_ruckus = plugin_host.ru_layer("adapter.exec_ruckus")
    ruckus_management_profiles = plugin_host.ru_layer("plan.ruckus_management_profiles")

    components = Path(__file__).resolve().parents[2]
    wlan = components / "netops-admin/tests/fixtures/ruckus_wireless_wlans"
    live = components / "netops-auditor/tests/fixtures/ruckus-unleashed-live"
    aaa = components / "netops-helper/tests/fixtures/ruckus_wireless_network_services/vendor_aaa.out"
    fixtures = {"Passphrase": (wlan / "show_wlan_all.out").read_text(),
                "RO Community": (live / "show_config.out").read_text(), "Shared Secret": aaa.read_text()}
    canaries = {label: f"FixtureCanaryW7-{index}" for index, label in enumerate(fixtures)}
    for label, canary in canaries.items():
        fixtures[label], count = re.subn(rf"(?m)^([ \t]*{label}[ \t]*=)[^\n]*", rf"\1 {canary}", fixtures[label])
        assert count > 0, label
    public = "      Authentication Server Key Index= 1\n      Encryption Key Type= AES\n"
    replies = {"show sysinfo": (wlan / "show_sysinfo.out").read_text(),
               "show wlan all": fixtures["Passphrase"] + public + "      Dynamic PSK = Disabled\n",
               "show config": fixtures["RO Community"]}
    monkeypatch.setattr(plugin, "read", lambda _, command: replies[command])
    preview = exec_ruckus.snapshot(SimpleNamespace(query=None)) + ruckus_management_profiles.compose(
        replies["show config"], fixtures["Shared Secret"] + public)
    for label, canary in canaries.items():
        assert canary not in preview, label
        assert re.search(rf"{label}[ \t]*= <redacted>", preview), label
    assert preview.count("Authentication Server Key Index= 1") == 2
    assert preview.count("Encryption Key Type= AES") == 2
    assert "Dynamic PSK = Disabled" in preview


# ---- network facts ------------------------------------------------------------------------------------------------

def test_fortios_key_chain_name_stays_in_the_snapshot():
    public = _fortios_snapshot('config router ospf\n    config ospf-interface\n        edit "wan1-ospf"\n'
                      '            set auth-keychain "OSPF-KC"\n        next\n    end\nend\n')
    assert "OSPF-KC" in public


def test_fortios_comment_stays_in_the_snapshot():
    public = _fortios_snapshot('config system interface\n    edit "port2"\n        set description "SNMP community mgmt VLAN 20"\n'
                      '    next\nend\n')
    assert "mgmt VLAN 20" in public


def test_eos_static_route_stays_in_the_save_diff():
    assert "192.0.2.1" in _eos("ip route 0.0.0.0/0 192.0.2.1")


def test_nxos_access_list_stays_in_the_save_diff():
    assert "ACL-MGMT" in _nxos("ip access-list ACL-MGMT")


def test_exos_radius_plan_input_keeps_the_server_and_omits_the_secret_from_state(monkeypatch):
    from netops_admin import access
    exos_aaa = plugin_host.xt_layer("plan.exos_aaa")
    exos = plugin_host.xt_layer("plan.exos")

    value = "Kaexosradius01Zw"
    running = (
        "# Module vlan configuration.\n"
        "# Module aaa configuration.\n"
        "configure radius mgmt-access primary server 192.0.2.50 1812 client-ip 192.0.2.2 vr VR-Mgmt\n"
        f'configure radius mgmt-access primary shared-secret encrypted "#${value}"\n'
    )
    handle = access.DeviceAccess.__new__(access.DeviceAccess)
    handle.device = SimpleNamespace(name="fixture", platform="exos", address="192.0.2.56", port=22,
                                    host_key_fingerprint="fixture", legacy_ssh=None)
    handle.credential = object()

    def collect_ssh(layers, name, platform, address, port, credential, fingerprint, **options):
        assert platform == "exos" and platform in layers and credential is handle.credential
        return SimpleNamespace(text=running, metadata=SimpleNamespace(complete=True)), ()

    monkeypatch.setattr(access.ssh_collection, "collect_ssh", collect_ssh)
    entry = exos.load(handle.snapshot(), "33.7.1.6").entries(exos_aaa.RADIUS)["mgmt-access-primary"]
    assert entry.unsupported == []
    assert entry.attributes == {"server": "192.0.2.50", "port": "1812", "client-ip": "192.0.2.2", "vr": "VR-Mgmt"}


def test_exos_radius_server_stays_in_the_kept_text():
    exos_secrets = plugin_host.xt_layer("plan.exos_secrets")
    line = ('configure radius mgmt-access primary server 192.0.2.50 1812 client-ip 192.0.2.2 vr VR-Mgmt '
            'shared-secret encrypted "Kaexosradius01Zw"')
    public = exos_secrets.redact(line)
    assert "192.0.2.50" in public and "Kaexosradius01Zw" not in public


# ---- Fabric Engine save diff and backup preview -----------------------------------------------------------

def test_fabric_engine_network_facts_stay_in_the_save_diff_and_the_backup_preview():
    public = _voss("ip vrf blue-vrf vrfid 2\nip route 198.51.100.0 255.255.255.0 192.0.2.1 weight 10\n"
                   "ntp server 192.0.2.123 auth-enable authentication-key 1\nlogging host 1 address 192.0.2.50\n"
                   'i-sid name 1000020 "tenant users"\nunknown-feature 192.0.2.7\n'
                   "radius server host 192.0.2.60 key Kavossradius01Zw used-by cli\n")
    for fact in ("blue-vrf", "198.51.100.0 255.255.255.0 192.0.2.1", "192.0.2.123 auth-enable authentication-key 1",
                 "192.0.2.50", "tenant users", "unknown-feature 192.0.2.7", "radius server host 192.0.2.60 key"):
        assert public.count(fact) == 2, fact  # once in the diff, once in the preview
    assert "Kavossradius01Zw" not in public
