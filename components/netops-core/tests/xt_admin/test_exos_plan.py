"""Switch Engine (EXOS) Admin planning against recorded CLI output, with no device access."""

import hashlib
import importlib
import json
from pathlib import Path

import pytest

from netops_admin import engine, errors, plugin_host, prediction
from netops_admin.request import parse_request
from netops_core import api

CORE = Path(__file__).resolve().parents[1]
ADMIN = CORE.parents[1] / "netops-admin"
FIXTURES = ADMIN / "tests" / "fixtures"
BUILD = CORE / "fixtures" / "switch-engine_33.7.1.6-patch1-32"
POLICY = (FIXTURES / "exos/switch-ospf/netops-switch-ospf-capture.pol").read_text()
VLAN = "netops-switch-access-control"
SERVER = {"server": "192.0.2.66", "client-ip": "192.0.2.111", "vr": "VR-Default", "shared-secret-ref": "SERVER_REF"}

# Requests derived from the Admin switch, access control, AAA and aggregation scenarios.
# Table, key, changes, optional endpoint impact.
CASES = {
    "vlan": ("guest", {"tag": 3000, "description": "guest wifi"}),
    "vlan-membership": ("2", {"tagged": ["voice"]}),
    "ports": ("10", {"description-string": "Room 210 Test Desk"}),
    "inline-power": ("10", {"admin-state": "disabled"}),
    "port-bounce": ("10", {"admin-state": "disabled"}, "10"),
    "poe-cycle": ("10", {"admin-state": "disabled"}, "10"),
    "iproute": ("203.0.113.0/24", {"gateway": "198.51.100.254"}),
    "vrrp": ("switch-ip-multicast:45", {"virtual-ip": "198.51.100.254"}),
    "bootprelay": (VLAN, {"server-ip": "192.0.2.254"}),
    "dhcp-server": (VLAN, {"range-start": "192.0.2.30", "range-end": "192.0.2.49", "lease-seconds": 3600,
                           "default-gateway": "192.0.2.1", "ports": ["10"]}),
    "acl-policy": ("capture", {"policy-content": POLICY}),
    "acl-attachment": ("vlan:spare", {"policy": "capture"}),
    "vlan-tag": ("spare", {"tag": 3993}),
    "virtual-router": ("local-vr", {}),
    "vr-vlan": ("guest", {"vr": "local-vr", "tag": 3993}),
    "inline-power-port": ("2", {"priority": "high", "operator-limit": 15400}, "2"),
    "port-flood-limit": ("5", {"broadcast": 1000, "qosprofile": "qp8"}),
    "mirror": ("span1", {"to-port": "7", "source-port": "2", "direction": "ingress"}),
    "dhcp-snooping": ("voice", {"ports": ["5"]}, "voice"),
    "dhcp-trusted-port": ("4", {}),
    "port-link": ("10", {"jumbo-frame": "enabled"}),
    "sharing": ("10", {"members": ["10"]}),
    "jumbo-frame-size": ("global", {"size": 9000}),
    "elrp": ("DATA", {"ports": ["2"], "interval": 5}),
    "mlag-peer": ("host04", {"peer-ip": "192.0.2.3"}),
    "mlag-port": ("8", {"peer": "host04", "mlag-id": 104}),
    "stpd": ("g44stp", {"priority": 28672}),
    "stpd-port": ("g44stp:10", {"cost": 30000}),
    "stpd-vlan-port": ("g44stp:voice:5", {"mode": "dot1d"}),
    "ospf-area": ("ospf:0.0.0.15", {}),
    "ospf-interface": ("ospf:DATA", {"area": "0.0.0.15", "passive": "yes"}),
    "ospf": ("ospf", {"admin-state": "enabled"}),
    "bgp": ("VR-Default", {"local-as": 65551}),
    "bgp-neighbor": ("192.0.2.3", {"remote-as": 65146}),
    "ntp-server": ("VR-Default/192.0.2.24", {}),
    "ntp": ("VR-Default", {"admin-state": "enabled"}),
    "sntp-server": ("primary", {"server": "192.0.2.24", "vr": "VR-Default"}, "primary"),
    "syslog-target": ("VR-Default/192.0.2.25/514/local1", {"severity": "warning"}),
    "dns-server": ("VR-Default/192.0.2.26", {}),
    "dns-suffix": ("office.example", {}),
    "system-name": ("system-name", {"sysname": "edge"}, "system-name"),
    "account": ("svc-backup", {"role": "user", "password-ref": "ACCOUNT_REF"}),
    "radius-server": ("netlogin-primary", dict(SERVER, port=1812)),
    "tacacs-server": ("primary", dict(SERVER, port=49)),
    "snmpv3-user": ("u1", {"authentication": "sha", "privacy": "aes-128",
                           "auth-password-ref": "AUTH_REF", "privacy-password-ref": "PRIV_REF"}),
    "snmpv3-group": ("g1", {"user": "u1", "sec-level": "priv", "read-view-subtree": "1.3.6.1.2.1.1"}),
    "snmpv3-target": ("t1", {"address": "192.0.2.66", "port": 162, "vr": "VR-Default",
                             "user": "u1", "sec-level": "priv"}),
    "netlogin-mac": ("mac", {"vlan": "spare", "radius": "enabled"}),
    "netlogin-port": ("6", {}, "6"),
    "lldp-voice": ("5", {"vlan": "voice", "dscp": 46}, "5"),
}


UPDATES = {
    "bgp", "bootprelay", "dhcp-server", "inline-power-port", "inline-power", "jumbo-frame-size",
    "ntp", "ospf", "poe-cycle", "port-bounce", "port-flood-limit", "port-link",
    "ports", "sntp-server", "stpd-port", "stpd", "system-name", "vlan-membership",
    "vlan-tag",
}


class RecordedSwitch:
    """Replay the measured banner and derive per-profile states from the Admin configuration captures."""

    def __init__(self, table):
        self.table = table

    def query(self, command):
        if command == "show version":
            return (BUILD / "5320-version.out").read_text()
        assert command == "show configuration"
        if self.table in ("iproute", "vrrp"):
            return (FIXTURES / "exos_switch_ip_routing/exosvm__config-l3.out").read_text() + "# Module upm configuration.\n"
        text = (FIXTURES / "exos_33_7_1.conf").read_text()
        if self.table in ("bootprelay", "dhcp-server"):
            text += (FIXTURES / "exos_switch_access_control/base-config.out").read_text()
        if self.table == "acl-policy":
            text = "# netops-exos-acl-file capture -\n" + text
        if self.table == "vr-vlan":
            text += '# Module vlan configuration.\ncreate vr "local-vr" local-only\n'
        modules = dict(acl="", poe="", aaa="", ipSecurity="", netLogin="", lldp="", snmpMaster="", ems="", ntp="",
                       stp="create stpd g44stp", elrp="", bgp="", ospf="", vsm="",
                       netTools="configure sntp-client primary 192.0.2.23 vr VR-Default", upm="")
        if self.table in ("ospf", "ospf-interface", "bgp-neighbor"):
            text += "# Module vlan configuration.\nenable ipforwarding vlan DATA\n"
        if self.table == "sharing":
            text += "# Module vlan configuration.\nconfigure vlan Default add ports 10 untagged\n"
        if self.table == "netlogin-port":
            text += "# Module vlan configuration.\nconfigure vlan voice add ports 6 untagged\n"
            modules["netLogin"] = ("configure netlogin vlan spare\nenable netlogin mac\n"
                                    "configure netlogin add mac-list ff:ff:ff:ff:ff:ff 48")
            modules["aaa"] = "enable radius netlogin"
        if self.table == "mlag-port":
            modules["vsm"] = 'create mlag peer "host04"\nconfigure mlag peer host04 ipaddress 192.0.2.3 vr VR-Default'
        if self.table == "ospf-interface":
            modules["ospf"] = "create ospf area 0.0.0.15"
        if self.table == "bgp-neighbor":
            modules["bgp"] = "configure bgp AS-number 65551"
        if self.table in ("snmpv3-group", "snmpv3-target"):
            modules["snmpMaster"] = ("configure snmpv3 add user u1 engine-id 01 authentication sha auth-encrypted hex "
                                     + "a" * 40 + " privacy aes 128 privacy-encrypted hex " + "b" * 32)
        return text + "".join(f"# Module {name} configuration.\n{body}\n" for name, body in modules.items())


def build(table, *, changes=None, snapshot=None):
    switch = RecordedSwitch(table)
    _, firmware = engine.ADAPTERS["exos"].image_versions(switch.query("show version"))
    assert firmware == "33.7.1.6-patch1-32"
    raw = (snapshot if snapshot is not None else switch.query("show configuration")).encode()
    key, values, *impact = CASES[table]
    body = dict(table=table, key=key, op="update" if table in UPDATES else "create", changes=values if changes is None else changes,
                reason="Test a switch profile", user_request="Preview a switch change", request_id="switch-check-0001")
    if impact:
        body["endpoint_impact"] = impact[0]
    request = parse_request(json.dumps(body).encode())
    return engine.build_plan("exos", raw, request, firmware=firmware, ports=list(map(str, range(1, 13))),
                             device="sw", exos_model="5320-48T-8XE"), raw


# Baseline hashes cover the ordered plan and its inverse, including the masked secret placeholders.
EXPECTED = {
    "vlan": "8b8904d66286577bbbf8dd81cce4720c72241a80c3488a16d95ad2adc9e1e255",
    "vlan-membership": "f739d225140e65b6ad0b017abfaad2ee78f6cd32827c864b3e9e3e75c2e7d987",
    "ports": "98ad971a61419e49d3987e270bc01e4d6a173c5f36b6965275d257442fd2009d",
    "inline-power": "97f19d642944dcb51728b85e756e29106d71e36c261aadf6c4d2083ddc66fc43",
    "port-bounce": "ddf8c728cf5b3aed40703fdf11a021187af485af0fda7858f5571a84bc99ed23",
    "poe-cycle": "764429245ad7d40e0592d324e748ff6bc20c602782d7e3b83144eed81374cd32",
    "iproute": "d12c9e987a69410e161f1d9ce68fea806afb7fa8b11b60bf429336bf06436483",
    "vrrp": "a6383c0b285718847fab934db97f532d9465869b13c17926b55c4c3dd415697e",
    "bootprelay": "05972b51c3eff95632d0edccab330554f3fdf36e958d430715e7728f9b53ea30",
    "dhcp-server": "758f24dea2c11266f9fea74f2f3faf719da417aa45c027ca08db289ccd333b6c",
    "acl-policy": "6a97c3344f2251728aba7fdcc590c2256d136af4611881dd1e7d82a10695e52c",
    "acl-attachment": "9caf312f2e1d692e75e1a94442fecd44db3b97f6e85acc1d7849ba54db44dba1",
    "vlan-tag": "e716da94007a16ee7459554087e16e363a0293d74492022befdb16443bd1ed65",
    "virtual-router": "33260265e3b83a64d281762027089678e393a1c6bb285b68bd4f41e671352afa",
    "vr-vlan": "bc6388437438fd35d7830e85f6b8d25c3cd6e3adfa7ccd8f72d670914d537cdc",
    "inline-power-port": "237d8580224e8013c0da96bb3e2b1aa69ef5a02adb220827212ca0d65e1ec535",
    "port-flood-limit": "76c224e568df2b5b7a68879c951669b1aeba1208bdc3ed8565dbcad44bf8d4d7",
    "mirror": "7e452b94a259fce1d5cf97ac5e4cc67d3bad5310ec0ccda6be6df9db2ee0c1ff",
    "dhcp-snooping": "62ffc8e8223b1f0e1322c9733c9d2be4ad46150eb30c74f4c06ab34d61206a5a",
    "dhcp-trusted-port": "c19f45d6b476e05c1bfe079ed11d17ef66cf0e06e9db9aa81bc91c7b9f2e1e6f",
    "port-link": "216b72b00029ce7ff70ad2c7eb3c2f311e74affa16d42dd40a7f36384b75645c",
    "sharing": "e405cc381056da6865268d42f294492a1cdcd9ea3d59f0f7bd90274e81b42c57",
    "jumbo-frame-size": "844bc1358ca8801e8e200d3ad95c070badc73d7ddfd02bbe45176076add633f1",
    "elrp": "a24540ebdcb15dcb85fe7f88ddd110cbcdff0f052ce2933b1990f0c32903be9f",
    "mlag-peer": "dedc20a0ea8334999491ca7245344811b7d14adcb4a2a9bf8cada5bc6617143f",
    "mlag-port": "fc2d281b87baf4be9f930e5b072905c779408cd49e21b6b4a8e38e1665aa1493",
    "stpd": "84c09cd077e0cf4cb098354d6dbf79e29b8ec25be5aa93e43dad30738926dc7f",
    "stpd-port": "08aac862d28a637d153bd7594923729999f0ea92f5a204e04764357929038d98",
    "stpd-vlan-port": "1d5ac74ee97b5769943a8dc6d36dc6fd5da2d0f22faad46640266b5b2afcd644",
    "ospf-area": "5c0470e01557e4f54ed80dcd97e0fc0cb718065a406e8341ef72a792cfc99b93",
    "ospf-interface": "5de4b1cbdbb69a2cbf5b25caa1d843f15efbc5c788429b67b93adadcc4a57d7c",
    "ospf": "7bf632110356e0b39f4968719b55878daae0c7a96db9c12b2c06500a7645f5c3",
    "bgp": "fecd945d8f287671ddcfab27ee1ccdaf420bb1b7b97336d784cccb0d3c96b9bb",
    "bgp-neighbor": "424ff4ba4a728917750aa89ba6a74be53fe0db0af97e25828ddf1a631b9677a9",
    "ntp-server": "3086afb5f09af689ee18494be86244f7b423d916fad603bb2a6bdd86d5bd3831",
    "ntp": "6f538fd88c070487d0f514c31e09407adb7d17e3c411f2e24ad1fabdb3af87d1",
    "sntp-server": "c766a8058cbf7f8f26cb8f04e3571b44039447321f34dcf81a8bc5014863c8cf",
    "syslog-target": "1e59a3513bad410af04ae54d8e6dfb26d59371fa65642f7b81412c12e14158f8",
    "dns-server": "741410ac24084fd06948d8f80801c289d956e037dbd61745c4687ef87dd7760d",
    "dns-suffix": "e74e899b2c553a8d46d05f7155eeb3bb91cf73c5611ae89ee1638e89951824c7",
    "system-name": "97731fc5bec13aa9825992a462b6fdd118a8eb1f1a5a7222eae3bfb2bb7dcfd3",
    "account": "2dbc3fae9789d78bfee3adccfa4af79f13495d310bad1de7927dbfffc55a0f44",
    "radius-server": "ec4c1b9ec7e3d287eafb42ccce235a43dd15c9659d00f329aa6e7237255421df",
    "tacacs-server": "a3b48748600344dae1e97390c2d81c89ec637554d03331d76bf07b3ca3fabdad",
    "snmpv3-user": "ec765f76d5078c7e67586df4c61a2b371adfe6f3aebfb38d03e609a0a0e48075",
    "snmpv3-group": "246ea98b50cb33e825f5cddb0eba6f4d31af01fdb481708102effc5f0dd9325f",
    "snmpv3-target": "8d6bf3bab630e019be016bf4c5e571359a02c5dafc309721f7d92d3a038ccec9",
    "netlogin-mac": "28e3cb076e69213851112ecd30e1a89cbc682943b88b1d97f8a40d2da5520078",
    "netlogin-port": "1a891cac686c0325f8a87e70b389dcf0bb0a6f4cabbac8424523af35c75751c4",
    "lldp-voice": "3bd1dd6d95df295e49da0e228d947cf69628759365b35f2a928cbf92f103d3ae",
}


@pytest.mark.parametrize("table", CASES)
def test_profile(table):
    plan, raw = build(table)
    assert engine.verify(plan, raw, expect="before")["result"] == "match"
    if table in ("vlan", "vlan-membership", "ports"):
        after = prediction.snapshot_after(raw.decode(), plan).encode()
        assert engine.verify(plan, after)["result"] == "match"
    fields = {k: plan[k] for k in ("commands", "inverse", "steps", "prechecks", "predicted", "exos_secret") if k in plan}
    assert hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest() == EXPECTED[table]
    if "exos_secret" in plan:
        for ref in plan["exos_secret"]["refs"].values():
            assert f"<vault-secret:{ref}>" in " ".join(plan["commands"])


def test_planner_identity_and_coverage():
    exos = plugin_host.xt_layer("plan.exos")
    assert exos is plugin_host.xt_layer("plan.exos") is engine.ADAPTERS["exos"]
    assert plugin_host.xt_layer("plan.membership") is engine.membership
    from netops_admin import endpoint_neighbors
    assert plugin_host.host().endpoint_neighbors.field.__wrapped__ is endpoint_neighbors.field
    assert not hasattr(exos, "endpoint_neighbors")
    assert exos.cli_error is plugin_host.xt_layer("plan.exos").cli_error
    assert set(CASES) == {"vlan", "vlan-membership", *exos.PORT_TABLES, *exos.STATE_TABLES,
                          *exos.DHCP_TABLES, *exos.SCOPED_TABLES, *exos.exos_g44.TABLES,
                          *exos.exos_g46.TABLES, *exos.exos_acl.TABLES}


@pytest.mark.parametrize("name", ["exos", "membership"])
def test_role_module_removed(name):
    with pytest.raises(ModuleNotFoundError) as caught:
        importlib.import_module("netops_admin." + name)
    assert caught.value.name == "netops_admin." + name


def test_duplicate_tag():
    with pytest.raises(errors.Rejected) as caught:
        build("vlan-tag", changes={"tag": 10})
    assert caught.value.reasons == ["Tag 10 is already used by VLAN DATA"]
    assert caught.value.reason_codes == ["exos_vlan_vr_scope"]


@pytest.mark.parametrize("table", ["vlan-tag", "acl-policy"])
def test_admin_refusal_through_planner(table, monkeypatch):
    from netops_core import registry
    exos_vlan_vr = registry.layer(api.Family.EXTREME, "plan.exos_vlan_vr")

    if table == "vlan-tag":
        # Model a missing module at the delegated reader, after the outer snapshot check.
        read = exos_vlan_vr.entries

        def missing_module(snapshot, *args):
            from types import SimpleNamespace
            return read(SimpleNamespace(configuration=SimpleNamespace(modules=())), *args)

        monkeypatch.setattr(exos_vlan_vr, "entries", missing_module)
        message = "The Switch Engine snapshot is missing the vlan module"
        code = "exos_vlan_vr_scope"
    else:
        message = "Switch Engine policy planning requires a verified SFTP file observation"
        code = "exos_acl_unreadable"
    with pytest.raises(errors.Rejected) as caught:
        build(table, snapshot=(FIXTURES / "exos_33_7_1.conf").read_text())
    role = caught.value
    plugin = role.__cause__
    assert isinstance(plugin, api.Rejected)
    assert plugin.__cause__ is None
    for error in (role, plugin):
        assert error.reasons == [message]
        assert error.reason_codes == [code]
        assert error.reason_details == []
