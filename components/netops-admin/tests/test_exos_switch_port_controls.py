"""ExtremeXOS per-port controls, VLAN tag and local-only VR, DHCP snooping (Admin tables of 1.0.16).

The fake switch writes the configuration lines and answers the check account in the forms measured on an
X440-G2-12p-10G4 with 33.7.1.6-patch1-11 (fixtures/exos_switch_port_controls)."""
import dataclasses
import re
from pathlib import Path

import pytest

from fake_exos import FakeExos
from netops_admin import plugin_host
from netops_admin import execute, profiles
from netops_admin.errors import NotInlinePower, Rejected
from test_execute_exos import make_runtime, request, steps

controls = plugin_host.xt_layer("plan.exos_port_controls")

access_profiles = plugin_host.xt_layer("plan.exos_access_profiles")
exos = plugin_host.xt_layer("plan.exos")
vlan_vr = plugin_host.xt_layer("plan.exos_vlan_vr")

FIXTURES = Path(__file__).parent / "fixtures" / "exos_switch_port_controls"


def fixture(name):
    return (FIXTURES / ("x440__%s.out" % name)).read_text(encoding="utf-8")


class Reader:
    """A check account that answers one command with a status."""

    def __init__(self, answers):
        self.answers, self.commands = answers, []

    def check_query_status(self, command):
        self.commands.append(command)
        return self.answers[command]


# measured answers ---------------------------------------------------------------------------------------------------

def test_measured_power_configuration():
    assert controls.power_state(fixture("inline-power-configuration-ports-2"), "2") == {
        "priority": "high", "operator-limit": "15400"}
    default = fixture("inline-power-configuration-ports-2").replace("15400 mW     High", "30000 mW     Low ")
    assert controls.power_state(default, "2") == {}
    with pytest.raises(Rejected) as caught:
        controls.power_state(fixture("inline-power-configuration-ports-2"), "3")
    assert caught.value.reason_codes == [controls.UNREADABLE]
    with pytest.raises(Rejected):
        controls.power_state("Port 14 is not inline-power capable\n", "14")


def test_measured_flood_limits_and_qos_profile():
    assert controls.flood_state(fixture("ports-4-information-detail"), "4") == {
        "broadcast": "1000", "unknown-destmac": "3000", "qosprofile": "qp8"}
    assert controls.flood_state(fixture("ports-2-information-detail"), "2") == {}
    truncated = fixture("ports-4-information-detail").split("Static MAC-based")[0]
    with pytest.raises(Rejected):
        controls.flood_state(truncated, "4")
    with pytest.raises(Rejected):
        controls.flood_state(fixture("ports-4-information-detail"), "2")


def test_measured_mirror_listing():
    assert controls.mirror_state(fixture("mirror"), "span1") == {
        "to-port": "3", "source-port": "2", "direction": "ingress"}
    assert controls.mirror_state(fixture("mirror"), "span2") is None
    with pytest.raises(Rejected):
        controls.mirror_state(fixture("mirror").replace("Mirrors defined:          2", "Mirrors defined:          3"),
                              "span1")
    with pytest.raises(Rejected):
        controls.mirror_state(fixture("mirror").replace("span1      (Enabled)", "span1      (Disabled)"), "span1")


def test_measured_snooping_and_trusted_ports():
    text = fixture("ip-security-dhcp-snooping-vlan-snoop")
    assert access_profiles.snooping_state(text, access_profiles.SNOOPING, "snoop") == {"ports": "4"}
    default = fixture("ip-security-dhcp-snooping-vlan-Default")
    assert access_profiles.snooping_state(default, access_profiles.SNOOPING, "Default") is None
    assert access_profiles.snooping_state(default, access_profiles.TRUSTED, "6") == {}
    assert access_profiles.snooping_state(text, access_profiles.TRUSTED, "6") is None
    assert access_profiles.port_vlan(fixture("ports-4-information-detail"), "4") == "Default"
    with pytest.raises(Rejected):
        access_profiles.snooping_state(text.replace("4\t\tdrop-packet", ""), access_profiles.SNOOPING, "snoop")


def test_measured_local_only_vr_and_vlan_listing():
    assert vlan_vr.vr_state(fixture("virtual-router"), "local-vr") == {}
    assert vlan_vr.vr_state(fixture("virtual-router"), "other") is None
    rows = vlan_vr.vlan_rows(fixture("vlan"), vlan_vr.VR_VLAN)
    assert (rows["local"]["tag"], rows["local"]["vr"]) == ("3992", "local-vr")
    assert rows["snoop"]["tag"] == "3994" and rows["Default"]["vr"] == "VR-Default"
    with pytest.raises(Rejected):
        vlan_vr.vlan_rows(fixture("vlan").replace("Total number of VLAN(s) : 10", "Total number of VLAN(s) : 11"),
                          vlan_vr.TAG)
    reader = Reader({"show vlan": (0, fixture("vlan")), "show vlan local": (250, fixture("vlan-local"))})
    assert vlan_vr.observe(reader, vlan_vr.VR_VLAN, "local") == {"vr": "local-vr", "tag": "3992"}
    assert vlan_vr.observe(reader, vlan_vr.TAG, "snoop") == {"tag": "3994"}
    assert vlan_vr.observe(reader, vlan_vr.VR_VLAN, "absent") is None


@pytest.mark.parametrize("status", [0, 250])
def test_power_configuration_refusal_is_translated_from_plugin_to_admin(status):
    reader = Reader({"show inline-power configuration ports 2": (status, "Port 2 is not inline-power capable\n")})
    with pytest.raises(NotInlinePower, match="port 2 is not inline-power capable") as caught:
        controls.observe(reader, controls.POWER, "2")
    assert caught.value.reason_codes == ["poe_not_capable"]
    assert type(caught.value.__cause__) is exos.NotInlinePower
    assert caught.value.__cause__.__cause__ is None


def test_check_account_exit_status_250_is_accepted_only_where_measured():
    reader = Reader({"show ports 4 information detail": (250, fixture("ports-4-information-detail")),
                     "show inline-power configuration ports 2": (250, fixture("inline-power-configuration-ports-2"))})
    assert controls.observe(reader, controls.FLOOD, "4")["qosprofile"] == "qp8"
    with pytest.raises(Rejected) as caught:
        controls.observe(reader, controls.POWER, "2")
    assert caught.value.reason_codes == [controls.UNREADABLE]


# configuration lines -------------------------------------------------------------------------------------------------

CONFIG = """#
# Module vlan configuration.
#
configure vlan default delete ports all
configure vr VR-Default delete ports 1-16
configure vr VR-Default add ports 1-16
create vr "local-vr" local-only
create vlan "snoop"
configure vlan snoop tag 3994
create vlan "local" vr local-vr
configure vlan local tag 3992
configure ports 4 qosprofile qp8
configure port 4 rate-limit flood broadcast 1000
configure port 4 rate-limit flood unknown-destmac 3000
create mirror "span1"
configure mirror span1 to port 3
enable mirror span1
configure vlan Default add ports 1-2,4-16 untagged
configure vlan snoop add ports 4 tagged
configure mirror span1 add port 2 ingress
#
# Module ipSecurity configuration.
#
enable ip-security dhcp-snooping vlan snoop port 4 violation-action drop-packet
configure trusted-ports 6 trust-for dhcp-server
#
# Module poe configuration.
#
configure inline-power operator-limit 15400 ports 2
configure inline-power priority high ports 2
#
# Module telnetd configuration.
#
"""


def states(text, table):
    snapshot = exos.load(text, "33.7.1.6")
    return {key: (entry.attributes, entry.unsupported) for key, entry in snapshot.entries(table).items()}


def test_measured_configuration_lines_become_states():
    assert states(CONFIG, controls.POWER) == {"2": ({"operator-limit": "15400", "priority": "high"}, [])}
    assert states(CONFIG, controls.FLOOD) == {"4": ({"qosprofile": "qp8", "broadcast": "1000",
                                                     "unknown-destmac": "3000"}, [])}
    assert states(CONFIG, controls.MIRROR) == {"span1": ({"to-port": "3", "source-port": "2", "direction": "ingress"}, [])}
    assert states(CONFIG, vlan_vr.VR) == {"local-vr": ({}, [])}
    assert states(CONFIG, vlan_vr.VR_VLAN) == {"local": ({"vr": "local-vr", "tag": "3992"}, [])}
    assert states(CONFIG, vlan_vr.TAG) == {"snoop": ({"tag": "3994"}, [])}
    assert states(CONFIG, access_profiles.SNOOPING) == {"snoop": ({"ports": "4"}, [])}
    assert states(CONFIG, access_profiles.TRUSTED) == {"6": ({}, [])}


def test_lines_outside_the_profile_are_unsupported():
    text = CONFIG.replace("enable mirror span1\n", "").replace(
        "configure port 4 rate-limit flood broadcast 1000", "configure port 4 rate-limit flood broadcast 1000 max-burst-size 9")
    assert states(text, controls.MIRROR)["span1"][1]
    assert states(text, controls.FLOOD)["4"][1]
    remote = CONFIG.replace('create vr "local-vr" local-only', 'create vr "local-vr"')
    assert states(remote, vlan_vr.VR)["local-vr"][1]


@pytest.mark.parametrize("table,key", [
    (controls.POWER, "2"), (controls.FLOOD, "4"), (controls.MIRROR, "span1"), (vlan_vr.VR, "local-vr"),
    (vlan_vr.VR_VLAN, "local"), (vlan_vr.TAG, "snoop"), (access_profiles.SNOOPING, "snoop"),
    (access_profiles.TRUSTED, "6")])
def test_prediction_round_trip_keeps_the_rest(table, key):
    snapshot = exos.load(CONFIG, "33.7.1.6")
    state = snapshot.entries(table)[key].attributes
    module = exos.scoped_module(table)
    removed = exos.load(module.prediction(snapshot, table, key, None), "33.7.1.6")
    assert key not in removed.entries(table)
    restored = exos.load(module.prediction(removed, table, key, state), "33.7.1.6")
    assert restored.entries(table)[key].attributes == state
    assert restored.rest_digest(table, key) == snapshot.rest_digest(table, key)


def test_rendered_commands_and_inverses():
    assert controls.render(controls.POWER, "2", {}, {"priority": "high", "operator-limit": "15400"}) == [
        "configure inline-power priority high ports 2", "configure inline-power operator-limit 15400 ports 2"]
    assert controls.render(controls.POWER, "2", {"priority": "high"}, {}) == ["unconfigure inline-power priority ports 2"]
    assert controls.render(controls.FLOOD, "4", {"qosprofile": "qp8", "broadcast": "1000"}, {}) == [
        "configure ports 4 rate-limit flood broadcast no-limit", "configure ports 4 qosprofile none"]
    assert controls.render(controls.FLOOD, "4", {}, {"qosprofile": "qp8"}) == ["configure ports 4 qosprofile QP8"]
    assert controls.render(controls.MIRROR, "span1", None, {"to-port": "3", "source-port": "2"}) == [
        "create mirror span1 to port 3", "configure mirror span1 add port 2 ingress-and-egress", "enable mirror span1"]
    assert controls.render(controls.MIRROR, "span1", {"to-port": "3", "source-port": "2"}, None) == [
        "disable mirror span1", "delete mirror span1"]
    assert vlan_vr.render(vlan_vr.VR_VLAN, "v1", None, {"vr": "lv", "tag": "3990"}) == [
        "create vlan v1 vr lv", "configure vlan v1 tag 3990"]
    assert access_profiles.render(access_profiles.SNOOPING, "v", {"ports": "4 5"}, {"ports": "5 6"}) == [
        "disable ip-security dhcp-snooping vlan v ports 4",
        "enable ip-security dhcp-snooping vlan v ports 6 violation-action drop-packet"]


def test_profiles_load_with_the_new_tables():
    loaded = profiles.load_profiles()
    for table in (*controls.TABLES, *vlan_vr.TABLES, *access_profiles.TABLES):
        profile = loaded[("exos", table)]
        assert profile.table_scoped_key
    assert loaded[("exos", "inline-power-port")].implicit_keys
    assert loaded[("exos", "vlan-tag")].ops == ("update",)


# Admin flow over the fake switch ------------------------------------------------------------------------------------

POWER_HEAD = ("\nPort     Config    Operator     Priority  Detection                   Classification  Fast  Label\n"
              "                   Limit\n"
              "------   --------  -----------  --------  --------------------------  --------------  ----  --------------\n")


class ControlExos(FakeExos):
    def __init__(self):
        super().__init__()
        self.vlans["snoop"] = {"tag": "3994"}
        self.power, self.flood, self.mirrors = {}, {}, {}
        self.vrs, self.vr_vlans = set(), {}
        self.snooping, self.trusted = {}, set()
        # port 3 is in no VLAN (a free monitor port), port 4 is a tagged member of snoop
        self.free_ports = {"3"}
        self.tagged = {"4": "snoop", "6": "snoop"}
        self.checks = []

    # configuration
    def snapshot(self):
        text = super().snapshot()
        vlan = ["configure vlan default delete ports all"]
        vlan += ['create vr "%s" local-only' % name for name in sorted(self.vrs)]
        for name, state in self.vr_vlans.items():
            vlan.append('create vlan "%s" vr %s' % (name, state["vr"]))
            if "tag" in state:
                vlan.append("configure vlan %s tag %s" % (name, state["tag"]))
        for port, state in sorted(self.flood.items()):
            if "qosprofile" in state:
                vlan.append("configure ports %s qosprofile %s" % (port, state["qosprofile"]))
            vlan += ["configure port %s rate-limit flood %s %s" % (port, kind, state[kind])
                     for kind in controls.FLOOD_KINDS if kind in state]
        for name, state in self.mirrors.items():
            vlan += ['create mirror "%s"' % name, "configure mirror %s to port %s " % (name, state["to"])]
            if state["enabled"]:
                vlan.append("enable mirror %s " % name)
        default = [port for port in self.port_numbers if port not in self.free_ports and port not in ("1", "2", "3", "4")]
        vlan.append("configure vlan Default add ports %s untagged" % ",".join(default))
        vlan += ["configure vlan %s add ports %s tagged" % (name, port) for port, name in sorted(self.tagged.items())]
        vlan += ["configure mirror %s add port %s %s" % (name, state["source"], state["direction"])
                 for name, state in self.mirrors.items() if state.get("source")]
        text = text.replace("configure vlan DATA add ports 1-4 untagged\n",
                            "configure vlan DATA add ports 1-2,4 untagged\n" + "\n".join(vlan[1:]) + "\n")
        text = text.replace("# Module vlan configuration.\n#\n", "# Module vlan configuration.\n#\n" + vlan[0] + "\n")
        security = ["#", "# Module ipSecurity configuration.", "#"]
        security += ["enable ip-security dhcp-snooping vlan %s port %s violation-action drop-packet " % (name, port)
                     for name, ports in sorted(self.snooping.items()) for port in sorted(ports, key=int)]
        security += ["configure trusted-ports %s trust-for dhcp-server" % port for port in sorted(self.trusted)]
        poe = ["configure inline-power %s %s ports %s" % (name, state[name], port)
               for port, state in sorted(self.power.items()) for name in ("operator-limit", "priority") if name in state]
        text = text.replace("# Module poe configuration.\n#\n",
                            "# Module poe configuration.\n#\n" + "".join(line + "\n" for line in poe))
        return text.replace("#\n# Module telnetd", "\n".join(security) + "\n#\n# Module telnetd")

    def _command(self, words, automatic):
        command = " ".join(words)
        handled = self._control(words, command)
        if handled is None:
            return super()._command(words, automatic)
        if handled:
            self.unsaved = True
        return handled

    def _control(self, words, command):
        match = re.fullmatch(r"configure inline-power (priority|operator-limit) (\S+) ports (\d+)", command)
        if match:
            self.power.setdefault(match[3], {})[match[1]] = match[2]
            if self.power[match[3]].get("priority") == "low":
                self.power[match[3]].pop("priority")
            if self.power[match[3]].get("operator-limit") == "30000":
                self.power[match[3]].pop("operator-limit")
            return True
        match = re.fullmatch(r"unconfigure inline-power (priority|operator-limit) ports (\d+)", command)
        if match:
            self.power.get(match[2], {}).pop(match[1], None)
            return True
        match = re.fullmatch(r"configure ports (\d+) rate-limit flood (\S+) (\S+)", command)
        if match:
            state = self.flood.setdefault(match[1], {})
            if match[3] == "no-limit":
                state.pop(match[2], None)
            else:
                state[match[2]] = match[3]
            return True
        match = re.fullmatch(r"configure ports (\d+) qosprofile (\S+)", command)
        if match:
            state = self.flood.setdefault(match[1], {})
            if match[2] == "none":
                state.pop("qosprofile", None)
            else:
                state["qosprofile"] = match[2].lower()
            return True
        match = re.fullmatch(r"create mirror (\S+) to port (\d+)", command)
        if match:
            self.mirrors[match[1]] = {"to": match[2], "enabled": False}
            # measured: the monitor port leaves every VLAN
            self.free_ports.add(match[2])
            self.tagged.pop(match[2], None)
            return True
        match = re.fullmatch(r"configure mirror (\S+) add port (\d+) (\S+)", command)
        if match:
            self.mirrors[match[1]].update(source=match[2], direction=match[3])
            return True
        match = re.fullmatch(r"(enable|disable) mirror (\S+)", command)
        if match:
            self.mirrors[match[2]]["enabled"] = match[1] == "enable"
            return True
        match = re.fullmatch(r"delete mirror (\S+)", command)
        if match:
            if self.mirrors.get(match[1], {}).get("enabled", True):
                return False
            del self.mirrors[match[1]]
            return True
        match = re.fullmatch(r"create virtual-router (\S+) local-only", command)
        if match:
            self.vrs.add(match[1])
            return True
        match = re.fullmatch(r"delete virtual-router (\S+)", command)
        if match:
            if any(state["vr"] == match[1] for state in self.vr_vlans.values()):
                return False
            self.vrs.remove(match[1])
            return True
        match = re.fullmatch(r"create vlan (\S+) vr (\S+)", command)
        if match:
            if match[2] not in self.vrs:
                return False
            self.vr_vlans[match[1]] = {"vr": match[2]}
            return True
        match = re.fullmatch(r"configure vlan (\S+) tag (\d+)", command)
        if match:
            target = self.vr_vlans.get(match[1]) or self.vlans.get(match[1])
            if target is None:
                return False
            target["tag"] = match[2]
            return True
        match = re.fullmatch(r"delete vlan (\S+)", command)
        if match and match[1] in self.vr_vlans:
            del self.vr_vlans[match[1]]
            return True
        match = re.fullmatch(r"(enable|disable) ip-security dhcp-snooping vlan (\S+) ports (\S+)(?: violation-action drop-packet)?",
                             command)
        if match:
            ports = set(match[3].split(","))
            if match[1] == "enable":
                if any(self.tagged.get(port) != match[2] for port in ports):
                    return False
                self.snooping.setdefault(match[2], set()).update(ports)
            else:
                self.snooping.get(match[2], set()).difference_update(ports)
                if not self.snooping.get(match[2], True):
                    del self.snooping[match[2]]
            return True
        match = re.fullmatch(r"(configure|unconfigure) trusted-ports (\d+) trust-for dhcp-server", command)
        if match:
            (self.trusted.add if match[1] == "configure" else self.trusted.discard)(match[2])
            return True
        return None

    # check account
    def check_query_status(self, command):
        self.checks.append(command)
        if command.startswith("show inline-power configuration ports "):
            port = command.split()[-1]
            state = self.power.get(port, {})
            row = "%-8s Enabled   %-5s mW     %-8s  802.3af-only                802.3at                             \n" % (
                port, state.get("operator-limit", "30000"), state.get("priority", "low").title())
            return 0, POWER_HEAD + row
        if command == "show mirror":
            blocks = ["\nDefaultMirror   (Disabled)\n    Description:    Default Mirror Instance, created automatically\n"
                      "    Mirror to port: -\n"]
            for name, state in self.mirrors.items():
                block = "\n%-10s (%s)\n    Description:    \n    Mirror to port: %s\n" % (
                    name, "Enabled" if state["enabled"] else "Disabled", state["to"])
                if state.get("source"):
                    direction = {"ingress": "ingress only", "egress": "egress only"}.get(
                        state["direction"], "ingress and egress")
                    block += "    Source filter instances used :  1\n\tPort %s, all vlans, %s\n" % (state["source"], direction)
                blocks.append(block)
            return 0, "".join(blocks) + "\nMirrors defined:          %d \nMirrors enabled:          %d (Maximum 4)\n" % (
                len(blocks), sum(state["enabled"] for state in self.mirrors.values()))
        if command.startswith("show ports ") and command.endswith(" information detail"):
            port = command.split()[2]
            state = self.flood.get(port, {})
            text = fixture("ports-2-information-detail").replace("Port:\t2", "Port:\t%s" % port, 1)
            for kind, label in controls.RATE.items():
                value = "%s packets-per-second    Burst Tolerance: Default" % state[kind] if kind in state else "No-limit"
                text = re.sub(r"(%s:\s+)No-limit" % label, r"\g<1>" + value, text)
            if "qosprofile" in state:
                text = text.replace("QoS Profile:\tNone configured", "QoS Profile:\t%s Configured by user"
                                    % state["qosprofile"].title())
            vlan = self.tagged.get(port, "Default" if port not in self.free_ports else None)
            if vlan is None:
                text = re.sub(r"\t\t Name: Default, Internal Tag = 1,[^\n]*\n", "", text)
            else:
                text = text.replace("Name: Default, Internal Tag = 1,", "Name: %s, Internal Tag = 1," % vlan)
            return 250, text
        if command.startswith("show ip-security dhcp-snooping vlan "):
            name = command.split()[-1]
            ports = sorted(self.snooping.get(name, ()), key=int)
            members = [port for port, vlan in self.tagged.items() if vlan == name]
            if name == "Default":
                members = [port for port in self.port_numbers if port not in self.free_ports and port not in self.tagged]
            trusted = sorted(set(members) & self.trusted, key=int)
            text = "DHCP Snooping enabled on ports:\t%s\n" % ", ".join(ports) if ports else "\n"
            text += "Trusted Ports: %s\nTrusted DHCP Servers: None\n" % (", ".join(trusted) or "None")
            text += "Bindings Write Interval  : 30 minutes\n\n------------------------------------\n"
            text += "Port\t\tViolation-action\n------------------------------------\n"
            return 0, text + "".join("%s\t\tdrop-packet\n" % port for port in ports)
        if command == "show virtual-router":
            text = fixture("virtual-router")
            text = re.sub(r"^local-vr .*\n", "".join(
                "%-37s %9d %12d    --------UL46\n" % (name, 0, 0) for name in sorted(self.vrs)), text, flags=re.M)
            text = re.sub(r"(Total VRs\s+:\s+)\d+", lambda m: m[1] + str(3 + len(self.vrs)), text)
            return 250, text
        if command == "show vlan":
            rows = ["Default         1    192.0.2.111   /24  ------------T--------------   ANY    1 /13  VR-Default "]
            rows += ["%-15s %-4s -----------------------------------------------   ANY    0 /1   VR-Default "
                     % (name, state["tag"]) for name, state in self.vlans.items() if name != "Default"]
            rows += ["%-15s %-4s -----------------------------------------------   ANY    0 /0   %s "
                     % (name, state.get("tag", "4073"), state["vr"]) for name, state in self.vr_vlans.items()]
            rows.append("Mgmt            4095 -----------------------------------------------   ANY    0 /1   VR-Mgmt    ")
            return 0, ("Name            VID  Protocol Addr       Flags                         Proto  Ports  Virtual   \n"
                       "-----\n%s\n-----\nTotal number of VLAN(s) : %d \n" % ("\n".join(rows), len(rows)))
        if command.startswith("show vlan ") and command.split()[2] in self.vr_vlans:
            state = self.vr_vlans[command.split()[2]]
            tagging = "802.1Q Tag %s " % state["tag"] if "tag" in state else "Untagged (Internal tag 4073) "
            return 250, ("VLAN Interface with name %s created by user\n    Admin State:\t Enabled     Tagging:\t%s\n"
                         "    Virtual router:\t %s\n" % (command.split()[2], tagging, state["vr"]))
        return super().check_query_status(command)


SCENARIOS = {
    "power": ("inline-power-port", "2", "update", {"priority": "high", "operator-limit": 15400}, "2",
              ["configure inline-power priority high ports 2", "configure inline-power operator-limit 15400 ports 2"],
              ["unconfigure inline-power priority ports 2", "unconfigure inline-power operator-limit ports 2"]),
    "flood": ("port-flood-limit", "5", "update", {"broadcast": 1000, "qosprofile": "qp8"}, None,
              ["configure ports 5 rate-limit flood broadcast 1000", "configure ports 5 qosprofile QP8"],
              ["configure ports 5 rate-limit flood broadcast no-limit", "configure ports 5 qosprofile none"]),
    "mirror": ("mirror", "span1", "create", {"to-port": "3", "source-port": "2", "direction": "ingress"}, None,
               ["create mirror span1 to port 3", "configure mirror span1 add port 2 ingress", "enable mirror span1"],
               ["disable mirror span1", "delete mirror span1"]),
    "vr": ("virtual-router", "local-vr", "create", {}, None,
           ["create virtual-router local-vr local-only"], ["delete virtual-router local-vr"]),
    "tag": ("vlan-tag", "snoop", "update", {"tag": 3993}, "snoop",
            ["configure vlan snoop tag 3993"], ["configure vlan snoop tag 3994"]),
    "snooping": ("dhcp-snooping", "snoop", "create", {"ports": ["4"]}, "snoop",
                 ["enable ip-security dhcp-snooping vlan snoop ports 4 violation-action drop-packet"],
                 ["disable ip-security dhcp-snooping vlan snoop ports 4"]),
    "trusted": ("dhcp-trusted-port", "6", "create", {}, None,
                ["configure trusted-ports 6 trust-for dhcp-server"],
                ["unconfigure trusted-ports 6 trust-for dhcp-server"]),
}


def run(tmp_path, transport, table, key, op, changes, impact, request_id="ctl-test-0001"):
    runtime = make_runtime(tmp_path, transport)
    change = request(table=table, key=key, op=op, changes=changes, request_id=request_id,
                     **({"endpoint_impact": impact} if impact else {}))
    return runtime, change


@pytest.mark.parametrize("name, expected", [
    ("snooping", {"ports": "4"}),
    ("trusted", {}),
    ("power", {"priority": "high"}),
])
def test_scoped_readback(name, expected):
    exec_exos = plugin_host.xt_layer("adapter.exec_exos")

    switch = ControlExos()
    switch.snooping["snoop"] = {"4"}
    switch.trusted.add("6")
    switch.power["2"] = {"priority": "high"}
    table, key = SCENARIOS[name][:2]
    assert exec_exos.observe(switch, {"table": table, "key": key}) == expected


@pytest.mark.parametrize("name, code", [
    ("snooping", access_profiles.UNREADABLE),
    ("trusted", access_profiles.UNREADABLE),
    ("power", controls.UNREADABLE),
])
def test_scoped_read_error_crosses_the_plugin_boundary(name, code):
    exec_exos = plugin_host.xt_layer("adapter.exec_exos")
    from netops_admin.access import AccessError
    from netops_core import api

    class Unavailable(ControlExos):
        def check_query_status(self, command):
            raise AccessError("check account unavailable")

    table, key = SCENARIOS[name][:2]
    with pytest.raises(Rejected) as caught:
        exec_exos.observe(Unavailable(), {"table": table, "key": key})
    assert caught.value.reason_codes == [code]
    cause = caught.value.__cause__
    assert isinstance(cause, api.Rejected)
    assert cause.reason_codes == [code]
    assert cause.reasons == caught.value.reasons


@pytest.mark.parametrize("name", SCENARIOS)
def test_confirmed_change_and_exact_undo(tmp_path, name):
    table, key, op, changes, impact, commands, inverse = SCENARIOS[name]
    transport = ControlExos()
    runtime, change = run(tmp_path, transport, table, key, op, changes, impact)
    baseline = transport.snapshot()
    preview = execute.preview(runtime, "sw", change)
    assert preview["result"] == "ready", preview
    assert preview["commands"] == commands
    assert transport.snapshot() == baseline and not transport.applied_blocks
    record = execute.apply(runtime, "sw", change, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", record
    assert "running_configuration_only" in steps(record)
    assert transport.saves == 0 and transport.snapshot() != baseline
    undo = execute.preview_undo(runtime, record["change_id"], "return the test change", issue=True)
    assert undo["result"] == "ready", undo
    assert undo["commands"] == inverse
    returned = execute.undo(runtime, record["change_id"], "return the test change",
                            expected_plan_sha256=undo["plan_sha256"])
    assert returned["result"] == "confirmed", returned
    assert transport.snapshot() == baseline and transport.saves == 0 and not transport.timers


def test_virtual_router_prediction_refusal(tmp_path, monkeypatch):
    switch = ControlExos()
    runtime, change = run(tmp_path, switch, *SCENARIOS["vr"][:5])

    # Valid plans always render. Trigger the planner's own refusal inside prediction.
    def refuse_saved(table, key, state, kind):
        exos.exos_vlan_vr.unreadable(table)

    monkeypatch.setattr(f"{exos.exos_vlan_vr.__name__}._saved", refuse_saved)
    preview = execute.preview(runtime, "sw", change)
    assert preview["result"] == "rejected"
    assert preview["reason_codes"] == ["exos_vlan_vr_readback_unreadable"]
    assert not switch.applied_blocks


def test_vlan_in_local_only_vr_and_its_vr_return_in_reverse_order(tmp_path):
    transport = ControlExos()
    runtime = make_runtime(tmp_path, transport)
    baseline = transport.snapshot()
    records = []
    for index, (table, key, changes) in enumerate((("virtual-router", "local-vr", {}),
                                                    ("vr-vlan", "local", {"vr": "local-vr", "tag": 3992}))):
        change = request(table=table, key=key, op="create", changes=changes, request_id="ctl-vr-%04d" % index)
        preview = execute.preview(runtime, "sw", change)
        assert preview["result"] == "ready", preview
        record = execute.apply(runtime, "sw", change, expected_plan_sha256=preview["plan_sha256"])
        assert record["result"] == "confirmed", record
        records.append(record)
    assert transport.vr_vlans == {"local": {"vr": "local-vr", "tag": "3992"}}
    try:
        blocked = execute.preview_undo(runtime, records[0]["change_id"], "return the VR first", issue=True)
    except Rejected as exc:
        blocked = {"result": "rejected", "reasons": exc.reasons}
    assert blocked["result"] != "ready", blocked
    for record in reversed(records):
        undo = execute.preview_undo(runtime, record["change_id"], "return in reverse order", issue=True)
        assert undo["result"] == "ready", undo
        returned = execute.undo(runtime, record["change_id"], "return in reverse order",
                                expected_plan_sha256=undo["plan_sha256"])
        assert returned["result"] == "confirmed", returned
    assert transport.snapshot() == baseline


@pytest.mark.parametrize("table,key,op,changes,code", [
    ("inline-power-port", "2", "update", {"priority": "high"}, controls.IMPACT),
    ("mirror", "span1", "create", {"to-port": "5", "source-port": "2"}, controls.SCOPE),
    ("mirror", "span1", "create", {"to-port": "3", "source-port": "3"}, controls.SCOPE),
    ("mirror", "DefaultMirror", "create", {"to-port": "3", "source-port": "2"}, controls.SCOPE),
    ("vlan-tag", "snoop", "update", {"tag": 3994}, None),
    ("vlan-tag", "snoop", "update", {"tag": 10}, vlan_vr.SCOPE),
    ("vlan-tag", "snoop", "update", {"tag": 3993}, vlan_vr.IMPACT),
    ("vr-vlan", "local", "create", {"vr": "missing-vr", "tag": 3992}, vlan_vr.SCOPE),
    ("virtual-router", "VR-Other", "create", {}, vlan_vr.SCOPE),
    ("dhcp-snooping", "snoop", "create", {"ports": ["5"]}, access_profiles.SCOPE),
    ("dhcp-snooping", "snoop", "create", {"ports": ["4"]}, access_profiles.IMPACT),
    ("dhcp-trusted-port", "3", "create", {}, access_profiles.SCOPE),
])
def test_refusals_before_any_write(tmp_path, table, key, op, changes, code):
    transport = ControlExos()
    runtime, change = run(tmp_path, transport, table, key, op, changes, None)
    result = execute.preview(runtime, "sw", change)
    assert result["result"] != "ready", result
    if code is not None:
        assert result["reason_codes"] == [code], result
    assert not transport.applied_blocks


def test_management_vlan_port_needs_impact_for_a_flood_limit(tmp_path):
    transport = ControlExos()
    transport.thttpd = ["disable web http"]
    runtime, change = run(tmp_path, transport, "port-flood-limit", "5", "update", {"broadcast": 1000}, None)
    original = transport.snapshot

    def with_address():
        return original().replace("configure vlan default delete ports all\n",
                                  "configure vlan default delete ports all\nenable dhcp vlan Default\n")
    transport.snapshot = with_address
    result = execute.preview(runtime, "sw", change)
    assert result["reason_codes"] == [controls.IMPACT], result


def test_protected_port_is_refused(tmp_path):
    transport = ControlExos()
    runtime, change = run(tmp_path, transport, "inline-power-port", "2", "update", {"priority": "high"}, "2")
    runtime.config.devices["sw"] = dataclasses.replace(runtime.config.devices["sw"], protected={"ports": ["2"]})
    result = execute.preview(runtime, "sw", change)
    assert result["reason_codes"] == ["port_protected"], result


def test_unreadable_readback_blocks_the_change(tmp_path):
    transport = ControlExos()
    runtime, change = run(tmp_path, transport, "inline-power-port", "2", "update", {"priority": "high"}, "2")
    preview = execute.preview(runtime, "sw", change)
    original = transport.check_query_status

    def broken(command):
        if command.startswith("show inline-power configuration"):
            return 0, "Port 2 is not inline-power capable\n"
        return original(command)
    transport.check_query_status = broken
    # the check account reads the object before the change too: an unreadable answer refuses before any write
    with pytest.raises(Rejected, match="before the change"):
        execute.apply(runtime, "sw", change, expected_plan_sha256=preview["plan_sha256"])
    assert transport.power == {} and not any(
        "inline-power" in str(step) for block in transport.applied_blocks for step in block)


# tagged-only trunk (vlan-membership without a native VLAN) ------------------------------------------------------------

TRUNK = """#
# Module vlan configuration.
#
configure vlan default delete ports all
create vlan "trunk"
configure vlan trunk tag 3994
create vlan "voice"
configure vlan voice tag 3995
configure vlan Default add ports 1-16 untagged
configure vlan trunk add ports 2 tagged
#
# Module telnetd configuration.
#
"""
SIXTEEN = [str(number) for number in range(1, 17)]


def membership_plan(text, changes, key="2"):
    from conftest import request_bytes
    from netops_admin import engine
    from netops_admin.request import parse_request
    body = parse_request(request_bytes(table="vlan-membership", op="update", key=key, changes=changes))
    return engine.build_plan("exos", text.encode(), body, firmware="33.7.1.6", ports=SIXTEEN)


def test_measured_tagged_only_port_is_read_without_a_native_vlan():
    membership = plugin_host.xt_layer("plan.membership")
    assert membership.shown(fixture("ports-2-vlan-tagged-only"), "2") == {"tagged": "trunk"}
    with pytest.raises(Rejected):
        membership.shown(fixture("ports-2-vlan-tagged-only").replace("         Tagged    trunk\n", ""), "2")


def test_native_vlan_leaves_a_trunk_and_returns_by_undo():
    from netops_admin import engine
    document = membership_plan(TRUNK, {"untagged": None, "tagged": ["trunk", "voice"]})
    assert document["predicted"] == {"before": {"untagged": "Default", "tagged": "trunk"},
                                     "after": {"tagged": "trunk voice"}}
    # the new VLAN joins before the native VLAN leaves: the port keeps a VLAN at every step
    assert document["commands"] == ["configure vlan voice add ports 2 tagged", "configure vlan Default delete ports 2"]
    assert document["inverse"] == ["configure vlan Default add ports 2 untagged", "configure vlan voice delete ports 2"]
    after = TRUNK.replace("configure vlan Default add ports 1-16 untagged", "configure vlan Default add ports 1,3-16 untagged")
    after = after.replace("configure vlan trunk add ports 2 tagged",
                          "configure vlan trunk add ports 2 tagged\nconfigure vlan voice add ports 2 tagged")
    assert engine.verify(document, after.encode())["result"] == "match"
    back = membership_plan(after, {"untagged": "Default", "tagged": ["trunk"]})
    assert back["commands"] == ["configure vlan Default add ports 2 untagged", "configure vlan voice delete ports 2"]


def test_a_trunk_whose_vlans_are_all_replaced_keeps_a_vlan_at_every_step():
    text = TRUNK.replace('create vlan "voice"', 'create vlan "data"\nconfigure vlan data tag 3996\ncreate vlan "voice"')
    text = text.replace("configure vlan Default add ports 1-16 untagged", "configure vlan Default add ports 1,3-16 untagged")
    document = membership_plan(text, {"untagged": None, "tagged": ["voice", "data"]})
    assert document["predicted"]["before"] == {"tagged": "trunk"}
    assert document["commands"] == ["configure vlan data add ports 2 tagged", "configure vlan voice add ports 2 tagged",
                                    "configure vlan trunk delete ports 2"]
    assert document["inverse"] == ["configure vlan trunk add ports 2 tagged", "configure vlan data delete ports 2",
                                   "configure vlan voice delete ports 2"]


def test_a_port_never_ends_without_any_vlan():
    with pytest.raises(Rejected, match="tagged VLANs only"):
        membership_plan(TRUNK, {"untagged": None, "tagged": []})


def test_a_vlan_named_none_refuses_a_trunk_without_native():
    text = TRUNK.replace('create vlan "voice"\nconfigure vlan voice tag 3995', 'create vlan "None"\nconfigure vlan None tag 3995')
    with pytest.raises(Rejected, match="named None"):
        membership_plan(text, {"untagged": None, "tagged": ["trunk"]})


# VLAN membership of a link aggregation through its master port ---------------------------------------------------------

LAG = TRUNK.replace("configure vlan Default add ports 1-16 untagged",
                    "enable sharing 8 grouping 8-9 algorithm address-based L2 lacp\n"
                    "configure vlan Default add ports 1-8,10-16 untagged")


def test_lag_master_changes_tagged_and_untagged_membership_of_the_group():
    document = membership_plan(LAG, {"untagged": "voice", "tagged": ["trunk"]}, key="8")
    assert document["lag_members"] == ["9"]
    assert document["commands"] == ["configure vlan trunk add ports 8 tagged", "configure vlan voice add ports 8 untagged"]
    assert document["inverse"] == ["configure vlan Default add ports 8 untagged", "configure vlan trunk delete ports 8"]
    tagged = membership_plan(LAG, {"tagged": ["trunk", "voice"]}, key="8")
    assert tagged["commands"] == ["configure vlan trunk add ports 8 tagged", "configure vlan voice add ports 8 tagged"]


def test_lag_member_port_is_refused_and_a_protected_member_protects_the_group():
    with pytest.raises(Rejected, match="only through its master port"):
        membership_plan(LAG, {"tagged": ["trunk"]}, key="9")
    from conftest import request_bytes
    from netops_admin import engine
    from netops_admin.request import parse_request
    body = parse_request(request_bytes(table="vlan-membership", op="update", key="8", changes={"tagged": ["trunk"]}))
    with pytest.raises(Rejected) as caught:
        engine.build_plan("exos", LAG.encode(), body, firmware="33.7.1.6", ports=SIXTEEN, protected={"ports": ["9"]})
    assert caught.value.reason_codes == ["port_protected"]


def test_plan_without_a_lag_has_no_member_list():
    assert "lag_members" not in membership_plan(TRUNK, {"tagged": ["trunk", "voice"]})


def test_lag_readback_requires_every_member_to_report_the_master_vlans():
    exec_exos = plugin_host.xt_layer("adapter.exec_exos")
    member = fixture("ports-2-vlan-tagged-only")
    answers = {"show ports 8 vlan": member.replace("2        Untagged", "8        Untagged"),
               "show ports 9 vlan": member.replace("2        Untagged", "9        Untagged")}

    class Check:
        def check_query(self, command):
            return answers[command]
    plan = {"table": "vlan-membership", "key": "8", "lag_members": ["9"]}
    assert exec_exos.observe(Check(), plan) == {"tagged": "trunk"}
    answers["show ports 9 vlan"] = answers["show ports 9 vlan"].replace("Untagged  None", "Untagged  Default")
    with pytest.raises(Rejected, match="other VLANs than its master"):
        exec_exos.observe(Check(), plan)


def test_audit_policy_accepts_a_trunk_without_native_and_still_guards_management_vlans(monkeypatch):
    from netops_admin import audit_gate
    # only the membership part of the policy check: the rule evaluation needs a whole configuration
    monkeypatch.setattr(audit_gate, "rule_status", lambda *args, **kwargs: ([], None))
    document = membership_plan(TRUNK, {"untagged": None, "tagged": ["trunk", "voice"]})
    allowed = ["Default", "trunk", "voice"]
    policy = {"version": 1, "platform": "exos", "port_vlans": {"2": {"tagged": allowed, "untagged": allowed}},
              "protected_ports": [], "management_vlans": ["Mgmt"]}
    audit_gate.check_policy(document, policy, TRUNK)
    with pytest.raises(Rejected, match="management VLAN"):
        audit_gate.check_policy(document, dict(policy, management_vlans=["Default"]), TRUNK)


@pytest.mark.parametrize("name", SCENARIOS)
def test_apply_without_the_approved_preview_hash_is_refused(tmp_path, name):
    table, key, op, changes, impact, _commands, _inverse = SCENARIOS[name]
    transport = ControlExos()
    runtime, change = run(tmp_path, transport, table, key, op, changes, impact)
    baseline = transport.snapshot()
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, "sw", change)
    assert caught.value.reason_codes == ["plan_changed"]
    assert transport.snapshot() == baseline and not transport.applied_blocks


# a retag never reaches a protected port ------------------------------------------------------------------------------

def _retag(tmp_path, protected=None, sharing=None, policy=None):
    transport = ControlExos()
    if sharing:
        original = transport.snapshot
        transport.snapshot = lambda: original().replace(
            "# Module vlan configuration.\n#\n", "# Module vlan configuration.\n#\n%s\n" % sharing, 1)
    runtime, change = run(tmp_path, transport, "vlan-tag", "snoop", "update", {"tag": 3993}, "snoop")
    switch = runtime.config.devices["sw"]
    if protected is not None:
        switch = dataclasses.replace(switch, protected=protected)
    if policy is not None:
        switch = dataclasses.replace(switch, audit_policy=policy)
    runtime.config.devices["sw"] = switch
    from enrollment_helpers import certify
    certify(runtime, transport, "sw")
    return transport, execute.preview(runtime, "sw", change)


def test_retag_of_a_vlan_on_a_protected_tagged_port_is_refused(tmp_path):
    # port 4 is a tagged member of snoop: its membership line stays, but its traffic would change the VID
    transport, result = _retag(tmp_path, protected={"ports": ["4"]})
    assert result["result"] == "rejected" and result["reason_codes"] == ["port_protected"], result
    assert "protected port 4" in result["reasons"][0]
    assert not transport.applied_blocks


def test_retag_is_refused_when_a_protected_port_shares_a_link_aggregation_with_a_member(tmp_path):
    transport, result = _retag(tmp_path, protected={"ports": ["7"]},
                               sharing="enable sharing 6 grouping 6-7 algorithm address-based L2 lacp")
    assert result["result"] == "rejected" and result["reason_codes"] == ["port_protected"], result
    assert "protected port 7" in result["reasons"][0]
    assert not transport.applied_blocks


def test_retag_with_an_unrelated_protected_port_stays_possible(tmp_path):
    _transport, result = _retag(tmp_path, protected={"ports": ["1"]})
    assert result["result"] == "ready", result


def test_retag_is_refused_by_the_protected_ports_of_the_audit_policy(tmp_path):
    policy = {"version": 1, "platform": "exos", "protected_ports": ["6"]}
    transport, result = _retag(tmp_path, policy=policy)
    assert result["result"] == "rejected" and "protected by the audit policy" in result["reasons"][0], result
    assert not transport.applied_blocks


# deleting an existing mirror only where its undo can create it again ------------------------------------------------

def _existing_mirrors(transport, *names):
    ports = {"span1": ("3", "2"), "span2": ("7", "8")}
    for name in names:
        target, source = ports[name]
        transport.mirrors[name] = {"to": target, "enabled": True, "source": source, "direction": "ingress"}
        transport.free_ports.add(target)
        transport.tagged.pop(target, None)


def test_delete_of_one_of_two_existing_mirrors_is_refused_because_its_undo_could_not_return(tmp_path):
    transport = ControlExos()
    _existing_mirrors(transport, "span1", "span2")
    runtime, change = run(tmp_path, transport, "mirror", "span1", "delete", {}, None)
    result = execute.preview(runtime, "sw", change)
    assert result["result"] == "rejected" and result["reason_codes"] == [controls.SCOPE], result
    assert "undo could not create this mirror again" in result["reasons"][0]
    assert not transport.applied_blocks


def test_delete_of_an_existing_mirror_and_its_exact_undo(tmp_path):
    transport = ControlExos()
    _existing_mirrors(transport, "span1")
    runtime, change = run(tmp_path, transport, "mirror", "span1", "delete", {}, None)
    baseline = transport.snapshot()
    preview = execute.preview(runtime, "sw", change)
    assert preview["result"] == "ready", preview
    assert preview["commands"] == ["disable mirror span1", "delete mirror span1"]
    record = execute.apply(runtime, "sw", change, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "confirmed", record
    assert "span1" not in transport.mirrors
    undo = execute.preview_undo(runtime, record["change_id"], "return the mirror", issue=True)
    assert undo["result"] == "ready", undo
    assert undo["commands"] == ["create mirror span1 to port 3", "configure mirror span1 add port 2 ingress",
                                "enable mirror span1"]
    returned = execute.undo(runtime, record["change_id"], "return the mirror", expected_plan_sha256=undo["plan_sha256"])
    assert returned["result"] == "confirmed", returned
    assert transport.snapshot() == baseline and transport.saves == 0


def test_public_dhcp_trust_profile_describes_the_readback_through_the_vlan_of_the_port():
    import json
    text = json.loads((profiles.resources.files(profiles.plugin_host.xt_layer("plan")) / "profiles" / "exos-dhcp-trusted-port.json").read_text())[
        "rollback_evidence"]
    assert "show ports N information detail" in text and "dhcp-snooping vlan Default" not in text
    # the implementation the text describes: the VLAN of the port first, then that VLAN's view
    reader = ControlExos()
    assert access_profiles.observe(reader, access_profiles.TRUSTED, "6") is None
    assert reader.checks == ["show ports 6 information detail", "show ip-security dhcp-snooping vlan snoop"]
