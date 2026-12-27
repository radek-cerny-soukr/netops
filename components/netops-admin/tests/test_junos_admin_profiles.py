"""Junos Admin through preview, approved apply, scoped readback and undo."""
from base64 import b64encode
from dataclasses import replace
from pathlib import Path
import re
from types import SimpleNamespace

import pytest

from enrollment_helpers import certify
from fake_junos import FakeJunos, fixture_junos_port_maintenance
from test_junos import NAME, make_runtime, request

from netops_admin import engine, execute, plugin_host, readiness
from netops_admin.access import AccessError, DeviceAccess
from netops_admin.errors import Rejected
from netops_core import api, registry, ssh

exec_junos = plugin_host.family_layer("junos", "adapter.exec_junos")
exec_junos_srx = plugin_host.family_layer("junos", "adapter.exec_junos_srx")
junos = plugin_host.family_layer("junos", "plan.junos")

FIXTURES = Path(__file__).parent / "fixtures" / "junos_admin_profiles"
PUBLIC_PREFIX = bytes.fromhex("0000000b") + b"ssh-ed25519" + bytes.fromhex("00000020")
ADMIN_OBJECTS = (*junos.ADMIN_PROFILES.values(), junos.srx.VPN_OBJECT)


def public_key(value=1):
    return "ssh-ed25519 " + b64encode(PUBLIC_PREFIX + bytes([value]) * 32).decode()


def fixture(name):
    return (FIXTURES / name).read_text()


class Switch(FakeJunos):
    def __init__(self):
        super().__init__()
        self.lines += [
            "set interfaces ge-0/0/6 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/6 unit 0 family ethernet-switching vlan members D20",
            "set interfaces ge-0/0/7 unit 0 family ethernet-switching interface-mode access",
            "set interfaces ge-0/0/7 unit 0 family ethernet-switching vlan members default",
            "set interfaces lo0 unit 20 family inet address 198.51.100.8/32",
            "set forwarding-options storm-control-profiles sample-storm all bandwidth-percentage 12",
            "set protocols dot1x authenticator authentication-profile-name sample-auth",
            "set system radius-server 192.0.2.34 secret REDACTED",
            "set system tacplus-server 192.0.2.35 secret REDACTED",
            "set snmp view sample-view oid .1 include",
            "set snmp v3 usm local-engine user sample-user authentication-sha authentication-key REDACTED",
            "set snmp v3 usm local-engine user sample-user privacy-aes128 privacy-key REDACTED",
            "set snmp v3 notify sample-notify tag sample-tag",
            "set snmp v3 target-parameters sample-parameters parameters security-name sample-user",
            "set snmp v3 target-parameters sample-parameters parameters message-processing-model v3",
            "set snmp v3 target-parameters sample-parameters parameters security-model usm",
            "set snmp v3 target-parameters sample-parameters parameters security-level privacy",
            "set snmp v3 vacm access group sample-group default-context-prefix security-model usm "
            "security-level privacy read-view sample-view",
        ]
        self.ssh_paths = [("192.0.2.56", "192.0.2.81")]
        self.fault = None
        self.poe = False

    def _line(self, line, session):
        if line == junos.BATCH_COMPARE:
            return self._compare(self._candidate(session))
        verb, _, path = line.partition(" ")
        if verb in ("set", "delete") and any(obj.root_pattern.fullmatch(path) for obj in ADMIN_OBJECTS):
            if session["mode"] == "exclusive":
                candidate = self._candidate(session)
                if verb == "set" and line not in candidate:
                    candidate.append(line)
                elif verb == "delete":
                    prefix = "set " + path
                    candidate[:] = [row for row in candidate if row != prefix and not row.startswith(prefix + " ")]
                    if " dhcp-security group " in path:
                        parent = prefix.split(" group ", 1)[0]
                        if not any(row.startswith(parent + " ") for row in candidate):
                            candidate.append(parent)
                return ""
        if verb == "delete" and re.fullmatch(r"vlans \S+ forwarding-options(?: dhcp-security)?", path):
            prefix = "set " + path
            candidate = self._candidate(session)
            candidate[:] = [row for row in candidate if row != prefix and not row.startswith(prefix + " ")]
            return ""
        return super()._line(line, session)

    def query(self, command):
        if self.fault and (answer := self.fault(command)) is not None:
            return answer
        match = re.fullmatch(r"show configuration (.+) \| display set \| no-more", command)
        if match:
            return "".join(row + "\n" for row in self.lines if row.startswith("set " + match[1] + " "))
        if command == "show interfaces terse | no-more":
            return ("Interface Admin Link Proto Local Remote\n"
                    "fxp0 up up\nfxp0.0 up up inet 192.0.2.56/24\n"
                    "lo0.0 up up inet 198.51.100.7/32\nlo0.20 up up inet 198.51.100.8/32\n"
                    "irb.20 up up inet 198.51.100.1/24\n"
                    + "".join(f"ge-0/0/{i} up down\nge-0/0/{i}.0 up down eth-switch\n" for i in range(10))
                    + (self._aggregate_row() if self.interface("ae1") else ""))
        if command.startswith("show poe interface "):
            if not self.poe:
                return "warning: No PoE ports are present\n"
            answer = fixture_junos_port_maintenance("show-poe-interface-ge-0-0-3__ex-doc-on.txt")
            answer = answer.replace("ge-0/0/3", "ge-0/0/8")
            for row in self.lines:
                if row == "set poe interface ge-0/0/8 priority high":
                    answer = answer.replace("Priority                     : Low", "Priority                     : High")
                if row == "set poe interface ge-0/0/8 maximum-power 20":
                    answer = answer.replace("7.0W", "20.0W")
            return answer
        return super().query(command)


    def _aggregate_row(self):
        admin = "down" if "disable" in self.interface("ae1") else "up"
        return f"ae1 {admin} down\n"

    def check_query(self, command):
        if command.startswith("show configuration "):
            self.check_queries.append(command)
            return (self.check_override or {}).get(command, "set system /* ACCESS-DENIED */;\n")
        if command == "show interfaces ae1 terse":
            return "Interface Admin Link Proto Local Remote\n" + self._aggregate_row()
        if command.startswith("show poe interface "):
            return self.query(command)
        return super().check_query(command)


class Cluster(Switch):
    def __init__(self):
        super().__init__()
        self.lines += fixture("srx-vpn.set").splitlines()
        self.lines.append("set interfaces reth0 redundant-ether-options redundancy-group 1")
        self.sent = []
        self.after = False
        self.stable = True

    def query(self, command):
        if command == exec_junos_srx.CAPABILITY:
            return "Security zone: sample-zone\n"
        if command == exec_junos_srx.CLUSTER_LINKS:
            links = fixture("srx-links.txt")
            assert re.search(r"^reth0\s+Up\s+1\s+2\s+2$", links, re.M)
            return links if not self.after or self.stable else links.replace("Fabric link status: Up", "Fabric link status: Down")
        if command == "show chassis cluster status redundancy-group 1 | no-more":
            if self.after:
                # The manual-failover example has node0 primary and comes from a different session.
                return (fixture("srx-group-after.txt").replace("Failover count: 0", "Failover count: 2")
                        .replace("node0", "nodeX").replace("node1", "node0").replace("nodeX", "node1"))
            return fixture("srx-group-before.txt")
        return super().query(command)

    def check_query(self, command):
        if command.startswith("show chassis cluster "):
            return self.query(command)
        if command in ("show interfaces terse | no-more", exec_junos.SSH_CONNECTIONS):
            return self.query(command).replace("192.0.2.56", "192.0.2.57")
        return super().check_query(command)

    def resolve_addresses(self, address):
        return {address}

    def query_status(self, command):
        assert command == "request chassis cluster failover redundancy-group 1 node 1"
        self.sent.append(command)
        self.after = True
        return 0, ""


def configured_runtime(tmp_path, fake, **fields):
    runtime = make_runtime(tmp_path, fake)
    runtime.config.devices[NAME] = replace(runtime.config.devices[NAME], **fields)
    return certify(runtime, fake, NAME)


def apply(runtime, item):
    plan = execute.preview(runtime, NAME, item)
    assert plan["result"] == "ready", plan
    with pytest.raises(Rejected, match="requires the approved preview"):
        execute.apply(runtime, NAME, item)
    return execute.apply(runtime, NAME, item, expected_plan_sha256=plan["plan_sha256"])


def restore(runtime, outcome):
    reason = "Restore the configuration under test."
    preview = execute.preview_undo(runtime, outcome["change_id"], reason, issue=True)
    assert preview["result"] == "ready", preview
    return execute.undo(runtime, outcome["change_id"], reason, preview["plan_sha256"])


@pytest.mark.parametrize(("table", "key", "changes", "op", "impact"), [
    ("login-user", "sample-viewer", {"class": "read-only", "uid": 10022, "ssh-ed25519": public_key()}, "create", False),
    ("radius-server", "192.0.2.34", {"timeout": 5, "retry": 2}, "update", True),
    ("tacplus-server", "192.0.2.35", {"timeout": 5}, "update", True),
    ("snmp-v3-user-group", "sample-user", {"group": "sample-group"}, "create", False),
    ("snmp-v3-access", "sample-access", {"read-view": "sample-view"}, "create", False),
    ("snmp-v3-target", "sample-target", {"address": "192.0.2.36", "tag-list": "sample-tag",
                                        "target-parameters": "sample-parameters"}, "create", False),
    ("analyzer", "sample-analyzer", {"input": "ge-0/0/6.0", "output": "ge-0/0/7.0"}, "create", True),
    ("port-qos", "ge-0/0/6", {"shaping-rate": "100m"}, "update", False),
    ("storm-control-profile", "sample-new", {"bandwidth-percentage": 20}, "create", False),
    ("storm-control-port", "ge-0/0/6", {"profile": "sample-storm"}, "update", False),
    ("dhcp-security-group", "D20@sample-trusted", {"interface": "ge-0/0/6.0", "trusted": "yes"}, "create", True),
    ("dot1x-port", "ge-0/0/6.0", {"supplicant": "single-secure"}, "create", True),
    ("uplink-admin-state", "ge-0/0/0", {"admin-state": "disabled"}, "update", True),
    ("routing-instance", "sample-routes", {"instance-type": "virtual-router", "interface": "lo0.20"}, "create", True),
    ("ipsec-vpn", "sample-tunnel", {"establish-tunnels": "on-traffic", "df-bit": "clear"}, "update", True),
])
def test_apply_readback_and_restore(tmp_path, table, key, changes, op, impact):
    fake = Cluster() if table == "ipsec-vpn" else Switch()
    runtime = configured_runtime(tmp_path, fake, junos_managed_login_users=("sample-viewer",))
    before = set(fake.lines)
    fields = {"endpoint_impact": key.partition("@")[0]} if impact else {}
    item = request(table=table, key=key, op=op, changes=changes, **fields)
    outcome = apply(runtime, item)
    assert outcome["result"] == "confirmed", [step["step"] for step in outcome["steps"]]
    assert "REDACTED" not in repr(outcome["plan"])
    assert "check_identity_passed" in [step["step"] for step in outcome["steps"]]
    if table == "ipsec-vpn":
        vpn, retained = "set security ipsec vpn sample-tunnel ", {
            "bind-interface st0.0", "ike gateway sample-gateway", "ike ipsec-policy sample-policy",
            "ike proxy-identity local 192.0.2.0/24", "ike proxy-identity remote 198.51.100.0/24",
            "ike proxy-identity service any",
        }
        assert {vpn + leaf for leaf in retained} <= set(fake.lines)
        assert {"set interfaces st0 unit 0 family inet", "set security ike gateway sample-gateway address 203.0.113.1",
                "set security ipsec policy sample-policy proposals sample-proposal",
                "set security policies from-zone sample-zone to-zone sample-zone policy sample-permit then permit"
                } <= set(fake.lines)
    result = restore(runtime, outcome)
    assert result["result"] == "confirmed", result
    assert set(fake.lines) == before


def test_dhcp_group_update_preserves_other_vlan_forwarding_options(tmp_path):
    fake = Switch()
    existing = "set vlans D20 forwarding-options dhcp-security arp-inspection"
    fake.lines.append(existing)
    runtime = configured_runtime(tmp_path, fake)
    item = request(table="dhcp-security-group", key="D20@sample-trusted", op="create",
                   changes={"interface": "ge-0/0/6.0", "trusted": "yes"}, endpoint_impact="D20")
    outcome = apply(runtime, item)
    assert outcome["result"] == "confirmed"
    undone = restore(runtime, outcome)
    assert undone["result"] == "confirmed"
    assert existing in fake.lines
    assert "delete vlans D20 forwarding-options dhcp-security group sample-trusted" in undone["plan"]["commands"]


def test_dhcp_group_requires_consent_for_the_whole_vlan(tmp_path):
    runtime = configured_runtime(tmp_path, Switch())
    fields = dict(table="dhcp-security-group", key="D20@sample-trusted", op="create",
                  changes={"interface": "ge-0/0/6.0", "trusted": "yes"})
    assert execute.preview(runtime, NAME, request(**fields))["reason_codes"] == ["endpoint_impact_required"]
    with pytest.raises(Rejected, match="entire VLAN"):
        request(**fields, endpoint_impact="D20@sample-trusted")
    preview = execute.preview(runtime, NAME, request(**fields, endpoint_impact="D20"))
    assert preview["result"] == "ready" and preview["endpoint_impact"] == "D20"
    assert any("all clients" in check for check in preview["prechecks"])


def test_dhcp_group_undo_can_read_a_legacy_group_scope_receipt(tmp_path):
    fake = Switch()
    runtime = configured_runtime(tmp_path, fake)
    baseline = fake.snapshot()
    item = request(table="dhcp-security-group", key="D20@sample-trusted", op="create",
                   changes={"interface": "ge-0/0/6.0", "trusted": "yes"}, endpoint_impact="D20")
    outcome = apply(runtime, item)
    assert outcome["result"] == "confirmed"
    stored = runtime.store.operation(outcome["change_id"])
    stored["plan"]["endpoint_impact"] = item.key
    stored["plan"]["plan_sha256"] = engine.plan_digest(stored["plan"])
    runtime.store.save(stored)
    result = restore(runtime, outcome)
    assert result["result"] == "confirmed" and result["plan"]["endpoint_impact"] == "D20"
    assert fake.snapshot() == baseline


@pytest.mark.parametrize(("interface", "policy", "reason"), [
    ("lo0.0", None, "port_protected"),
    ("irb.20", {"management_vlans": ["D20"]}, "port_management_interface"),
    ("irb.20", {"management_vlans": ["20"]}, "port_management_interface"),
])
def test_routing_instance_refuses_loopback_zero_and_a_management_irb(tmp_path, interface, policy, reason):
    fake = Switch()
    fake.lines += ["set interfaces lo0 unit 0 family inet address 198.51.100.7/32",
                   "set interfaces irb unit 20 family inet address 198.51.100.1/24",
                   "set vlans D20 l3-interface irb.20"]
    runtime = configured_runtime(tmp_path, fake, audit_policy=policy)
    baseline = fake.snapshot()
    item = request(table="routing-instance", key="sample-routes", op="create",
                   changes={"instance-type": "virtual-router", "interface": interface}, endpoint_impact="sample-routes")
    assert execute.preview(runtime, NAME, item)["reason_codes"] == [reason]
    assert fake.snapshot() == baseline and not fake.pending()
    assert not any(line.startswith("set routing-instances ") for block in fake.applied_blocks for line in block)


def test_routing_instance_plan_refuses_an_irb_in_a_protected_vlan_by_configured_tag():
    fake = Switch()
    fake.lines += ["set interfaces irb unit 20 family inet address 198.51.100.1/24",
                   "set vlans D20 l3-interface irb.20"]
    item = request(table="routing-instance", key="sample-routes", op="create",
                   changes={"instance-type": "virtual-router", "interface": "irb.20"}, endpoint_impact="sample-routes")
    with pytest.raises(Rejected) as caught:
        engine.build_plan("junos", fake.snapshot().encode(), item, protected={"vlan": ["20"]})
    assert caught.value.reason_codes == ["port_management_interface"]


def test_routing_instance_can_remove_existing_lo0_zero_membership(tmp_path):
    fake = Switch()
    fake.lines = [row for row in fake.lines
                  if not (row.startswith(("set protocols ", "set routing-options ")) and "lo0.0" in row.split())]
    fake.lines += ["set interfaces lo0 unit 0 family inet address 198.51.100.7/32",
                   "set routing-instances sample-routes instance-type virtual-router",
                   "set routing-instances sample-routes interface lo0.0"]
    runtime = configured_runtime(tmp_path, fake)
    item = request(table="routing-instance", key="sample-routes", op="delete",
                   changes={}, endpoint_impact="sample-routes")
    outcome = apply(runtime, item)
    assert outcome["result"] == "confirmed"
    assert "set interfaces lo0 unit 0 family inet address 198.51.100.7/32" in fake.lines
    with pytest.raises(Rejected) as caught:
        execute.undo(runtime, outcome["change_id"], "Restore the historic routing instance")
    assert caught.value.reason_codes == ["port_protected"]


@pytest.mark.parametrize("bindings", [[], ["st0.0", "st0.1"]])
def test_vpn_live_prechecks_refuse_an_absent_or_ambiguous_binding(tmp_path, bindings):
    fake = Cluster()
    prefix = "set security ipsec vpn sample-tunnel bind-interface "
    fake.lines = [line for line in fake.lines if not line.startswith(prefix)] + [prefix + value for value in bindings]
    runtime = configured_runtime(tmp_path, fake, audit_policy=None)
    plan = {"table": "ipsec-vpn", "key": "sample-tunnel", "firmware": fake.firmware, "prechecks": []}
    with pytest.raises(Rejected) as caught:
        exec_junos_srx.prechecks(fake, runtime.config.devices[NAME], plan, fake.snapshot())
    assert caught.value.reason_codes == ["junos_srx_dependency"]
    assert not fake.applied_blocks


def test_vpn_model_prechecks_accept_no_protected_inventory():
    fake = Cluster()
    snapshot = junos.load(fake.snapshot(), fake.firmware)
    assert junos.srx.vpn_prechecks(snapshot, "sample-tunnel", {}, {"establish-tunnels": "on-traffic"},
                                  None, "sample-tunnel", False) == []


@pytest.mark.parametrize("hierarchy", ["", "security ipsec vpn sample-tunnel "])
def test_vpn_apply_and_undo_preserve_one_inherited_binding(tmp_path, hierarchy):
    fake = Cluster()
    path = "security ipsec vpn sample-tunnel"
    binding = f"set {path} bind-interface st0.0"
    fake.lines.remove(binding)
    inherited = f"set groups Tunnel {path} bind-interface st0.0"
    activation = f"set {hierarchy}apply-groups Tunnel"
    fake.lines += [inherited, activation]
    query = fake.query

    def effective(command):
        if command == f"show configuration {path} | display inheritance | display set | no-more":
            return binding + "\n"
        return query(command)

    fake.query = effective
    before = set(fake.lines)
    runtime = configured_runtime(tmp_path, fake)
    item = request(table="ipsec-vpn", key="sample-tunnel", changes={"df-bit": "clear"},
                   endpoint_impact="sample-tunnel")
    record = apply(runtime, item)
    assert record["result"] == "confirmed"
    assert {inherited, activation} <= set(fake.lines) and binding not in fake.lines
    assert restore(runtime, record)["result"] == "confirmed"
    assert set(fake.lines) == before


@pytest.mark.parametrize(("extra", "effective", "policy", "reason"), [
    ("", "st0.1", None, "junos_srx_readback_unreadable"),
    ("", "st0.0", {"protected_ports": ["st0.0"]}, "port_protected"),
    ("set groups Tunnel when node node0", "st0.0", None, "junos_srx_scope"),
    ("set security ipsec vpn sample-tunnel bind-interface st0.1", "st0.0", None, "junos_srx_dependency"),
    ("set security ipsec vpn sample-tunnel apply-groups-except Tunnel", "st0.0", None, "junos_srx_scope"),
])
def test_vpn_refuses_an_unsafe_or_unverified_group_binding(tmp_path, extra, effective, policy, reason):
    fake = Cluster()
    path = "security ipsec vpn sample-tunnel"
    fake.lines.remove(f"set {path} bind-interface st0.0")
    fake.lines += [f"set groups Tunnel {path} bind-interface st0.0", "set apply-groups Tunnel"]
    if extra:
        fake.lines.append(extra)
    fake.fault = lambda cmd: f"set {path} bind-interface {effective}\n" if " | display inheritance | " in cmd else None
    runtime = configured_runtime(tmp_path, fake, audit_policy=policy)
    item = request(table="ipsec-vpn", key="sample-tunnel", changes={"df-bit": "clear"},
                   endpoint_impact="sample-tunnel")
    assert execute.preview(runtime, NAME, item)["reason_codes"] == [reason]
    assert not any(line.startswith("commit ") for block in fake.applied_blocks for line in block)


def test_routing_instance_refuses_a_global_next_hop_on_the_interface(tmp_path):
    fake = Switch()
    fake.lines.append("set routing-options static route 203.0.113.0/24 next-hop 198.51.100.8")
    runtime = configured_runtime(tmp_path, fake)
    item = request(table="routing-instance", key="sample-routes", op="create",
                   changes={"instance-type": "virtual-router", "interface": "lo0.20"},
                   endpoint_impact="sample-routes")
    assert execute.preview(runtime, NAME, item)["reason_codes"] == ["junos_profile_scope"]
    assert not fake.pending()


def test_approval_is_rechecked_if_a_prerequisite_changes(tmp_path):
    fake = Switch()
    runtime = configured_runtime(tmp_path, fake)
    item = request(table="storm-control-port", key="ge-0/0/6", changes={"profile": "sample-storm"})
    planned = execute.preview(runtime, NAME, item)
    assert planned["result"] == "ready"
    fake.lines = [row.replace("all bandwidth-percentage 12", "all bandwidth-percentage 14") for row in fake.lines]
    with pytest.raises(Rejected, match="plan"):
        execute.apply(runtime, NAME, item, expected_plan_sha256=planned["plan_sha256"])
    assert not fake.pending()


def test_analyzer_refuses_protected_output_even_with_explicit_impact(tmp_path):
    fake = Switch()
    runtime = configured_runtime(tmp_path, fake, protected={"interface": ["ge-0/0/7"]})
    bad = request(table="analyzer", key="sample", op="create",
                  changes={"input": "ge-0/0/6.0", "output": "ge-0/0/7.0"}, endpoint_impact="sample")
    result = execute.preview(runtime, NAME, bad)
    assert result["reason_codes"] == ["port_protected"]
    assert fake.pending() is False


def test_aggregate_admin_state_returns_to_its_baseline(tmp_path):
    fake = Switch()
    fake.lines += ["set interfaces ae1 unit 0 family ethernet-switching interface-mode trunk",
                   "set interfaces ge-0/0/8 ether-options 802.3ad ae1"]
    before = set(fake.lines)
    runtime = configured_runtime(tmp_path, fake)
    item = request(table="uplink-admin-state", key="ae1", changes={"admin-state": "disabled"}, endpoint_impact="ae1")
    outcome = apply(runtime, item)
    assert outcome["result"] == "confirmed"
    assert restore(runtime, outcome)["result"] == "confirmed"
    assert set(fake.lines) == before


def test_uplink_forward_enable_deletes_disable_in_the_device_commands(tmp_path):
    fake = Switch()
    fake.lines += ["set interfaces ae1 unit 0 family ethernet-switching interface-mode trunk",
                   "set interfaces ge-0/0/8 ether-options 802.3ad ae1", "set interfaces ae1 disable"]
    runtime = configured_runtime(tmp_path, fake)
    item = request(table="uplink-admin-state", key="ae1", changes={"admin-state": "enabled"}, endpoint_impact="ae1")
    outcome = apply(runtime, item)
    assert outcome["result"] == "confirmed"
    writes = [line for block in fake.applied_blocks for line in block]
    assert "delete interfaces ae1 disable" in writes
    assert "set interfaces ae1 disable" not in writes
    assert "set interfaces ae1 disable" not in fake.lines
    assert restore(runtime, outcome)["result"] == "confirmed"
    assert "set interfaces ae1 disable" in fake.lines


@pytest.mark.parametrize(("detail", "code"), [
    ("ssh did not finish within 180.0 seconds", "junos_profile_read_timeout"),
    ("ssh failed with exit code 255: Connection reset", "junos_profile_readback_unreadable"),
])
def test_uplink_undo_preview_reports_transport_failure_and_can_be_reissued(tmp_path, monkeypatch, detail, code):
    fake = Switch()
    fake.lines += ["set interfaces ae1 unit 0 family ethernet-switching interface-mode trunk",
                   "set interfaces ge-0/0/8 ether-options 802.3ad ae1", "set interfaces ae1 disable"]
    runtime = configured_runtime(tmp_path, fake)
    item = request(table="uplink-admin-state", key="ae1", changes={"admin-state": "enabled"}, endpoint_impact="ae1")
    record = apply(runtime, item)
    assert record["result"] == "confirmed"
    original = runtime.store.operation(record["change_id"])

    def failed_read():
        raise AccessError(detail)

    with monkeypatch.context() as broken:
        broken.setattr(fake, "snapshot", failed_read)
        refused = execute.preview_undo(runtime, record["change_id"], "Restore the lab interface", issue=True)
    assert refused["reason_codes"] == [code]
    assert runtime.store.operation(record["change_id"]) == original
    assert restore(runtime, record)["result"] == "confirmed"
    assert "set interfaces ae1 disable" in fake.lines


def test_uplink_leaf_renders_explicit_admin_states_as_one_flag_command():
    uplink = junos.admin_access.OBJECTS[junos.admin_access.UPLINK]
    enabled, disabled = {"admin-state": "enabled"}, {"admin-state": "disabled"}
    assert uplink.edits("ae1", disabled, enabled) == ["delete interfaces ae1 disable"]
    assert uplink.edits("ae1", enabled, disabled) == ["set interfaces ae1 disable"]


def test_access_profile_refuses_legacy_switching_syntax(tmp_path):
    fake = Switch()
    fake.lines.append("set ethernet-switching-options secure-access-port vlan D20 examine-dhcp")
    runtime = configured_runtime(tmp_path, fake)
    item = request(table="port-qos", key="ge-0/0/6", changes={"shaping-rate": "100m"})
    assert execute.preview(runtime, NAME, item)["reason_codes"] == ["junos_non_els"]
    assert not fake.pending()


def test_lag_state_cannot_affect_a_protected_member(tmp_path):
    fake = Switch()
    fake.lines += ["set interfaces ae1 unit 0 family ethernet-switching interface-mode trunk",
                   "set interfaces ge-0/0/8 ether-options 802.3ad ae1"]
    runtime = configured_runtime(tmp_path, fake, protected={"interface": ["ge-0/0/8.0"]})
    item = request(table="uplink-admin-state", key="ae1", changes={"admin-state": "disabled"}, endpoint_impact="ae1")
    assert execute.preview(runtime, NAME, item)["reason_codes"] == ["port_protected"]


def test_poe_refuses_switch_without_controller(tmp_path):
    fake = Switch()
    runtime = configured_runtime(tmp_path, fake)
    item = request(table="poe-settings", key="ge-0/0/8", changes={"priority": "high"})
    assert execute.preview(runtime, NAME, item)["reason_codes"] == ["poe_not_capable"]


def test_poe_refuses_even_a_parseable_controller_report_with_a_pager(tmp_path):
    fake = Switch()
    fake.poe = True
    incomplete = fake.query("show poe interface ge-0/0/8") + "---(more 60%)---\n"
    fake.fault = lambda command: incomplete if command.startswith("show poe interface ") else None
    runtime = configured_runtime(tmp_path, fake)
    item = request(table="poe-settings", key="ge-0/0/8", changes={"priority": "high"})
    assert execute.preview(runtime, NAME, item)["reason_codes"] == ["port_usage_unreadable"]


def test_poe_settings_round_trip_on_documented_controller_output(tmp_path):
    fake = Switch()
    fake.poe = True
    fake.lines.append("set poe management static")
    baseline = set(fake.lines)
    runtime = configured_runtime(tmp_path, fake)
    item = request(table="poe-settings", key="ge-0/0/8", endpoint_impact="ge-0/0/8",
                   changes={"priority": "high", "maximum-power": 20})
    outcome = apply(runtime, item)
    assert outcome["result"] == "confirmed", [step["step"] for step in outcome["steps"]]
    assert restore(runtime, outcome)["result"] == "confirmed"
    assert set(fake.lines) == baseline


@pytest.mark.parametrize(("answer", "code"), [
    ("set forwarding-options storm-control-profiles sample all bandwidth-percentage 20", "junos_profile_readback_unreadable"),
    ("\nerror: permission denied\n", "junos_profile_readback_unreadable"),
    (AccessError("timed out"), "junos_profile_read_timeout"),
])
def test_configuration_readback_requires_complete_scope(answer, code):
    fake = Switch()

    def fault(command):
        if command.startswith("show configuration forwarding-options storm-control-profiles "):
            if isinstance(answer, Exception):
                raise answer
            return answer
        return None

    fake.fault = fault
    with pytest.raises(Rejected, match="Junos profile") as caught:
        exec_junos.observe(fake, {"table": "storm-control-profile", "key": "sample", "firmware": "26.2R1.7"})
    assert caught.value.reason_codes == [code]


def test_scoped_readback_uses_read_account_when_it_has_configuration_access():
    fake = Switch()
    command = "show configuration forwarding-options storm-control-profiles sample-storm | display set | no-more"
    statement = "set forwarding-options storm-control-profiles sample-storm all bandwidth-percentage 12\n"
    fake.check_override = {command: statement, exec_junos.G145_HOST_NAME_READ: f"set system host-name {fake.hostname}\n"}

    def forbid_write_read(command):
        raise AssertionError("configuration was read using the write account")

    fake.query = forbid_write_read
    plan = {"table": "storm-control-profile", "key": "sample-storm", "firmware": fake.firmware}
    assert exec_junos.observe(fake, plan) == {"bandwidth-percentage": "12"}
    assert command in fake.check_queries


@pytest.mark.parametrize("reply", ["error: permission denied: system\n", "set system /* ACCESS-DENIED */;\n", ""])
def test_scoped_readback_falls_back_on_read_only_class_denial(reply):
    fake = Switch()
    scoped = "show configuration system login user sample-viewer | display set | no-more"
    fake.check_override = {scoped: reply, exec_junos.G145_HOST_NAME_READ: reply}
    plan = {"table": "login-user", "key": "sample-viewer", "firmware": fake.firmware}
    assert exec_junos.observe(fake, plan) is None
    assert scoped in fake.check_queries and exec_junos.G145_HOST_NAME_READ in fake.check_queries
    assert exec_junos.QUERY_VERSION in fake.check_queries
    fake.check_override[exec_junos.QUERY_VERSION] = "Hostname: different-switch\n"
    with pytest.raises(Rejected, match="the check account does not see the device"):
        exec_junos.observe(fake, plan)


@pytest.mark.parametrize(("table", "key", "prefix"), [
    ("radius-server", "192.0.2.34", "$9$"),
    ("tacplus-server", "192.0.2.35", "$1$"),
])
def test_aaa_readback_redacts_transport_and_keeps_secrets_out_of_journal(tmp_path, monkeypatch, table, key, prefix):
    fake = Switch()
    runtime = configured_runtime(tmp_path, fake)
    scope = f"system {table} {key}"
    command = f"show configuration {scope} | display set | no-more"
    secret = prefix + "test-only" + ("$placeholder" if prefix == "$1$" else "")
    statement = f"set {scope} secret"
    fake.lines = [f'{statement} "{secret}"' if line.startswith(statement) else line for line in fake.lines]

    access = DeviceAccess.__new__(DeviceAccess)
    access.device = runtime.config.devices[NAME]
    access.credential = object()
    access.check_credential = object()
    monkeypatch.setattr(access, "_host_key", lambda _address: None)
    credentials = []

    def command_result(*args, **kwargs):
        assert args[5] == command
        credentials.append(args[3])
        answer = "\n".join(line for line in fake.lines if line.startswith(f"set {scope} ")) + "\n"
        return SimpleNamespace(rc=0, stdout=answer.encode(), stderr=f'diagnostic "{secret}"\n'.encode())

    monkeypatch.setattr(ssh, "run_command", command_result)
    assert f"{statement} <redacted>" in access.query(command)
    assert secret not in access.last_stderr and "<redacted>" in access.last_stderr
    assert f"{statement} <redacted>" in access.check_query(command)
    assert secret not in access.last_stderr and "<redacted>" in access.last_stderr
    assert credentials == [access.credential, access.check_credential]
    check_query = fake.check_query
    monkeypatch.setattr(fake, "check_query",
                        lambda received: access.check_query(command) if received == command else check_query(received))
    item = request(table=table, key=key, changes={"timeout": 5}, endpoint_impact=key)
    result = apply(runtime, item)
    assert result["result"] == "confirmed"
    assert credentials[-1] is access.check_credential
    assert secret not in repr(result)
    assert runtime.store.records()
    assert all(secret.encode() not in path.read_bytes() for path in tmp_path.rglob("*") if path.is_file())


def test_firmware_read_is_read_only_and_checks_staging_space():
    answers = {
        "show version | no-more": "Hostname: switch\nModel: ex4400\nJunos: 24.4R1\n",
        "show system storage | no-more": "Filesystem Size Used Avail Capacity Mounted on\n"
                                          "/dev/disk 2G 1G 1G 50% /\n"
                                          "/dev/disk 2G 1.5G 512M 75% /var\n"
    }
    result = junos.admin_platform.firmware_preflight(answers.__getitem__, 512 * 1024 + 1)
    assert result["staging_mount"] == "/var" and result["space_check"] == "insufficient"


@pytest.mark.parametrize(("available", "kib", "status"), [("-1.5MB", -1536, "insufficient"),
                                                        ("1536B", 1, "sufficient")])
def test_firmware_staging_mount_accepts_byte_units_and_a_negative_balance(available, kib, status):
    answers = {
        junos.admin_platform.VERSION: "Model: ex9214\nJunos: 26.2R1.7\n",
        junos.admin_platform.STORAGE: "Filesystem Size Used Avail Capacity Mounted on\n"
                                      "/dev/disk 2GB 1GB 1GB 50% /.mount\n"
                                      f"/dev/disk 1GB 1GB {available} 101% /.mount/tmp\n"
                                      "/dev/disk 2KB 512B 1536B 25% /.mount/mfs\n",
    }
    result = junos.admin_platform.firmware_preflight(answers.__getitem__, 1)
    assert result["staging_mount"] == "/.mount/tmp"
    assert result["available_kib_approximate"] == kib and result["space_check"] == status


def test_doctor_handles_a_value_error_from_running_version(tmp_path, monkeypatch):
    def unreadable(_text):
        raise ValueError

    fake = Switch()
    runtime = configured_runtime(tmp_path, fake)
    monkeypatch.setattr(registry.layer(api.Family.JUNIPER, "plan.junos"), "running_version", unreadable)
    assert readiness.doctor(runtime, NAME)["firmware_preflight"] == {"space_check": "unverified"}


@pytest.mark.parametrize(("model", "supported"), [("srx345", True), ("vsrx", True), ("ex4400", False),
                                                  ("ex9214", False), ("vjunos-switch", False)])
def test_doctor_advertises_cluster_failover_only_for_srx(tmp_path, model, supported):
    fake = Switch()
    runtime = configured_runtime(tmp_path, fake)
    fake.check_override = {junos.admin_platform.VERSION: fake.version_text().replace("Model: ex9214", f"Model: {model}")}
    assert (junos.srx.FAILOVER in readiness.doctor(runtime, NAME)["operations"]) is supported


def test_doctor_recognises_srx_when_storage_is_unreadable(tmp_path):
    fake = Switch()
    runtime = configured_runtime(tmp_path, fake)
    fake.check_override = {junos.admin_platform.VERSION: fake.version_text().replace("ex9214", "srx345"),
                           junos.admin_platform.STORAGE: "error: permission denied\n"}
    report = readiness.doctor(runtime, NAME)
    assert junos.srx.FAILOVER in report["operations"]
    assert report["firmware_preflight"] == {"space_check": "unverified"}


def test_cluster_status_parses_the_documented_manual_failover_sample():
    expected = {"cluster": "1", "group": "1", "failover_count": 0, "primary": "node0", "manual": True}
    documented = fixture("srx-group-after.txt")
    assert "Redundancy group: 1 ," in documented
    assert exec_junos_srx.cluster_status(documented, "1") == expected
    legacy = documented.replace("Redundancy group: 1 , Failover count:", "REDUNDANCY-GROUP: 1, FAILOVER COUNT:")
    assert exec_junos_srx.cluster_status(legacy, "1") == expected
    with pytest.raises(Rejected, match="redundancy-group status"):
        exec_junos_srx.cluster_status(legacy + "Redundancy Group: unknown\n", "1")


@pytest.mark.parametrize("stable", [True, False])
def test_failover_requires_a_real_stable_transition(tmp_path, stable):
    fake = Cluster()
    fake.stable = stable
    runtime = configured_runtime(tmp_path, fake, check_address="192.0.2.57")
    item = request(op="failover", table=junos.srx.FAILOVER, key="1", changes={"node": 1}, endpoint_impact="1")
    outcome = apply(runtime, item)
    assert outcome["result"] == ("confirmed" if stable else "unknown"), outcome
    assert fake.sent == ["request chassis cluster failover redundancy-group 1 node 1"]
    assert not outcome["plan"]["inverse"] and not fake.pending()


def test_failover_refuses_group_zero_without_transport(tmp_path):
    fake = Cluster()
    runtime = configured_runtime(tmp_path, fake)
    item = request(op="failover", table=junos.srx.FAILOVER, key="0", changes={"node": 1}, endpoint_impact="0")
    result = execute.preview(runtime, NAME, item)
    assert result["reason_codes"] == ["junos_srx_failover_scope"]
    assert not fake.sent and not fake.applied_blocks
