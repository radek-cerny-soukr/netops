import asyncio
from dataclasses import asdict, replace
from hashlib import sha256
import json
from pathlib import Path
import time

import pytest

from fake_fortiadc_admin import FakeADC, measured
from netops_admin import execute, plugin_host
from netops_core.plugins.ft.plan import fortiadc
from netops_admin.fortinet_execution import fortiadc_ha_action as ha
from netops_admin.fortinet_execution import fortiadc_maintenance as maintenance
from netops_admin.errors import Rejected
from test_fortiadc_admin_runtime import make_runtime, request
from test_fortinet_ssh_operation import wired  # noqa: F401  (pytest fixture)

counters = plugin_host.exports("fortiadc_counter_actions", "fortiadc")
FIX = Path(__file__).with_name("fixtures") / "fortiadc_e18"
ARP_DELETE = "diagnose netlink neighbor delete"


def fixture(name):
    return (FIX / name).read_text()


class MaintenanceADC(FakeADC):
    def __init__(self):
        super().__init__()
        self.status_text = measured("get_system_status.txt").replace("FortiADC-KVM # ", "").replace(
            "Hostname:                 FortiADC-KVM", "Hostname:                 " + self.hostname)
        self.tls = {
            "tls-handshake-counters": fixture("handshake.out").replace("succeeded HANDSHAKEs: 0", "succeeded HANDSHAKEs: 5", 1),
            "tls-session-counters": fixture("session-active.out"),
        }
        self.neighbors = fixture("neighbors.out").replace("port1", "port3")
        self.arp_reads = 0
        self.arp_read_changes = {}
        self.arp_events = []
        self.writes = []
        self.keep_state = False
        self.fail_readback = False
        self.drop_protected = False
        self.tls_after = None
        self.peer = None
        self.role = None
        self.forced = False
        self.synchronized = True
        self.sync_after = True
        self.keep_roles_on_unset = False
        self.defer_roles = False
        self.serial = "FDVMELTM00000000"

    def resolve_addresses(self, address):
        return {address}

    def query(self, command):
        if command == maintenance.DISK:
            return fixture("capacity.out")
        if command == "show system interface":
            return ('config system interface\n  edit "port1"\n    set ip 192.0.2.40/24\n  next\n'
                    '  edit "port3"\n    set ip 198.51.100.40/24\n  next\nend\n')
        if command == counters.ARP_READ:
            self.arp_reads += 1
            self.neighbors = self.arp_read_changes.get(self.arp_reads, self.neighbors)
            self.arp_events.append(command)
            return self.neighbors
        for table, cli in counters.TLS.items():
            if command == f"execute {cli} show virtual-server vs-a":
                return "unparseable" if self.fail_readback and self.writes else self.tls[table]
        return super().query(command)

    def with_interactive_reader(self, spec, inspect, *, check=False):
        return inspect(self.query)

    def apply(self, steps, spec):
        self.writes.extend(steps)
        if not self.keep_state:
            if all(step.startswith(f"{ARP_DELETE} port3 ") for step in steps):
                self.arp_events.extend(steps)
                header, *rows = self.neighbors.splitlines()
                deleted = {step.split()[-1] for step in steps}
                kept = [row for row in rows if row.split()[0] not in deleted and not self.drop_protected]
                self.neighbors = "\n".join([header, *kept]) + "\n"
            elif steps == ["diagnose netlink neighbor flush port3"]:
                self.neighbors = self.neighbors.splitlines()[0] + "\n"
            elif steps == [f"execute {counters.TLS['tls-handshake-counters']} clean virtual-server vs-a"]:
                self.tls["tls-handshake-counters"] = fixture("handshake.out")
            elif steps == [f"execute {counters.TLS['tls-session-counters']} clean virtual-server vs-a"]:
                self.tls["tls-session-counters"] = self.tls_after or fixture("session.out")
            else:
                pytest.fail(f"unexpected action {steps}")
        return len(steps)

    def fortiadc_confirm_action(self, command, spec):
        self.writes.append(command)
        if self.keep_state:
            return
        if command == maintenance.REBOOT_COMMAND:
            self.status_text = self.status_text.replace("09:59:39 PST", "10:01:00 PST")
        else:
            self.forced = command == ha.SET
            if not self.defer_roles and (self.forced or not self.keep_roles_on_unset):
                self.switch_roles()
            self.synchronized = self.sync_after

    def switch_roles(self):
        self.role, self.peer.role = self.peer.role, self.role

    def fortiadc_reboot_return(self, sleep):
        return None

    def fortiadc_ha_query(self, command):
        if command == ha.STATUS:
            return f"HA failover-standby is {'set' if self.forced else 'unset'}.\n"
        if command == ha.SYSTEM:
            return self.status_text.replace("FDVMELTM00000000", self.serial)
        if self.peer is None:
            return self.query(command)
        path = FIX.parent / "fortiadc_adc_ha_state" / ("primary-not-sync.txt" if self.role == "primary" else "secondary.txt")
        pairs = {"SSSSSSSSSSSSSS01": self.serial, "SSSSSSSSSSSSSS02": self.serial,
                 "FADVMSTMXXXXXX20": self.peer.serial, "FADVMSTMXXXXXX25": self.peer.serial}
        raw = path.read_text()
        for original, mapped in pairs.items():
            raw = raw.replace(original, mapped)
        return raw.replace("Config-Sync: Not Sync", "Config-Sync: In sync") if self.synchronized else raw


def operational_request(table, key, *, op="clear", changes=None):
    return request(device="adc", table=table, op=op, key=key, changes=changes or {}, endpoint_impact=key,
                   request_id=f"e18-{table}-{key}")


def apply(runtime, req, plan):
    assert plan["result"] == "ready", plan
    return execute.apply(runtime, "adc", req, expected_plan_sha256=plan["plan_sha256"])


@pytest.fixture
def through_proxy(monkeypatch):
    pytest.importorskip("fastmcp")
    from netops import gateway
    from netops_admin import mcp_server

    async def rpc(role, message):
        assert role == "admin" and message["action"] == "call"
        result = await mcp_server.mcp.call_tool(message["name"], message["arguments"])
        return {"result": {"content": [item.model_dump(by_alias=True, exclude_none=True) for item in result.content],
                           "structuredContent": result.structured_content, "isError": result.is_error}}

    monkeypatch.setattr(gateway, "rpc", rpc)
    monkeypatch.setattr(mcp_server, "_RUNTIME_FACTORY", None)

    def call(runtime, tool, req, **extra):
        monkeypatch.setattr(mcp_server, "_CONFIGURATION", runtime.config)
        monkeypatch.setattr(mcp_server, "build_runtime", lambda *_args, **_kwargs: runtime)

        async def run():
            descriptor = next(item.to_mcp_tool() for item in await mcp_server.mcp.list_tools() if item.name == tool)
            schema = descriptor.model_dump(by_alias=True)["inputSchema"]
            proxy = gateway.RemoteTool(name=tool, parameters=schema, role="admin")
            result = await proxy.run({**asdict(req), **extra})
            return result.structured_content or json.loads(result.content[0].text)

        return asyncio.run(run())

    return call


@pytest.mark.parametrize("table,key", [("tls-handshake-counters", "vs-a"), ("tls-session-counters", "vs-a"),
                                       ("arp-flush", "port3")])
def test_runtime_clear_verifies_new_state_once(tmp_path, table, key):
    fake = MaintenanceADC()
    runtime = make_runtime(tmp_path, fake, certified=True)
    req = operational_request(table, key)
    plan = execute.preview(runtime, "adc", req)
    assert plan["inverse_commands"] == 0 and not fake.writes
    with pytest.raises(Rejected, match="requires the approved preview"):
        execute.apply(runtime, "adc", req)
    record = apply(runtime, req, plan)
    assert record["result"] == "confirmed", record.get("reason")
    assert record["readback"]["before"] != record["readback"]["after"]
    assert execute.apply(runtime, "adc", req, expected_plan_sha256=plan["plan_sha256"])["change_id"] == record["change_id"]
    assert len(fake.writes) == 1
    with pytest.raises(Rejected) as rejected:
        execute.undo_request(record, "Verify the one-shot contract")
    assert rejected.value.reason_codes == ["undo_not_applicable"]


@pytest.mark.parametrize("condition,expected", [("keep_state", "clear readback mismatch"),
                                                   ("fail_readback", "FortiADC clear dispatch or readback could not be verified")])
def test_runtime_clear_requires_observed_effect(tmp_path, condition, expected):
    fake = MaintenanceADC()
    setattr(fake, condition, True)
    runtime = make_runtime(tmp_path, fake, certified=True)
    req = operational_request("tls-session-counters", "vs-a")
    record = apply(runtime, req, execute.preview(runtime, "adc", req))
    assert record["result"] == "unknown" and record["reason"] == expected
    assert len(fake.writes) == 1


def test_runtime_clear_refuses_management_and_unavailable_dos(tmp_path):
    fake = MaintenanceADC()
    runtime = make_runtime(tmp_path, fake, certified=True)
    guarded = execute.preview(runtime, "adc", operational_request("arp-flush", "port1"))
    assert guarded["reason_codes"] == ["clear_protected_target"]
    with pytest.raises(Rejected) as rejected:
        execute.preview(runtime, "adc", operational_request("dos-counters", "vs-a"))
    assert rejected.value.reason_codes == ["action_unsupported"]
    assert not fake.writes


@pytest.mark.parametrize("tool", ["admin_preview", "admin_apply"])
def test_dos_clear_refuses_before_access_without_scope_approval(tmp_path, through_proxy, tool):
    runtime = make_runtime(tmp_path, MaintenanceADC())
    runtime.access_factory = lambda _: pytest.fail("DoS refusal contacted the device")
    req = replace(operational_request(counters.DOS, "vs-a"), endpoint_impact=None)
    reply = through_proxy(runtime, tool, req)
    assert reply["result"] == "rejected" and reply["reason_codes"] == ["action_unsupported"]


@pytest.mark.parametrize("after,result", [(2, "confirmed"), (9, "unknown")])
def test_tls_preview_accepts_live_counters_and_verifies_against_fresh_baseline(tmp_path, through_proxy, after, result):
    fake = MaintenanceADC()
    runtime = make_runtime(tmp_path, fake)
    req = operational_request("tls-session-counters", "vs-a")
    preview = through_proxy(runtime, "admin_preview", req)
    active = fixture("session-active.out")
    fake.tls[req.table] = active.replace("count: 5", "count: 8").replace("lookups: 5", "lookups: 8")
    fake.tls_after = active.replace("count: 5", f"count: {after}").replace("lookups: 5", f"lookups: {after}")
    reply = through_proxy(runtime, "admin_apply", req, expected_plan_sha256=preview["plan_sha256"])
    assert reply["result"] == result
    assert reply["readback"]["before"]["counters"]["client"][3] == 8
    assert reply["readback"]["after"]["counters"]["client"][3] == after
    assert len(fake.writes) == 1


def test_tls_cache_occupancy_drop_is_not_reset_evidence(tmp_path, through_proxy):
    fake = MaintenanceADC()
    runtime = make_runtime(tmp_path, fake)
    req = operational_request("tls-session-counters", "vs-a")
    active = fixture("session-active.out")
    fake.tls[req.table] = active + "\tCurrent SSL session cache entries: 5\n"
    fake.tls_after = active + "\tCurrent SSL session cache entries: 1\n"
    preview = through_proxy(runtime, "admin_preview", req)
    assert preview["result"] == "ready"
    reply = through_proxy(runtime, "admin_apply", req, expected_plan_sha256=preview["plan_sha256"])
    assert reply["result"] == "unknown" and reply["reason"] == "clear readback mismatch"
    assert reply["readback"]["before"] == reply["readback"]["after"]
    assert fake.writes == preview["commands"]


@pytest.mark.parametrize("table,zero_output", [("tls-session-counters", "session.out"),
                                              ("tls-handshake-counters", "handshake.out")])
@pytest.mark.parametrize("when", ["preview", "pre-write"])
def test_tls_zero_baseline_skips_write(tmp_path, through_proxy, monkeypatch, table, zero_output, when):
    fake = MaintenanceADC()
    runtime = make_runtime(tmp_path, fake)
    req = operational_request(table, "vs-a")
    zero = fixture(zero_output)
    if when == "preview":
        fake.tls[table] = zero
        reply = through_proxy(runtime, "admin_preview", req)
    else:
        preview = through_proxy(runtime, "admin_preview", req)
        assert preview["result"] == "ready"
        query = fake.query
        stats_reads = 0

        def read(command):
            nonlocal stats_reads
            if command == f"execute {counters.TLS[table]} show virtual-server vs-a":
                stats_reads += 1
                if stats_reads == 2:
                    return zero
            return query(command)

        monkeypatch.setattr(fake, "query", read)
        reply = through_proxy(runtime, "admin_apply", req, expected_plan_sha256=preview["plan_sha256"])
    assert reply["result"] == "rejected" and reply["reason_codes"] == ["clear_no_entry"]
    assert not fake.writes


@pytest.mark.parametrize("protection", ["198.51.100.11", "203.0.113.11", "00:00:5e:00:53:22"])
def test_arp_fallback_refuses_potential_protected_neighbor(tmp_path, through_proxy, protection):
    fake = MaintenanceADC()
    fake.status_text = fake.status_text.replace("7.6.7", "7.6.8").replace("0676", "0700")
    runtime = make_runtime(tmp_path, fake, protected={"arp": [protection]})
    reply = through_proxy(runtime, "admin_preview", operational_request(counters.ARP, "port3"))
    assert reply["result"] == "rejected" and reply["reason_codes"] == ["clear_protected_target"]
    assert not fake.writes


@pytest.mark.parametrize("drop_protected", [False, True])
def test_arp_deletes_only_approved_neighbor_and_checks_protected_row(tmp_path, through_proxy, drop_protected):
    fake = MaintenanceADC()
    fake.neighbors += "198.51.100.11     1          00:00:5e:00:53:22  port3\n"
    fake.drop_protected = drop_protected
    runtime = make_runtime(tmp_path, fake, protected={"arp": ["198.51.100.11"]})
    req = operational_request(counters.ARP, "port3")
    preview = through_proxy(runtime, "admin_preview", req)
    assert preview["commands"] == [f"{ARP_DELETE} port3 192.0.2.1"]
    reply = through_proxy(runtime, "admin_apply", req, expected_plan_sha256=preview["plan_sha256"])
    assert reply["result"] == ("unknown" if drop_protected else "confirmed")
    assert fake.writes == preview["commands"]


@pytest.mark.parametrize("new_mac,code", [("00:00:5e:00:53:22", "clear_protected_target"),
                                          ("00:00:5e:00:53:33", "clear_scope_unverified")])
def test_arp_guards_first_delete_against_mac_replacement(tmp_path, through_proxy, new_mac, code):
    fake = MaintenanceADC()
    runtime = make_runtime(tmp_path, fake, protected={"arp": ["00:00:5E:00:53:22"]})
    req = operational_request(counters.ARP, "port3")
    preview = through_proxy(runtime, "admin_preview", req)
    assert preview["commands"] == [f"{ARP_DELETE} port3 192.0.2.1"]
    # Apply rebuilds the plan and verifies the baseline before the read for this delete.
    fake.arp_read_changes[fake.arp_reads + 3] = fake.neighbors.replace("00:00:5e:00:53:01", new_mac)
    reply = through_proxy(runtime, "admin_apply", req, expected_plan_sha256=preview["plan_sha256"])
    assert reply["result"] == "rejected" and reply["reason_codes"] == [code]
    assert not fake.writes


@pytest.mark.parametrize("second_mac,result", [("00:00:5e:00:53:02", "confirmed"),
                                              ("00:00:5e:00:53:22", "unknown")])
def test_arp_refreshes_each_approved_neighbor(tmp_path, through_proxy, second_mac, result):
    fake = MaintenanceADC()
    header = fake.neighbors.splitlines()[0] + "\n"
    fake.neighbors += "192.0.2.2         0          00:00:5e:00:53:02  port3\n"
    runtime = make_runtime(tmp_path, fake, protected={"arp": ["00:00:5e:00:53:22"]})
    req = operational_request(counters.ARP, "port3")
    preview = through_proxy(runtime, "admin_preview", req)
    first, second = preview["commands"]
    fake.arp_read_changes[fake.arp_reads + 4] = header + f"192.0.2.2         0          {second_mac}  port3\n"
    reply = through_proxy(runtime, "admin_apply", req, expected_plan_sha256=preview["plan_sha256"])
    assert reply["result"] == result
    reads = [counters.ARP_READ]
    assert fake.arp_events[1:] == reads * 3 + [first] + reads + ([second] + reads if result == "confirmed" else [])


@pytest.mark.parametrize("drop_protected", [False, True])
def test_arp_verifies_protected_row_first_seen_just_before_delete(tmp_path, through_proxy, drop_protected):
    fake = MaintenanceADC()
    runtime = make_runtime(tmp_path, fake, protected={"arp": ["00:00:5e:00:53:22"]})
    req = operational_request(counters.ARP, "port3")
    preview = through_proxy(runtime, "admin_preview", req)
    fake.arp_read_changes[fake.arp_reads + 3] = (
        fake.neighbors + "198.51.100.11     1          00:00:5e:00:53:22  port3\n")
    fake.drop_protected = drop_protected
    reply = through_proxy(runtime, "admin_apply", req, expected_plan_sha256=preview["plan_sha256"])
    assert reply["result"] == ("unknown" if drop_protected else "confirmed")
    assert reply["readback"]["protected_before_delete"] == [["198.51.100.11", "00:00:5e:00:53:22"]]
    assert fake.writes == preview["commands"]


def maintenance_paths(tmp_path):
    backup, console = tmp_path / "backup", tmp_path / "console"
    backup.write_bytes(b"mock configuration backup\n")
    backup.chmod(0o600)
    console.write_text(json.dumps({"device": "adc", "backup_sha256": sha256(backup.read_bytes()).hexdigest(),
                                   "verified_at": int(time.time())}))
    console.chmod(0o600)
    return {"backup_file": str(backup), "console_check_file": str(console), "firmware_planning": True}


@pytest.mark.parametrize("ignored", [False, True])
def test_reboot_checks_new_boot_of_same_chassis(tmp_path, ignored):
    fake = MaintenanceADC()
    fake.keep_state = ignored
    runtime = make_runtime(tmp_path, fake, certified=True, fortiadc_maintenance=maintenance_paths(tmp_path))
    req = operational_request("reboot", "adc", op="execute")
    record = apply(runtime, req, execute.preview(runtime, "adc", req))
    assert record["result"] == ("unknown" if ignored else "confirmed"), record.get("reason")
    assert fake.writes == [maintenance.REBOOT_COMMAND]


def test_reboot_needs_evidence_and_firmware_only_previews(tmp_path, monkeypatch):
    from netops_admin import engine

    build = engine.build_clear_plan
    observed = {}

    def capture(device, snapshot_text, request, target, before, **kwargs):
        observed.update(image=dict(target.image), backup=before["backup_sha256"], time=before["console_verified_at"])
        return build(device, snapshot_text, request, target, before, **kwargs)

    monkeypatch.setattr(engine, "build_clear_plan", capture)
    fake = MaintenanceADC()
    paths = maintenance_paths(tmp_path)
    runtime = make_runtime(tmp_path, fake, certified=True, fortiadc_maintenance=paths)
    req = operational_request("firmware-upgrade", "adc", op="execute", changes={
        "target-version": "7.6.8 build0730", "image-sha256": "a" * 64, "image-size-bytes": 120000000,
        "upgrade-path-verified": "yes"})
    plan = execute.preview(runtime, "adc", req)
    assert plan["result"] == "ready" and plan["commands"] == []
    assert observed["image"]["target-version"] == req.changes["target-version"]
    assert plan["predicted"]["after"] == {**observed["image"], "execution": "manual"}
    proof = json.loads(Path(paths["console_check_file"]).read_bytes())
    assert plan["predicted"]["before"]["backup_sha256"] == observed["backup"] == proof["backup_sha256"]
    assert plan["predicted"]["before"]["console_verified_at"] == observed["time"] == proof["verified_at"]
    with pytest.raises(Rejected, match="manual operation"):
        apply(runtime, req, plan)
    Path(paths["backup_file"]).unlink()
    refusal = execute.preview(runtime, "adc", operational_request("reboot", "adc", op="execute"))
    assert refusal["reason_codes"] == ["fortiadc_backup_unverified"]
    backup_path = Path(paths["backup_file"])
    backup_path.write_bytes(b"mock configuration backup\n")
    backup_path.chmod(0o600)
    console_path = Path(paths["console_check_file"])
    receipt = json.loads(console_path.read_bytes())
    receipt["verified_at"] -= maintenance.PROOF_SECONDS + 1
    console_path.write_text(json.dumps(receipt))
    refusal = execute.preview(runtime, "adc", operational_request("reboot", "adc", op="execute"))
    assert refusal["reason_codes"] == ["fortiadc_console_unverified"]
    paths["firmware_planning"] = False
    with pytest.raises(Rejected, match="requires explicit device opt-in"):
        execute.preview(runtime, "adc", req)
    assert not fake.writes


def test_maintenance_preview_distinguishes_file_check_from_operator_attestation(tmp_path, through_proxy):
    fake = MaintenanceADC()
    runtime = make_runtime(tmp_path, fake, fortiadc_maintenance=maintenance_paths(tmp_path))
    preview = through_proxy(runtime, "admin_preview", operational_request("reboot", "adc", op="execute"))
    assert preview["result"] == "ready"
    assert "Admin read a nonempty backup file and computed its SHA-256" in preview["prechecks"]
    assert "The operator attested to independent console access and backup recoverability" in preview["prechecks"]


def pair(runtime, local, remote):
    local.peer, remote.peer = remote, local
    local.role, remote.role = "primary", "secondary"
    remote.serial = "FDVMELTM00000001"
    device = runtime.config.devices["adc"]
    runtime.config.devices["peer"] = replace(device, name="peer", address="192.0.2.41", host_key_fingerprint="SHA256:" + "B" * 43)
    runtime.access_factory = lambda enrolled: local if enrolled.name == "adc" else remote


def test_ha_failover_followed_by_separately_approved_return(tmp_path):
    local, remote = MaintenanceADC(), MaintenanceADC()
    runtime = make_runtime(tmp_path, local, certified=True)
    pair(runtime, local, remote)
    for table, role in ((ha.FAILOVER, "secondary"), (ha.RETURN, "primary")):
        req = operational_request(table, "adc", op="execute", changes={"peer": "peer", "maintenance-window": "approved"})
        record = apply(runtime, req, execute.preview(runtime, "adc", req))
        assert record["result"] == "confirmed", record.get("reason")
        assert record["readback"]["after"]["local"]["role"] == role
    assert local.writes == [ha.SET, ha.UNSET] and not remote.writes


def test_ha_refuses_unsynchronized_pair(tmp_path):
    local, remote = MaintenanceADC(), MaintenanceADC()
    runtime = make_runtime(tmp_path, local, certified=True)
    pair(runtime, local, remote)
    local.synchronized = False
    req = operational_request(ha.FAILOVER, "adc", op="execute", changes={"peer": "peer", "maintenance-window": "approved"})
    failure = execute.preview(runtime, "adc", req)
    assert failure["reason_codes"] == ["fortiadc_ha_action_unready"]
    assert not local.writes and not remote.writes


@pytest.mark.parametrize("when", ["before", "after"])
def test_ha_requires_a_positive_sync_report_from_both_roles(tmp_path, through_proxy, when):
    local, remote = MaintenanceADC(), MaintenanceADC()
    runtime = make_runtime(tmp_path, local)
    pair(runtime, local, remote)
    req = operational_request(ha.FAILOVER, "adc", op="execute",
                              changes={"peer": "peer", "maintenance-window": "approved"})
    if when == "before":
        remote.synchronized = False
    else:
        local.sync_after = False
    preview = through_proxy(runtime, "admin_preview", req)
    if when == "before":
        assert preview["result"] == "rejected" and preview["reason_codes"] == ["fortiadc_ha_action_unready"]
        assert not local.writes
    else:
        reply = through_proxy(runtime, "admin_apply", req, expected_plan_sha256=preview["plan_sha256"])
        assert reply["result"] == "unknown" and reply["readback"]["after"] is None
        assert local.role == "secondary" and local.writes == [ha.SET]
    assert not remote.writes


def test_ha_return_can_remove_standby_without_electing_a_new_primary(tmp_path, through_proxy):
    local, remote = MaintenanceADC(), MaintenanceADC()
    runtime = make_runtime(tmp_path, local)
    pair(runtime, local, remote)
    local.switch_roles()
    local.forced = local.keep_roles_on_unset = True
    req = operational_request(ha.RETURN, "adc", op="execute",
                              changes={"peer": "peer", "maintenance-window": "approved"})
    preview = through_proxy(runtime, "admin_preview", req)
    assert preview["predicted"]["after"] == {"forced_standby": False}
    reply = through_proxy(runtime, "admin_apply", req, expected_plan_sha256=preview["plan_sha256"])
    assert reply["result"] == "confirmed"
    assert reply["readback"]["after"]["local"]["role"] == "secondary"
    assert reply["readback"]["after"]["peer"]["role"] == "primary"
    assert local.writes == [ha.UNSET] and not remote.writes


def test_ha_failover_waits_for_role_convergence(tmp_path, through_proxy):
    local, remote = MaintenanceADC(), MaintenanceADC()
    runtime = make_runtime(tmp_path, local)
    pair(runtime, local, remote)
    local.defer_roles = True
    pauses = []

    def converge(seconds):
        pauses.append(seconds)
        if len(pauses) == 2:
            local.switch_roles()

    runtime.sleep = converge
    req = operational_request(ha.FAILOVER, "adc", op="execute",
                              changes={"peer": "peer", "maintenance-window": "approved"})
    preview = through_proxy(runtime, "admin_preview", req)
    reply = through_proxy(runtime, "admin_apply", req, expected_plan_sha256=preview["plan_sha256"])
    assert reply["result"] == "confirmed" and pauses == [5, 5]
    assert reply["readback"]["after"]["local"]["role"] == "secondary"


@pytest.mark.parametrize("wired", ["fortiadc"], indirect=True)
@pytest.mark.parametrize("expected", [True, False])
def test_ha_dialog_confirms_only_the_approved_prompt_on_the_pinned_pty(wired, expected):
    from netops_admin.access import AccessError

    runtime, name, _, _, path = wired
    role = path / "adc-ha-role"
    role.write_text("P")
    if not expected:
        (path / "wrong-confirmation").touch()
    handle = runtime.access_factory(runtime.config.devices[name])
    with handle.operation():
        adapter = execute._adapter("fortiadc")
        spec = adapter.prompt_spec(adapter.hostname(handle, ""))
        if expected:
            handle.fortiadc_confirm_action(ha.SET, spec)
            assert "FortiADC-KVM" in handle.query(ha.SYSTEM)
        else:
            with pytest.raises(AccessError, match="confirmation did not name"):
                handle.fortiadc_confirm_action(ha.SET, spec)
    events = [json.loads(line) for line in (path / "events").read_text().splitlines()]
    assert sum(row[0] == "ssh" for row in events) == 1
    assert sum(row[0] == "confirmation" for row in events) == int(expected)
    assert role.read_text() == ("S" if expected else "P")


@pytest.mark.parametrize("wired", ["fortiadc"], indirect=True)
def test_ha_unset_acknowledgement_on_the_same_secondary_pty(wired):
    runtime, name, _, _, path = wired
    role = path / "adc-ha-role"
    role.write_text("S")
    handle = runtime.access_factory(runtime.config.devices[name])
    with handle.operation():
        adapter = execute._adapter("fortiadc")
        spec = adapter.prompt_spec(adapter.hostname(handle, ""))
        handle.fortiadc_confirm_action(ha.UNSET, spec)
        assert handle.fortiadc_ha_query(ha.STATUS).strip() == "HA failover-standby is unset."
    events = [json.loads(line) for line in (path / "events").read_text().splitlines()]
    assert sum(row[0] == "ssh" for row in events) == 1
    assert ["standby-unset", ha.UNSET] in events
    assert not any(row[0] == "confirmation" for row in events)
    assert role.read_text() == "S"
