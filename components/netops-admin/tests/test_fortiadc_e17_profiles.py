from pathlib import Path

import pytest

import fortiadc_audit_fixture
from fortiadc_audit_fixture import EXPORT
from netops_admin import engine, execute, gate
from netops_admin.fortinet_execution import exec_fortiadc
from netops_admin import plugin_host

from netops_admin.config import FORTIADC_OPT_IN
from netops_admin.errors import Rejected
from netops_admin.profiles import load_profiles
from test_fortiadc_admin_runtime import FakeADC, Stub, make_runtime, request, steps

fortiadc_plan = plugin_host.capability("planning", "fortiadc")

FIXTURES = Path(__file__).with_name("fixtures") / "fortiadc_e17"


class Capture(Stub):
    CAPTURES = {
        "show system health-check": "health.out",
        "show load-balance pool": "pool.out",
        "show load-balance virtual-server": "vs.out",
    }

    def query(self, command):
        if command in self.CAPTURES:
            return (FIXTURES / self.CAPTURES[command]).read_text()
        return super().query(command)

    check_query = query


def plan_with_capture(table, **request_args):
    access = Capture()
    snapshot = exec_fortiadc.with_profiles(access, exec_fortiadc.snapshot(access), table)
    return engine.build_plan("fortiadc", snapshot.encode(), request(table=table, **request_args))


def test_health_object_uses_measured_cli_fields_and_updates_interval():
    table = "system health-check"
    health = fortiadc_plan.parse_listing((FIXTURES / "health.out").read_text())
    key = next(iter(health.entries(table)))
    plan = plan_with_capture(table, key=key, changes={"interval": 10})
    assert plan["predicted"]["before"]["send-string"] == "/health"
    assert plan["commands"] == ["config system health-check", f'edit "{key}"', "set interval 10", "next", "end"]
    assert plan["inverse"][2] == "set interval 6"
    assert engine.observed_state(plan, exec_fortiadc.observe(Capture(), plan)) == plan["predicted"]["before"]


@pytest.mark.parametrize("table", sorted(table for platform, table in load_profiles() if platform == "fortiadc"))
def test_the_journal_fields_are_read_for_every_table(table):
    health = "system health-check"
    access = Capture()
    text = exec_fortiadc.with_profiles(access, exec_fortiadc.snapshot(access), health)
    plan = {"table": table, "key": "host01", "firmware": fortiadc_plan.load(text, None).firmware}
    fields = plugin_host.family_layer("fortiadc", "adapter.apply_fortinet").journal_fields(True, text, plan)
    assert fields == ({"fortiadc_health_check_pools_before": ["host02"]} if table == health else {})


def test_new_pool_requires_health_object_before_it_is_bound():
    table = "load-balance pool"
    health = fortiadc_plan.parse_listing((FIXTURES / "health.out").read_text())
    check = next(iter(health.entries("system health-check")))
    plan = plan_with_capture(table, key="new-pool", op="create",
                             changes={"health-check-ctrl": "enable", "health-check-list": check})
    assert plan["commands"][2:4] == ["set health-check-ctrl enable", "set health-check-list " + check]
    assert plan["inverse"] == ["config load-balance pool", 'delete "new-pool"', "end"]
    with pytest.raises(Rejected, match="does not exist") as refused:
        plan_with_capture(table, key="new-pool", op="create",
                          changes={"health-check-ctrl": "enable", "health-check-list": "missing"})
    assert refused.value.reason_codes == ["fortiadc_health_check_missing"]


@pytest.mark.parametrize("op, key", [("create", "new-pool"), ("update", "host02")])
def test_preview_names_the_missing_health_check_of_a_pool(tmp_path, monkeypatch, op, key):
    device, capture = FakeADC(), Capture()
    for channel in ("query", "check_query"):
        original = getattr(device, channel)
        monkeypatch.setattr(device, channel, lambda command, original=original: (
            capture.query(command) if command in Capture.CAPTURES else original(command)))
    refused = execute.preview(make_runtime(tmp_path, device), "adc", request(
        table="load-balance pool", op=op, key=key,
        changes={"health-check-ctrl": "enable", "health-check-list": "missing"}))
    assert refused["result"] == "rejected" and "plan_sha256" not in refused
    assert refused["reasons"] == ["the pool health check does not exist"]
    assert refused["reason_codes"] == ["fortiadc_health_check_missing"]
    assert device.applied_blocks == []


def test_virtual_server_readback_uses_underlying_static_table():
    table = "load-balance virtual-server/rollout"
    snapshot = fortiadc_plan.parse_listing((FIXTURES / "vs.out").read_text())
    key = next(iter(snapshot.entries(table)))
    attrs = exec_fortiadc.observe(Capture(), {"table": table, "key": key})
    assert attrs["load-balance-pool"] and attrs["status"] == "disable"
    assert attrs["load-balance-method"] == "LB_METHOD_ROUND_ROBIN"


def test_another_readback_section_cannot_pass_as_health_check():
    with pytest.raises(Rejected) as refused:
        exec_fortiadc._profile_listing(lambda _: (FIXTURES / "pool.out").read_text(), "system health-check")
    assert refused.value.reason_codes == ["fortiadc_profile_unreadable"]


@pytest.mark.parametrize("table,key,changes", [
    ("load-balance real-server", "accept-rs", {"ip": "192.0.2.10"}),
    ("system health-check", "new-tcp-check", {"type": "tcp", "port": 80}),
])
@pytest.mark.parametrize("version,build", [("7.6.7", "0676"), ("7.6.8", "0711"), ("7.6.8", "0700")])
def test_create_preview_requires_a_tested_build(tmp_path, monkeypatch, table, key, changes, version, build):
    device = FakeADC()
    # Derive the session and audit identities from the same captured build.
    capture = Capture()
    device.status_text = capture.query("get system status").replace("v7.6.7,build0676", f"v{version},build{build}")
    monkeypatch.setattr(fortiadc_audit_fixture, "IDENTITY", ("FortiADC-KVM", version, build))
    for channel in ("query", "check_query"):
        original = getattr(device, channel)
        monkeypatch.setattr(device, channel, lambda command, original=original: (
            capture.query(command) if command == f"show {table}" else original(command)
        ))
    runtime = make_runtime(tmp_path, device)
    with gate.use(gate.DEFAULT):
        preview = execute.preview(runtime, "adc", request(table=table, op="create", key=key, changes=changes))
    assert not device.applied_blocks
    if build == "0700":
        assert preview["result"] == "refused" and preview["reason_codes"] == ["firmware_not_verified"]
        assert "plan_sha256" not in preview
        return
    assert preview["result"] == "ready", preview
    assert preview["op"] == "create" and len(preview["plan_sha256"]) == 64
    assert preview["firmware_support"]["device_version"] == f"{version} build{build}"
    assert preview["firmware_support"]["status"] == "tested"
    assert preview["firmware_support"]["tested_versions"] == ["7.6.7 build0676", "7.6.8 build0711"]


def test_snmp_status_readback_tolerates_rotating_ciphertext():
    table = "system snmp user"
    snapshot = exec_fortiadc.snapshot(Stub()) + (
        'config system snmp user\nedit "monitor"\nset security-level authpriv\nset status enable\n'
        'set auth-pwd ENC fixture-a\nset priv-pwd ENC fixture-b\nnext\nend\n')
    plan = engine.build_plan("fortiadc", snapshot.encode(), request(table=table, key="monitor",
                                                                   changes={"status": "disable"}))
    observed = snapshot.replace("set status enable\nset auth-pwd", "set status disable\nset auth-pwd")
    observed = observed.replace("ENC fixture-a", "ENC fixture-c").replace("ENC fixture-b", "ENC fixture-d")
    assert engine.verify(plan, observed.encode())["result"] == "match"


@pytest.mark.parametrize("table", ["log setting global_remote", "router static"])
def test_numbered_objects_use_numeric_cli_keys(table):
    profile = engine.find_profile("fortiadc", table, "7.6.7 build0676")
    assert fortiadc_plan.render_create(profile, "617", {})[1] == "edit 617"
    assert fortiadc_plan.render_update(profile, "617", {}, [])[1] == "edit 617"
    assert fortiadc_plan.render_delete(profile, "617")[1] == "delete 617"


@pytest.mark.parametrize("table", ["log setting global_remote", "router static"])
@pytest.mark.parametrize("key", ["0", "01", "1234567890", "object", "1 next"])
def test_numbered_profiles_refuse_invalid_cli_keys(table, key):
    snapshot = exec_fortiadc.snapshot(Stub()) + f"config {table}\nend\n"
    changes = ({"server": "192.0.2.10"} if table == "log setting global_remote"
               else {"destination": "192.0.2.145/32", "gateway": "192.0.2.1"})
    with pytest.raises(Rejected, match=f"^key {key!r} does not match "):
        engine.build_plan("fortiadc", snapshot.encode(), request(table=table, op="create", key=key, changes=changes))


@pytest.mark.parametrize("destination", ["192.0.2.145/32", "192.0.2.145 255.255.255.255"])
def test_static_route_uses_fortiadc_prefix_syntax(destination):
    snapshot = exec_fortiadc.snapshot(Stub()) + "config router static\nend\n"
    plan = engine.build_plan("fortiadc", snapshot.encode(), request(table="router static", op="create", key="617",
                             changes={"destination": destination, "gateway": "192.0.2.1"}, endpoint_impact="617"))
    assert plan["predicted"]["after"]["destination"] == "192.0.2.145/32"
    assert "set destination 192.0.2.145/32" in plan["commands"]


@pytest.mark.parametrize(("table", "op", "key", "changes"), [
    ("system health-check", "update", "check", {"interval": 10}),
    ("load-balance pool", "update", "pool", {"health-check-list": "check"}),
    ("load-balance virtual-server/rollout", "update", "vs", {"load-balance-pool": "pool"}),
    ("system interface", "update", "port4", {"status": "down"}),
    ("system dns", "update", "dns", {"secondary": "192.0.2.53"}),
    ("system time ntp", "update", "ntp", {"ntpserver": "ntp.example.com"}),
    ("log setting global_remote", "update", "1", {"port": 5514}),
    ("router static", "create", "12", {"destination": "198.51.100.0/24", "gateway": "192.0.2.1"}),
    ("system snmp user", "update", "monitor", {"status": "disable"}),
])
def test_apply_without_approved_hash_stops_before_reading_the_profile(tmp_path, table, op, key, changes):
    device = FakeADC()
    runtime = make_runtime(tmp_path, device, opt_in=(table,) if table in FORTIADC_OPT_IN else ())
    change = request(table=table, op=op, key=key, changes=changes)
    before = len(device.queries)
    with pytest.raises(Rejected) as refused:
        execute.apply(runtime, "adc", change)
    assert refused.value.reason_codes == ["plan_changed"]
    assert len(device.queries) == before
    assert device.applied_blocks == []


class ManagementCapture(FakeADC):
    # Derived writable sections embedded in the measured full export. Use the same state on both accounts.
    FOLLOWING = {
        "system dns": "system time manual",
        "system time ntp": "system certificate ca",
        "log setting global_remote": "system replacemsg admin",
        "system interface": "system dns",
        "system snmp user": "system fortiguard",
    }

    def __init__(self, table, body, old, new, forward, reverse):
        super().__init__()
        self.table = table
        self.original = f"config {table}\n{body}end\n"
        self.current = self.original
        self.old, self.new = old, new
        self.forward, self.reverse = forward, reverse

    def query(self, command):
        if command == f"show {self.table}":
            self.queries.append(command)
            return self.current
        return super().query(command)

    def check_query(self, command):
        if command == f"show {self.table}":
            self.check_queries.append(command)
            return self.current
        return super().check_query(command)

    def resolve_addresses(self, address):
        return [address]

    def audit_export(self):
        text = super().audit_export()
        head, start, tail = text.partition(f"config {self.table}\n")
        _, end, rest = tail.partition(f"config {self.FOLLOWING[self.table]}\n")
        assert start and end
        return head + self.current + end + rest

    def apply(self, commands, spec):
        self.applied_blocks.append(list(commands))
        if self.current == self.original:
            assert commands == self.forward
            assert self.current.count(self.old) == 1
            self.current = self.current.replace(self.old, self.new)
        else:
            assert commands == self.reverse
            self.current = self.current.replace(self.new, self.old)


@pytest.mark.parametrize("attribute", ["alias", "description"])
def test_kvm_interface_label_is_outside_the_live_profile(tmp_path, attribute):
    table = "system interface"
    _, marker, tail = EXPORT.read_text().partition(f"config {table}\n")
    listing, following, _ = tail.partition("config system dns\n")
    assert marker and following and listing.endswith("end\n")
    device = ManagementCapture(table, listing.removesuffix("end\n"), None, None, [], [])
    runtime = make_runtime(tmp_path, device, opt_in=(table,), protected={table: ["port1"]})
    change = request(table=table, key="port2", changes={attribute: "test-label"}, endpoint_impact="port2")
    refused = execute.preview(runtime, "adc", change)
    assert refused["result"] == "rejected" and attribute in " ".join(refused["reasons"])
    assert not device.applied_blocks


@pytest.mark.parametrize(("table", "key", "attribute", "before", "after", "body", "context"), [
    ("system dns", "dns", "secondary", "203.0.113.254", "192.0.2.53",
     "    set primary 192.0.2.1\n    set secondary 203.0.113.254\n", []),
    ("system time ntp", "ntp", "ntpserver", "time.example.com", "time2.example.com",
     "    set ntpsync enable\nconfig ntp-server\nedit 1\n    set server time.example.com\nnext\nend\n",
     ["config ntp-server", "edit 1"]),
    ("log setting global_remote", "1", "port", "514", "5514",
     "edit 1\n    set server 192.0.2.10\n    set port 514\n    set status enable\nnext\n", ["edit 1"]),
    ("system interface", "port2", "allowaccess", "ping", "https ping",
     "edit port1\n    set ip 192.0.2.40/24\n    set allowaccess https ping ssh snmp\n    set status up\nnext\n"
     "edit port2\n    set ip 198.51.100.1/24\n    set allowaccess ping\n    set status up\nnext\n", ['edit "port2"']),
    ("system snmp user", "monitor", "status", "enable", "disable",
     "edit monitor\n    set status enable\n    set security-level authpriv\n"
     "    set auth-pwd ENC fixture-a\n    set priv-pwd ENC fixture-b\nnext\n", ['edit "monitor"']),
])
def test_management_profile_preview_apply_readback_and_undo(tmp_path, table, key, attribute, before, after, body, context):
    ntp = attribute == "ntpserver"
    setting = "server" if ntp else attribute
    old, new = f"set {setting} {before}\n", f"set {setting} {after}\n"
    suffix = ["next", "end", "end"] if ntp else ["next", "end"] if context else ["end"]
    prefix = [f"config {table}", *context]
    forward = [*prefix, f'set {setting} "{after}"' if ntp else new.strip(), *suffix]
    reverse = [*prefix, f'set {setting} "{before}"' if ntp else old.strip(), *suffix]
    device = ManagementCapture(table, body, old, new, forward, reverse)
    runtime = make_runtime(tmp_path, device, opt_in=(table,) if table in FORTIADC_OPT_IN else (),
                           protected={"system interface": ["port1"]})
    change = request(table=table, key=key, changes={attribute: after},
                     endpoint_impact=key if table == "system interface" else None)
    preview = execute.preview(runtime, "adc", change)
    assert preview["result"] == "ready" and preview["commands"] == forward, preview
    assert device.applied_blocks == []
    applied = execute.apply(runtime, "adc", change, expected_plan_sha256=preview["plan_sha256"])
    assert applied["result"] == "confirmed", steps(applied)
    assert new in device.current and device.check_queries[-1] == f"show {table}"
    assert "check_identity_passed" in steps(applied)

    reason = "restore the original setting"
    return_preview = execute.preview_undo(runtime, applied["change_id"], reason, issue=True)
    assert return_preview["result"] == "ready" and return_preview["commands"] == reverse, return_preview
    undone = execute.undo(runtime, applied["change_id"], reason, expected_plan_sha256=return_preview["plan_sha256"])
    assert undone["result"] == "confirmed", steps(undone)
    assert "check_identity_passed" in steps(undone)
    assert device.check_queries[-1] == f"show {table}" and device.current == device.original
    assert device.applied_blocks == [forward, reverse]
