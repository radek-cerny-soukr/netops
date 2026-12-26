"""NetworkManager through Admin's real preview, apply, undo, enrollment and recovery paths."""

import json

import pytest

from fake_linux import Killed, copy_tree
from fake_networkmanager import CAPTURE, FakeNetworkManager, reload_calls
from netops_admin import access, enrollment, execute, plugin_host
from netops_admin.errors import Rejected
from test_linux_admin import DEVICE, approved, clean, device_writes, make_runtime, request

lx_reads = plugin_host.lx_layer("adapter.reads")
nm = plugin_host.lx_layer("plan.linux_networkmanager")
VLAN = "eth2.30"
PATH = nm.PREFIX + VLAN + nm.SUFFIX
ADDRESS = VLAN + ":192.0.2.3/24"
ROUTE = "198.51.100.128/25"
GATEWAY = {"via": "192.0.2.1", "interface": VLAN}


@pytest.fixture(scope="module")
def enrolled(tmp_path_factory):
    """One enrollment (with its self-test) per module; each test that uses runtime gets its own copy of the enrolled
    host and of the Admin state and audit directories (the tests of the enrollment itself use fake alone)."""
    base = tmp_path_factory.mktemp("enrolled")
    with pytest.MonkeyPatch.context() as patch:
        host = FakeNetworkManager(base / "device")
        host.install(patch)
        runtime = make_runtime(base, host)
        result = enrollment.run(runtime, DEVICE, None)
    assert result["self_test"] == "reverted"
    assert result["firmware"] == "fedora 45"
    assert runtime.store.enrollment(DEVICE)["baseline"]["groups"]["wheel"] == ["operator"]
    assert not any("connection reload" in command for command in host.log)
    return base, host


@pytest.fixture
def fake(tmp_path, monkeypatch, request):
    if "runtime" in request.fixturenames:
        host = FakeNetworkManager.copy(request.getfixturevalue("enrolled")[1], tmp_path / "device")
    else:
        host = FakeNetworkManager(tmp_path / "device")
    host.install(monkeypatch)
    return host


@pytest.fixture
def runtime(tmp_path, fake, enrolled):
    base, _host = enrolled
    for name in ("state", "audit"):
        copy_tree(base / name, tmp_path / name)
    runtime = make_runtime(tmp_path, fake)
    fake.log.clear()
    fake.check_log.clear()
    return runtime


def create(runtime, table, key, changes=None):
    record = approved(runtime, request(table, "create", key, changes))
    assert record["result"] == "confirmed", record.get("reason_codes")
    assert record["plan"]["firmware_support"]["status"] == "tested"
    return record


def undo(runtime, record, impact=None):
    change_id = record["change_id"]
    preview = execute.preview_undo(runtime, change_id, "return it", issue=True, endpoint_impact=impact)
    result = execute.undo(runtime, change_id, "return it", preview["plan_sha256"], endpoint_impact=impact)
    assert result["result"] == "confirmed", result.get("reason_codes")


def refused(runtime, fake, item, code):
    fake.log.clear()
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, DEVICE, item)
    assert caught.value.reason_codes == [code]
    assert not device_writes(fake)


def test_real_terse_output_and_keyfile():
    class Capture:
        def run(self, command):
            path = {nm.DEVICE: "devices.txt", nm.CONNECTIONS: "connections.txt"}[command]
            return 0, (CAPTURE / path).read_text(), ""

    shell = Capture()
    assert nm.devices(shell)["lo"] == ("connected (externally)", "lo")
    rows = list(nm.connections(shell).values())
    assert rows[0].device == "dummy0.42" and rows[0].path.endswith("netops-dummy0.42.nmconnection")
    assert rows[3].name == r"Wired: lab\demo" and rows[3].device == ""
    data = (CAPTURE / "vlan.nmconnection").read_bytes()
    # The disposable container used a fixed synthetic UUID. Derive an Admin-owned fixture by replacing it.
    settings = nm._parse_own(data.replace(rows[0].uuid.encode(), nm._uuid("dummy0.42").encode()), "dummy0.42")
    assert settings == nm.Settings(("192.0.2.3/24", "192.0.2.4/24"),
                                  (("198.51.100.0/24", "192.0.2.1"), ("203.0.113.0/24", "192.0.2.2")))


def test_all_operations_and_exact_undo(runtime, fake):
    vlan = create(runtime, "vlan", VLAN)
    initial = fake.read(PATH)
    assert fake.path(PATH).stat().st_mode & 0o777 == 0o600
    address = create(runtime, "ip-address", ADDRESS)
    with_address = fake.read(PATH)
    route = create(runtime, "static-route", ROUTE, GATEWAY)
    assert with_address != fake.read(PATH)
    refused(runtime, fake, request("ip-address", "delete", ADDRESS, endpoint_impact=ADDRESS),
            "linux_nm_address_in_use")
    refused(runtime, fake, request("vlan", "delete", VLAN), "linux_vlan_in_use")
    refused(runtime, fake, request("static-route", "delete", ROUTE), "endpoint_impact_required")
    undo(runtime, route, ROUTE)
    assert fake.read(PATH) == with_address
    refused(runtime, fake, request("ip-address", "delete", ADDRESS), "endpoint_impact_required")
    undo(runtime, address, ADDRESS)
    assert fake.read(PATH) == initial
    undo(runtime, vlan, VLAN)
    assert fake.read(PATH) is None
    assert not fake.path("/sys/class/net/" + VLAN).exists()
    assert any("nmcli --offline connection modify" in command for command in fake.log)
    assert nm.CONNECTIONS in fake.check_log
    clean(fake)


def test_the_preview_names_the_way_back_of_networkmanager(runtime):
    preview = execute.preview(runtime, DEVICE, request("vlan", "create", VLAN))
    assert "owned NetworkManager VLAN profile" in preview["rollback_evidence"]


def test_undo_of_delete_restores_original_address_order(runtime, fake):
    create(runtime, "vlan", VLAN)
    create(runtime, "ip-address", ADDRESS)
    create(runtime, "ip-address", VLAN + ":192.0.2.4/24")
    original = fake.read(PATH)
    deleted = approved(runtime, request("ip-address", "delete", ADDRESS, endpoint_impact=ADDRESS))
    assert deleted["result"] == "confirmed"
    undo(runtime, deleted)
    assert fake.read(PATH) == original


def test_undo_of_vlan_delete_restores_keyfile_and_link(runtime, fake):
    create(runtime, "vlan", VLAN)
    original = fake.read(PATH)
    deleted = approved(runtime, request("vlan", "delete", VLAN, endpoint_impact=VLAN))
    assert deleted["result"] == "confirmed"
    assert fake.read(PATH) is None
    undo(runtime, deleted)
    assert fake.read(PATH) == original
    assert fake.path("/sys/class/net/" + VLAN).exists()


@pytest.mark.parametrize("table,key,changes", [
    ("ip-address", "eth1:192.0.2.12/24", {}),
    ("static-route", ROUTE, {"via": "192.0.2.1", "interface": "eth1"}),
    ("static-route", "192.0.2.0/24", {}),
])
def test_foreign_connection_refused(runtime, fake, table, key, changes):
    op = "delete" if table == "static-route" and not changes else "create"
    refused(runtime, fake, request(table, op, key, changes), "linux_nm_connection_foreign")


def test_inactive_foreign_vlan_uuid_parent_collides(runtime, fake):
    uid = "1f5a66db-85c6-53d7-9754-b4b0ced6dd39"
    fake.update(nm_extra_connections=f"operator-vlan:{uid}:vlan::/etc/NetworkManager/system-connections/operator.nmconnection\n",
                nm_vlan_details={uid: "operator-vlan\nb631d7c4-f629-4170-862b-af09a525fc02\n30\n"})
    refused(runtime, fake, request("vlan", "create", VLAN), "linux_object_exists")


def test_matching_filename_without_journal_is_foreign(runtime, fake):
    path = fake.path(PATH)
    path.write_text("a file outside NetOps")
    path.chmod(0o600)
    refused(runtime, fake, request("vlan", "create", VLAN), "linux_nm_connection_foreign")
    assert path.read_text() == "a file outside NetOps"


@pytest.mark.parametrize("alter", ["keyfile", "mode", "active", "undo"])
def test_profile_and_live_drift_are_refused(runtime, fake, alter):
    vlan = create(runtime, "vlan", VLAN)
    if alter == "keyfile":
        fake.path(PATH).write_bytes(fake.read(PATH) + b"\n")
        code = "linux_dropin_changed"
    elif alter == "mode":
        fake.path(PATH).chmod(0o644)
        code = "linux_nm_connection_foreign"
    elif alter == "active":
        fake.update(nm_ipv4_extra=[{"dst": "198.51.100.128/25", "dev": VLAN, "table": "100"}])
        code = "linux_object_changed"
    else:
        create(runtime, "ip-address", ADDRESS)
        with pytest.raises(Rejected):
            execute.preview_undo(runtime, vlan["change_id"], "return it")
        return
    refused(runtime, fake, request("ip-address", "create", ADDRESS), code)


@pytest.mark.parametrize("other", ["netplan", "networkd", "ifupdown"])
def test_mixed_ownership_refused(runtime, fake, other):
    if other == "netplan":
        fake.path("/etc/netplan/01-operator.yaml").touch()
    elif other == "networkd":
        fake.update(services={**fake.state["services"], "systemd-networkd": "active"})
    else:
        fake.update(ifupdown="iface eth1 inet manual")
    # with networkd beside NetworkManager the network manager cannot be told: the enrollment no longer holds
    refused(runtime, fake, request("vlan", "create", VLAN),
            "enrollment_required" if other == "networkd" else "linux_mixed_ownership")


@pytest.mark.parametrize(("item", "code"), [
    (request("vlan", "create", "eth0.9"), "linux_management_interface"),
    (request("ip-address", "create", VLAN + ":203.0.113.110/24"), "linux_management_path"),
    (request("static-route", "create", "203.0.113.0/24", GATEWAY), "linux_management_path"),
    (request("static-route", "create", "0.0.0.0/0", GATEWAY), "linux_default_route"),
])
def test_management_protections(runtime, fake, item, code):
    refused(runtime, fake, item, code)


def test_ipv6_default_route_on_the_target_vlan_is_protected(runtime, fake):
    create(runtime, "vlan", VLAN)
    fake.update(nm_ipv6_extra=[{"dst": "default", "nexthops": [{"dev": VLAN}]}])
    refused(runtime, fake, request("ip-address", "create", ADDRESS), "linux_default_route")


@pytest.mark.parametrize("field", ["nm_ipv4_extra", "nm_ipv6_extra"])
def test_every_next_hop_of_a_default_route_is_protected(runtime, fake, field):
    create(runtime, "vlan", VLAN)
    beside = request("vlan", "create", "eth2.40")
    hops = [{"gateway": "192.0.2.1", "dev": "eth1", "weight": 1}, {"gateway": "192.0.2.17", "dev": VLAN, "weight": 1}]
    fake.update(**{field: [{"dst": "default", "nexthops": hops}]})
    # the other VLAN has the same parent
    refused(runtime, fake, beside, "linux_management_interface")
    for incomplete in ({"dst": "default"}, {"dst": "default", "nexthops": [hops[0], {"gateway": "192.0.2.17"}]}):
        fake.update(**{field: [incomplete]})
        refused(runtime, fake, beside, "linux_management_unknown")
    # a route that rejects packets has no interface; next hops elsewhere do not protect this parent
    fake.update(**{field: [{"type": "unreachable", "dst": "default", "table": "100"},
                           {"dst": "default", "nexthops": hops[:1]}]})
    assert execute.preview(runtime, DEVICE, beside)["result"] == "ready"


@pytest.mark.parametrize("out", [r"eth2:connected:spare\q", "eth2:connected", ""])
def test_incomplete_nm_read_refuses(runtime, fake, out):
    fake.update(nm_devices_output=out)
    refused(runtime, fake, request("vlan", "create", VLAN), "linux_read_incomplete")


def test_invalid_offline_nmcli_keyfile_refuses_a_plan(runtime, fake, monkeypatch):
    def malformed_keyfile(address, port, login, credential, host_key_line, query, **options):
        result = fake.run_command(address, port, login, credential, host_key_line, query, **options)
        if query.startswith("LC_ALL=C nmcli --offline connection add"):
            result.stdout += b"\n[connection]\n"
        return result

    monkeypatch.setattr(access.ssh, "run_command", malformed_keyfile)
    refused(runtime, fake, request("vlan", "create", VLAN), "linux_nm_invalid")


def test_failed_reload_restores_the_config_and_active_vlan(runtime, fake):
    create(runtime, "vlan", VLAN)
    before = fake.read(PATH)
    fake.update(nm_reload_fails=True)
    record = approved(runtime, request("ip-address", "create", ADDRESS))
    assert record["result"] == "reverted" and record["reason_codes"] == ["linux_reload_failed"]
    assert fake.read(PATH) == before
    assert fake.path("/sys/class/net/" + VLAN).exists()
    clean(fake)


def test_failed_check_removes_the_created_vlan(runtime, fake):
    fake.update(nm_fail_check_when_vlan=True)
    record = approved(runtime, request("vlan", "create", VLAN))
    assert record["result"] == "reverted" and record["reason_codes"] == ["linux_verification_failed"]
    assert fake.read(PATH) is None
    assert not fake.path("/sys/class/net/" + VLAN).exists()
    clean(fake)


def test_requires_preview_and_reboot_guard_restores_absence(tmp_path, runtime, fake):
    item = request("vlan", "create", VLAN)
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, DEVICE, item)
    assert caught.value.reason_codes == ["linux_preview_required"]
    fake.kill_after = r"netops-write [0-9a-f]+ " + PATH
    with pytest.raises(Killed):
        approved(runtime, item)
    assert fake.read(PATH) is not None
    fake.reboot()
    fake.advance(runtime.config.devices[DEVICE].safeguard_seconds)
    settled, = execute.recover(make_runtime(tmp_path, fake), DEVICE)
    assert settled["result"] == "reverted", settled.get("reason_codes")
    assert fake.read(PATH) is None
    links = json.loads(fake.linux_command(lx_reads.LINKS)[1])
    assert all(link["ifname"] != VLAN for link in links)
    clean(fake)


def test_edit_of_other_connection_files_after_the_plan_is_not_reloaded(runtime, fake):
    # nmcli connection reload reads every connection file; the write step checks their digest under
    # the safeguard lock and writes nothing after an edit made since the plan
    item = request("vlan", "create", VLAN)
    preview = execute.preview(runtime, DEVICE, item)
    assert len(preview["plan"]["other_files_sha256"]) == 64
    other = nm.DIRECTORY + "/office.nmconnection"
    fake.hooks.append(("netops-write", lambda: fake.path(other).write_text("[connection]\nid=office\n")))
    record = execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])
    assert record["result"] == "rejected" and record["reason_codes"] == ["plan_changed"], record
    assert fake.read(PATH) is None
    clean(fake)


def test_a_parent_joined_to_the_management_interface_is_protected(runtime, fake):
    # family finding 5: the VLAN parent is a port of the management bridge (ip -d link names its master); the
    # protection follows master and link as in the native families
    fake.update(link_masters={"eth2": "eth0"})
    refused(runtime, fake, request("vlan", "create", VLAN), "linux_management_interface")


# --- the SELinux label of the keyfile --------------------------------------------------------------------------------

def test_the_keyfile_is_labelled_before_the_reload(runtime, fake):
    record = approved(runtime, request("vlan", "create", VLAN))
    assert record["result"] == "confirmed", record.get("reason_codes")
    label = "restorecon " + PATH
    assert reload_calls(fake) == [label, "connection reload", "connection up"]
    # the return of an address change labels the keyfile it wrote back as well
    fake.update(ignore=["192.0.2.3/24"])
    reverted = approved(runtime, request("ip-address", "create", ADDRESS))
    assert reverted["result"] == "reverted", reverted
    assert reload_calls(fake) == [label, "connection reload", "connection up"] * 3
    # a removed keyfile has no label
    (fake.root / "nm-calls").unlink()
    undo(runtime, record, VLAN)
    assert reload_calls(fake) == ["connection reload"]
    clean(fake)


def test_a_host_without_selinux_labels_nothing(runtime, fake):
    fake.path("/sys/fs/selinux/enforce").unlink()
    create(runtime, "vlan", VLAN)
    assert reload_calls(fake) == ["connection reload", "connection up"]


def test_a_failed_label_stops_neither_the_change_nor_its_return(runtime, fake):
    fake.update(restorecon_fails=True)
    create(runtime, "vlan", VLAN)
    before = fake.read(PATH)
    fake.update(ignore=["192.0.2.3/24"])
    record = approved(runtime, request("ip-address", "create", ADDRESS))
    assert record["result"] == "reverted" and record["reason_codes"] == ["linux_verification_failed"], record
    assert fake.read(PATH) == before and fake.path("/sys/class/net/" + VLAN).exists()
    assert reload_calls(fake).count("restorecon " + PATH) == 3
    clean(fake)
