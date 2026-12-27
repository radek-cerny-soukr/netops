"""IPv4 gateways on the selected interface, before a write and after a reload or undo."""

import json
from ipaddress import IPv4Interface

import pytest

from netops_admin import access, execute
from netops_admin.errors import Rejected
from netops_core import api, registry
from test_linux_admin import DEVICE, approved, clean, device_writes, request, undo_change
from test_linux_network_rpi import EARLIER, earlier
from test_linux_network_systems import (ROUTE, VLAN, common, enrolled, files, linux_network,  # noqa: F401
                                        linux_network_files, lx_reads, netplan, network, nm, templates)  # noqa: F401

SYSTEMS = ("debian-13-netplan", "debian-13-networkd", "proxmox", "fedora-45")
DROP_INS = ("netplan", "networkd", "ifupdown2")
ADDRESS = "192.0.2.17/24"
KEY = "eth1:" + ADDRESS
VIA = "192.0.2.1"


def link(name, addresses):
    items = [IPv4Interface(text) for text in addresses]
    return {"ifname": name, "addr_info": [
        {"family": "inet", "local": str(item.ip), "prefixlen": item.network.prefixlen} for item in items]}


def plan(manager, live, owned, routes=(), *, via=None, other=False, secondary=False):
    """Plan a route creation or an acknowledged address removal with independent file and kernel data."""
    table, op, key, changes = common.ADDRESS, "delete", KEY, {}
    if via is not None:
        table, op, key, changes = common.ROUTE, "create", ROUTE, {"via": via, "interface": "eth1"}
    target = link("eth1", live)
    if secondary:
        target["addr_info"][0]["secondary"] = True
    facts = common.Facts(
        {}, (), {}, {"eth1": {"id": "uplink", "backend": "networkd", "type": "ethernet"}},
        [], [target, link("eth2", ["192.0.2.42/24"])], [],
        {"systemd-networkd": "active", "NetworkManager": "inactive"}, frozenset(), {}, [],
        extra={"management_devices": set(), "all_routes": [], "corosync": set(),
               "network_files": {"eth1": netplan.GENERATED + "uplink.network"}})
    if manager == "networkmanager":
        settings = nm.Settings(tuple(owned), tuple(routes))
        gateway = common.route_changes(changes)["via"] if changes else None
        return nm._edit(facts, settings, op, table, key, common.parse_key(table, key), gateway, "eth1")[0]
    if manager == "netplan":
        entry = {"addresses": list(owned)}
        if routes:
            entry["routes"] = [{"to": dst, "via": gw} for dst, gw in routes]
        entries = {"uplink": entry}
        if other:
            entries["eth2"] = {"addresses": ["192.0.2.42/24"], "routes": [{"to": ROUTE, "via": VIA}]}
        facts.files[common.NETPLAN_FILE] = netplan.render({"ethernets": entries})
        return netplan.plan(None, facts, table, op, key, changes, key).after
    addresses = {"eth1:" + address: {} for address in owned}
    model = {common.ADDRESS: addresses} if addresses else {}
    paths = {dst: {"interface": "eth1", "via": gw} for dst, gw in routes}
    if manager == "networkd":
        facts.extra["networkd"] = {"eth1": {"AdministrativeState": "configured",
                                            "NetworkFile": "/etc/systemd/network/20-eth1.network"}}
    else:
        hooks = [linux_network_files.ifupdown_route_hook(dst, values) for dst, values in paths.items()]
        facts.extra.update(networkd={}, ifquery={"eth1": [{"auto": True, "config": {"post-up": hooks}}]})
        if other:
            addresses["eth2:192.0.2.42/24"] = {}
            paths[ROUTE] = {"interface": "eth2", "via": VIA}
    if paths:
        model[common.ROUTE] = paths
    before = linux_network_files.render(manager, model)
    return linux_network.plan(None, facts, manager, table, op, key, changes, key,
                              lambda path: before, lambda path, name: None).after


@pytest.mark.parametrize("manager", (*DROP_INS, "networkmanager"))
@pytest.mark.parametrize(("addresses", "via", "allowed"), [
    ([ADDRESS], VIA, True),
    ([ADDRESS], "192.0.2.42", False),
    ([ADDRESS, "192.0.2.23/25"], "192.0.2.127", False),
    (["192.0.2.130/25", ADDRESS], "192.0.2.128", False),
    ([ADDRESS, "192.0.2.21/30"], "192.0.2.23", False),
    ([ADDRESS, "192.0.2.21/30"], "192.0.2.20", False),
    ([ADDRESS], "192.0.2.17", False),
    ([ADDRESS], "192.0.2.0", False),
    ([ADDRESS], "192.0.2.255", False),
    ([ADDRESS], "198.51.100.1", False),
    (["192.0.2.16/31"], "192.0.2.17", True),
    (["192.0.2.17/31"], "192.0.2.16", True),
    (["192.0.2.17/31"], "192.0.2.17", False),
    (["192.0.2.17/32"], "192.0.2.17", False),
    (["192.0.2.17/32"], "192.0.2.16", False),
    ([ADDRESS, "192.0.2.1/32"], VIA, False),
])
def test_route_gateway(manager, addresses, via, allowed):
    if allowed:
        assert plan(manager, addresses, addresses, via=via)
    else:
        with pytest.raises(Rejected) as caught:
            plan(manager, addresses, addresses, via=via)
        assert caught.value.reason_codes == ["linux_gateway_unreachable"]


@pytest.mark.parametrize("manager", DROP_INS)
def test_every_owned_route_needs_a_remaining_address(manager):
    second = "198.51.100.10/24"
    routes = [("203.0.113.0/26", "198.51.100.1"), (ROUTE, VIA)]
    with pytest.raises(Rejected) as caught:
        plan(manager, [ADDRESS, second], [ADDRESS, second], routes)
    assert caught.value.reason_codes == ["linux_address_in_use"]


@pytest.mark.parametrize("manager", DROP_INS)
def test_live_and_planned_addresses_on_the_target(manager):
    spare = "192.0.2.23/25"
    for live, owned in (([ADDRESS, spare], [ADDRESS]), ([ADDRESS], [ADDRESS, spare])):
        assert ROUTE.encode() in plan(manager, live, owned, [(ROUTE, VIA)])
    with pytest.raises(Rejected) as caught:
        plan(manager, [ADDRESS], [ADDRESS, spare], via="192.0.2.23")
    assert caught.value.reason_codes == ["linux_gateway_unreachable"]


@pytest.mark.parametrize("manager", ["netplan", "ifupdown2"])
def test_other_interface_in_the_same_file(manager):
    after = plan(manager, [ADDRESS], [ADDRESS], other=True)
    assert ROUTE.encode() in after and b"192.0.2.42/24" in after and ADDRESS.encode() not in after
    with pytest.raises(Rejected) as caught:
        plan(manager, [ADDRESS], [ADDRESS], [("203.0.113.0/26", VIA)], other=True)
    assert caught.value.reason_codes == ["linux_address_in_use"]


@pytest.mark.parametrize("manager", ["networkd", "ifupdown2"])
def test_native_primary_still_protects_secondary(manager):
    addresses = [ADDRESS, "192.0.2.23/24"]
    with pytest.raises(Rejected) as caught:
        plan(manager, addresses, addresses, [(ROUTE, VIA)])
    assert caught.value.reason_codes == ["linux_address_in_use"]
    assert ROUTE.encode() in plan(manager, addresses, addresses, [(ROUTE, VIA)], secondary=True)


@pytest.mark.parametrize("system", SYSTEMS)
def test_last_address_refused_before_write_and_spare_restored(enrolled, system):  # noqa: F811
    runtime, fake, name = uplink(enrolled, system)
    key = name + ":198.51.100.17/24"
    route = {"interface": name, "via": "198.51.100.1"}
    assert approved(runtime, request("ip-address", "create", key))["result"] == "confirmed"
    assert approved(runtime, request("static-route", "create", ROUTE, route))["result"] == "confirmed"
    before = files(fake), network(fake)
    fake.log.clear()
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, DEVICE, request("ip-address", "delete", key, endpoint_impact=key))
    assert caught.value.reason_codes == ["linux_nm_address_in_use" if name == VLAN else "linux_address_in_use"]
    assert not device_writes(fake)
    assert (files(fake), network(fake)) == before

    spare = name + ":198.51.100.23/25"
    assert approved(runtime, request("ip-address", "create", spare))["result"] == "confirmed"
    both = files(fake), network(fake)
    deleted = approved(runtime, request("ip-address", "delete", spare, endpoint_impact=spare))
    assert deleted["result"] == "confirmed"
    assert (files(fake), network(fake)) == before
    assert undo_change(runtime, deleted, spare)["result"] == "confirmed"
    assert (files(fake), network(fake)) == both
    clean(fake)


def uplink(enrolled, system):
    runtime, fake = enrolled(system)
    name = VLAN if system == "fedora-45" else "eth1"
    if name == VLAN:
        assert approved(runtime, request("vlan", "create", name))["result"] == "confirmed"
    return runtime, fake, name


def add_address(runtime, name, address):
    key = f"{name}:198.51.100.{address}"
    assert approved(runtime, request("ip-address", "create", key))["result"] == "confirmed"


def route_request(name, last):
    return request("static-route", "create", ROUTE, {"interface": name, "via": f"198.51.100.{last}"})


@pytest.mark.parametrize("last", [10, 127, 128, 1], ids=["other-interface", "broadcast", "network", "peer"])
@pytest.mark.parametrize("system", SYSTEMS)
def test_gateway_at_preview_and_apply(enrolled, system, last):  # noqa: F811
    runtime, fake, name = uplink(enrolled, system)
    add_address(runtime, name, "17/24")
    if last in (127, 128):
        add_address(runtime, name, "23/25" if last == 127 else "130/25")
    before = files(fake), network(fake)
    fake.log.clear()
    item = route_request(name, last)
    if last == 1:
        created = approved(runtime, item)
        assert created["result"] == "confirmed" and network(fake) != before[1]
        assert undo_change(runtime, created, ROUTE)["result"] == "confirmed"
    else:
        with pytest.raises(Rejected) as caught:
            execute.preview(runtime, DEVICE, item)
        assert caught.value.reason_codes == ["linux_gateway_unreachable"]
        assert not device_writes(fake)
    assert (files(fake), network(fake)) == before
    clean(fake)


def install_legacy_route(runtime, name, last):
    """Seed a route under the former connected-subnet rule. All subsequent operations use current checks."""
    def connected(facts, gateway, addresses, *, restoring):
        assert any(gateway in item.network for item in addresses)

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(registry.layer(api.Family.LINUX, "plan.common"), "require_gateway", connected)
        assert approved(runtime, route_request(name, last))["result"] == "confirmed"


@pytest.mark.parametrize("local", [True, False], ids=["other-interface", "overlap"])
@pytest.mark.parametrize("system", SYSTEMS)
def test_existing_route_can_be_removed_and_restored(enrolled, system, local):  # noqa: F811
    runtime, fake, name = uplink(enrolled, system)
    add_address(runtime, name, "17/24")
    if local:
        # The host already has 198.51.100.10 on eth2.
        install_legacy_route(runtime, name, 10)
    else:
        assert approved(runtime, route_request(name, 127))["result"] == "confirmed"
        add_address(runtime, name, "23/25")
    before = files(fake), network(fake)
    deleted = approved(runtime, request("static-route", "delete", ROUTE, endpoint_impact=ROUTE))
    assert deleted["result"] == "confirmed" and network(fake) != before[1]
    assert undo_change(runtime, deleted, ROUTE)["result"] == "confirmed"
    assert (files(fake), network(fake)) == before
    clean(fake)


@pytest.mark.parametrize("manager", (*DROP_INS, "networkmanager"))
def test_unrelated_removal_with_a_preexisting_broadcast_gateway(manager):
    addresses = [ADDRESS, "198.51.100.17/24", "198.51.100.23/25"]
    assert plan(manager, addresses, addresses, [(ROUTE, "198.51.100.127")])


@pytest.mark.parametrize("system", SYSTEMS)
def test_overlapping_prefix_does_not_block_unrelated_address_undo(enrolled, system):  # noqa: F811
    runtime, fake, name = uplink(enrolled, system)
    add_address(runtime, name, "17/24")
    assert approved(runtime, route_request(name, 127))["result"] == "confirmed"
    add_address(runtime, name, "23/25")
    before = files(fake), network(fake)
    spare = name + ":198.51.100.130/25"
    added = approved(runtime, request("ip-address", "create", spare))
    assert added["result"] == "confirmed"
    assert undo_change(runtime, added, spare)["result"] == "confirmed"
    assert (files(fake), network(fake)) == before
    clean(fake)


@pytest.mark.parametrize("manager", (*DROP_INS, "networkmanager"))
def test_only_loss_of_a_connected_network_blocks_removal(manager):
    for via in ("192.0.2.17", "192.0.2.0", "192.0.2.255"):
        with pytest.raises(Rejected) as caught:
            plan(manager, [ADDRESS], [ADDRESS], [(ROUTE, via)])
        assert caught.value.reason_codes == [
            "linux_nm_address_in_use" if manager == "networkmanager" else "linux_address_in_use"]
    assert plan(manager, [ADDRESS], [ADDRESS], [(ROUTE, "198.51.100.1")])
    addresses = [ADDRESS, "192.0.2.130/25"]
    assert plan(manager, addresses, addresses, [(ROUTE, "192.0.2.255")])


def refused_before_write(runtime, fake, item, preview, code):
    before = files(fake), network(fake)
    fake.log.clear()
    with pytest.raises(Rejected) as caught:
        execute.preview(runtime, DEVICE, item)
    assert caught.value.reason_codes == [code]
    with pytest.raises(Rejected) as caught:
        execute.apply(runtime, DEVICE, item, expected_plan_sha256=preview["plan_sha256"])
    assert caught.value.reason_codes == [code]
    assert not device_writes(fake)
    assert (files(fake), network(fake)) == before


def legacy_uplink(enrolled, system):
    runtime, fake = enrolled(system)
    if system == "fedora-45":
        # Start with a VLAN from an earlier instance so the full transaction fits the normal change budget.
        def single_address(data):
            lines = [line for line in data.splitlines() if not line.startswith("route1=")]
            return "\n".join(lines).replace("192.0.2.3/24", "198.51.100.17/24") + "\n"

        earlier(fake, "fedora", alter=single_address)
        return runtime, fake, EARLIER
    add_address(runtime, "eth1", "17/24")
    return runtime, fake, "eth1"


@pytest.mark.parametrize("system", SYSTEMS)
def test_last_address_of_legacy_gateway(enrolled, system):  # noqa: F811
    runtime, fake, name = legacy_uplink(enrolled, system)
    key = name + ":198.51.100.17/24"
    item = request("ip-address", "delete", key, endpoint_impact=key)
    preview = execute.preview(runtime, DEVICE, item)
    install_legacy_route(runtime, name, 17)
    refused_before_write(runtime, fake, item, preview,
                         "linux_nm_address_in_use" if name == EARLIER else "linux_address_in_use")
    removed = approved(runtime, request("static-route", "delete", ROUTE, endpoint_impact=ROUTE))
    assert removed["result"] == "confirmed"
    before = files(fake), network(fake)
    deleted = approved(runtime, item)
    assert deleted["result"] == "confirmed" and network(fake) != before[1]
    assert undo_change(runtime, deleted, key)["result"] == "confirmed"
    assert (files(fake), network(fake)) == before
    assert undo_change(runtime, removed, ROUTE)["result"] == "confirmed"
    clean(fake)


@pytest.mark.parametrize("other", [False, True], ids=["same-interface", "other-interface"])
@pytest.mark.parametrize("system", SYSTEMS)
def test_address_matching_owned_gateway(enrolled, system, other):  # noqa: F811
    runtime, fake, name = legacy_uplink(enrolled, system)
    target = name
    if other:
        target = "eth2"
        if name == EARLIER:
            target = "eth2.31"
            assert approved(runtime, request("vlan", "create", target))["result"] == "confirmed"
    key = target + ":198.51.100.42/25"
    item = request("ip-address", "create", key, request_id="req-recreate")
    preview = execute.preview(runtime, DEVICE, item)
    add_address(runtime, target, "42/25")
    install_legacy_route(runtime, name, 42)
    before = files(fake), network(fake)
    fake.hooks.append(("^id -un && ", lambda: fake.access_fault("check", "cut")))
    returned = approved(runtime, request("ip-address", "delete", key, endpoint_impact=key, request_id="req-check-cut"))
    assert returned["result"] == "reverted"
    assert (files(fake), network(fake)) == before
    deleted = approved(runtime, request("ip-address", "delete", key, endpoint_impact=key))
    assert deleted["result"] == "confirmed" and network(fake) != before[1]
    refused_before_write(runtime, fake, item, preview, "linux_gateway_unreachable")
    assert undo_change(runtime, deleted, key)["result"] == "confirmed"
    assert (files(fake), network(fake)) == before
    clean(fake)


@pytest.mark.parametrize("system", ["debian-13-networkd", "proxmox"])
@pytest.mark.parametrize("sample", ["empty", "conflict", "late", "local", "normal"])
def test_native_last_route_readback(enrolled, monkeypatch, system, sample):  # noqa: F811
    runtime, fake = enrolled(system)
    route = {"interface": "eth1", "via": VIA}
    created = approved(runtime, request("static-route", "create", ROUTE, route))
    assert created["result"] == "confirmed"
    before = files(fake), network(fake)
    main, tables = [], []
    local = {"type": "local", "dst": "192.0.2.10", "dev": "eth1", "table": "local", "protocol": "kernel"}

    def readback(address, port, login, credential, host_key_line, query, **options):
        reply = fake.run_command(address, port, login, credential, host_key_line, query, **options)
        if credential.login == "netops-check" and query == lx_reads.ROUTES:
            main.append(json.loads(reply.stdout))
            if sample != "normal" and not any(row["dst"] == ROUTE for row in main[-1]):
                reply.stdout = b"[]"
        if credential.login == "netops-check" and query == lx_reads.ALL_ROUTES:
            tables.append(json.loads(reply.stdout))
            if sample == "local" or (sample == "late" and len(tables) == 1):
                reply.stdout = json.dumps([local]).encode()
            elif sample != "conflict":
                reply.stdout = b"[]"
        return reply

    with monkeypatch.context() as patch:
        patch.setattr(access.ssh, "run_command", readback)
        deleted = approved(runtime, request("static-route", "delete", ROUTE, endpoint_impact=ROUTE))
    result = {"empty": "reverted", "conflict": "reverted", "late": "unknown"}.get(sample, "confirmed")
    assert deleted["result"] == result
    assert main[0] and all(row["dst"] != ROUTE for row in main[0])
    if result == "reverted":
        # Native managers retry while reconfiguration settles. Only the restored route needs no second dump.
        assert len(tables) == len(main) - 1 >= 1
        assert any(row["dst"] == ROUTE for row in main[-1])
    else:
        assert len(main) == 2 and len(tables) == (0 if sample == "normal" else 2)
    if result == "unknown":
        assert deleted["reason_codes"] == ["linux_recovery_required"]
        return
    if result == "confirmed":
        assert files(fake) == {} and network(fake) != before[1]
        assert undo_change(runtime, deleted, ROUTE)["result"] == "confirmed"
    else:
        assert deleted["reason_codes"] == ["linux_verification_failed"]
    assert (files(fake), network(fake)) == before
    clean(fake)
