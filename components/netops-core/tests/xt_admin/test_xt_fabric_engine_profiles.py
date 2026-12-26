"""Fabric Engine (VOSS) profile plans with the Admin ACLI replay transport."""

from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
import runpy

ADMIN_TESTS = Path(__file__).resolve().parents[3] / "netops-admin/tests"


def cases(f):
    rows = f["ROWS"]
    vlan = rows["vlan"]
    port = rows["port"]
    mlt = rows["mlt-create"] + rows["mlt-interface"]
    yield "vlan", "3993", "create", {"name": "Example"}, []
    yield "mlt", "63", "create", {"enabled": "yes"}, []
    yield "vrf", "example", "create", {"id": "63"}, []
    yield "ip-interface", "3993", "create", {"address": "198.51.100.1/24", "mac-offset": "1"}, vlan
    yield "vlan-i-sid", "3993", "create", {"i-sid": "399333"}, vlan
    yield "ntp-server", "192.0.2.10", "create", {"enabled": "yes"}, []
    yield "static-route", "203.0.113.0/24", "create", {"next-hop": "198.51.100.2", "weight": "23"}, []
    yield "syslog-host", "5", "create", {"address": "192.0.2.12"}, []
    yield "vlan-membership", "3993:1/3", "create", {"member": "yes"}, vlan + port
    yield "mlt-member", "63:1/3", "create", {"member": "yes"}, mlt + port
    yield "interface", "1/3", "update", {"description": "G4 example"}, port
    yield "lacp", "1/3", "update", {"enabled": "yes", "key": "63"}, port
    ospf = vlan + rows["vlan-binding"] + rows["ip-interface"][:-1] + ["ip ospf network p2p", "exit", "router ospf enable"]
    yield "ospf-interface", "3993", "update", {"enabled": "yes"}, ospf
    yield "bgp-neighbor", "198.51.100.2", "create", {"enabled": "yes", "remote-as": "64513"}, ["router bgp 64512 enable"]
    yield "system-name", "global", "update", {"name": "example-name"}, ['prompt "existing-name"']
    yield "local-account", "example-observer", "create", {"role": "ro"}, []
    yield "snmp-host", "192.0.2.13", "create", {"security-name": "exampleusm"}, []
    yield "snmpv3-user", "exampleusm", "create", {"security-level": "authPriv"}, []
    oob = ["mgmt oob", "ip address 192.0.2.1/24", "enable", "exit"]
    isis = ["router isis", "exit", "router isis enable"] + oob
    yield "isis", "global", "update", {"configured": "no"}, isis
    yield "spbm", "global", "update", {"lsdb-trap": "yes"}, isis
    fabric = vlan + rows["vlan-binding"] + rows["ip-interface"] + ["router isis", "system-id 02ff.0000.0010", "spbm 1"]
    yield "virtual-ist", "global", "create", f["VIST_VALUES"], fabric + isis[1:]
    paired = ["spbm 1 smlt-virtual-bmac 00:00:5e:00:53:11", "spbm 1 smlt-peer-system-id 02ff.0000.0020",
              "exit", "router isis enable", "virtual-ist peer-ip 198.51.100.2 vlan 3993"]
    yield "smlt", "63", "update", {"configured": "yes"}, fabric + paired + mlt + oob


def replies(f, table):
    from netops_core.plugins.xt.plan import fabric_engine_accounts as accounts, fabric_engine_fabric as fabric
    from netops_admin import plugin_host
    from netops_core.plugins.xt.plan import fabric_engine_services as services

    l2 = plugin_host.xt_layer("plan.fabric_engine_l2")
    l3 = plugin_host.xt_layer("plan.fabric_engine_l3")

    output, without = f["fixture_output"], f["without_row"]
    hosts = output("snmp-host.txt")
    target = next(row.split()[0] for row in hosts.splitlines() if b"192.0.2.13:162" in row)
    users = output("snmp-users.txt")
    if table == "snmpv3-user":
        users = without(users, b"exampleusm").replace(b"2 out of 2", b"1 out of 1")
    spbm = output("spbm-instance.txt")
    if table == "spbm":
        spbm = spbm.replace(b"a.00.01  enable", b"a.00.01  disable")
    return {
        l2.port_query("1/3"): f["port_result"]().stdout,
        l3.BGP_QUERY: without(output("bgp-summary.txt"), b"198.51.100.2").replace(b"neighbors: 1", b"neighbors: 0"),
        services.SYSNAME_QUERY: output("system-name.txt").replace(b"example-name", b"existing-name"),
        services.SNMP_HOST_QUERY: without(hosts, target),
        accounts.SNMP_USER_QUERY: users,
        "show boot config flags": f["AccountTransport"](b"").flags,
        "show cli username example-observer": b"Username does not exit\n",
        fabric.ISIS_ADJACENCY_QUERY: output("isis-adjacencies.txt"),
        fabric.SPBM_QUERY: spbm,
        fabric.VIST_QUERY: output("vist-up.txt" if table == "smlt" else "vist-absent.txt"),
        fabric.smlt_query("63"): output("smlt-standalone.txt"),
        "show mgmt interface oob": (
            b"Mgmt Interface Information\nINST DESCR TYPE ADMIN VLAN ISID PORT VRF PHYSICAL\n"
            b"1 Mgmt-oob1 OOB enable - - oob - 00:00:5e:00:53:02\n"
            b"1 out of 1 Total Num of mgmt interfaces displayed\n"),
    }


def plans():
    from netops_admin import engine, enrollment, profiles, plugin_host
    import pytest
    from netops_admin.errors import Rejected
    from netops_admin.request import parse_request

    admin = plugin_host.xt_layer("plan.fabric_engine_admin")
    save = plugin_host.xt_layer("adapter.fabric_engine_save")

    f = runpy.run_path(str(ADMIN_TESTS / "test_fabric_engine_profiles.py"))
    replay = runpy.run_path(str(Path(__file__).with_name("test_xt_profile_fingerprints.py")))
    device, wire = replay["fabric_replay"]()
    requests = list(cases(f))
    isolated = f["FABRIC_PROTECTION"].isolated | {(t, k) for t, k, *_ in requests} | {("ospf-area", "0.0.0.0")}
    device = replace(device, fabric_engine_isolated=tuple(sorted(isolated)))
    with wire.fabric_engine_shell() as writer, wire.fabric_engine_shell(check=True) as checker:
        proof = enrollment.fabric_engine_evidence(None, device, writer, checker, enrolled=False)
        result = {"startup-config": save.preview(save.snapshot(writer), target=proof.binding)}
        for table, key, op, changes, rows in requests:
            wire.profile_reads = replies(f, table)
            wire.running = wire.startup = "\n".join(["config terminal", *rows, "end", ""]).encode()
            configs = save.snapshot(writer)
            request = parse_request(json.dumps(dict(table=table, key=key, op=op, changes=changes,
                                                    reason="Profile replay", user_request="Preview the isolated edit",
                                                    request_id="profile-example", endpoint_impact=key)).encode())
            profile = profiles.find_profile(device.platform, table, device.firmware)
            assert op in profile.ops
            domain = profiles.fabric_engine_domain(table)
            args = device, request, proof, configs, writer, checker
            if table in admin.fabric.PAIR_PROFILES:
                plan = admin.admin_plan(*args, paired=True, system_id=admin.fabric.local_system_id(configs.running))
                result[table] = plan.plan_sha256
            elif op in domain.ADMIN_LIVE_OPERATIONS.get(table, ()):
                result[table] = engine.fabric_engine_plan(*args).plan_sha256
            else:
                # Catalog-only tables have a domain renderer but no live Admin operation.
                with pytest.raises(Rejected) as refused:
                    engine.fabric_engine_plan(*args)
                assert refused.value.reason_codes == ["fabric_engine_profile_unverified"]
                reads = admin._reads(checker, table, key)
                if table == "snmp-host":
                    reads["principal"] = checker.run(admin.accounts.SNMP_USER_QUERY)
                plan = domain.plan(configs.running, table, key, op, changes,
                                   protection=admin._protection(device, configs.running, writer, checker),
                                   endpoint_impact=True, **reads)
                result[table] = asdict(plan)
    assert len(result) == 23
    assert result.keys() == {table for platform, table in profiles.load_profiles() if platform == "fabric_engine"}
    return hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()


def test_fabric_engine_plans_and_location():
    from netops_admin import profiles

    # The plans bind the enrollment and so the bytes of the profiles: 1.0.28 changes the text rollback_evidence of smlt
    # and virtual-ist. With the earlier two files the value is still 73e21dc72f9aadbcf3e63ac508e781a100faa22afb4c512001c01ab2f773b506.
    assert plans() == "a1befb096b21ec6bd3f7fc825927a72bad0201e63a3dc5396ef62eaeb1ea4ef5"
    assert not list(Path(profiles.__file__).with_name("profiles").glob("fabric-engine-*.json"))
    targets = Path(__file__).resolve().parents[2] / "src/netops_core/plugins/xt/plan/profiles"
    sources = {path for name, _, _, path in profiles.profile_sources() if name.startswith("fabric-engine-")}
    assert len(sources) == 23 and sources == set(targets.glob("fabric-engine-*.json"))
