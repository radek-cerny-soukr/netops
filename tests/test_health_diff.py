"""Run the shipping health parsers over the Helper captures, then exercise the standalone CLI."""

from collections import Counter
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/health_diff.py"
FIXTURES = ROOT / "components/netops-helper/tests/fixtures"
REAL = FIXTURES / "real"
for directory in ("src", "components/netops-core/src", "components/netops-helper/src",
                  "components/netops-admin/src", "components/netops-auditor/src"):
    sys.path.insert(0, str(ROOT / directory))
sys.path.insert(0, str(ROOT))

from scripts import health_diff as diff  # noqa: E402
from netops_core.plugins.xt.identity import fabric_engine  # noqa: E402
from netops_helper import derived_visibility, normalization, plugin_host, triage_health as health  # noqa: E402


def clock():
    return datetime(2026, 12, 26, 10, 0, tzinfo=timezone.utc)


def reader(texts):
    def read(query, parameters=None):
        text = texts[query]
        if text is None:
            return {"ok": False, "reason": "truncated"}
        return {"query": query, "ok": True, "text": text, "total_bytes": len(text.encode()),
                "content_sha256": hashlib.sha256(text.encode()).hexdigest()}
    return read


def edit_captures(texts, edits):
    for query, replacements in (edits or {}).items():
        for old, new in replacements:
            if old not in texts[query]:
                raise AssertionError(f"Stale {query} fixture")
            texts[query] = texts[query].replace(old, new, 1)


def target(result):
    # The engine adds the enrolled alias outside the platform parser.
    return {"target": "device-a", **result}


def forti(*, down=False, replacement=False, ntp_loss=False, cut=None, strict=False, vdom=None, edits=None, expired=None,
          cluster=False, base=None, overrides=None):
    native = base is not None
    base = base or REAL / "fortinet/fortigate60f_7.6.9_build3752_triage"
    fields = {"conserve_state": "hardware_sysinfo_conserve", "performance": "system_performance_status",
              "session_stats": "sys_session_stat", "ha_status": "system_ha_status", "ntp_status": "sys_ntp_status",
              "autoupdate_versions": "autoupdate_versions", "physical_interfaces": "system_interface_physical"}
    texts = {q: (base / f"triage_health__{suffix}.txt").read_text() for q, suffix in fields.items()}
    texts["system_status"] = (base / "system_status.txt").read_text()
    if vdom:
        texts["system_status"] = texts["system_status"].replace(
            "Virtual domain configuration: disable", "Virtual domain configuration: multiple"
        ).replace("Current virtual domain: root", "Current virtual domain: " + vdom)
    sdwan = (REAL / "fortinet/fortigate80f_8.0.3_build0253_triage/triage_health__sys_sdwan_health_check.txt")
    if native:
        sdwan = base / sdwan.name
        checksum = base / "triage_health__sys_ha_checksum_cluster.txt"
        if checksum.exists():
            texts["ha_checksum"] = checksum.read_text()
    text = sdwan.read_text()
    if down:
        text = text.replace("state(alive)", "state(dead)", 1)
    if replacement:
        text = text.replace("1 wan1", "4 wan2")
    texts["sdwan_health"] = text
    if expired:
        prefix, package = texts["autoupdate_versions"].split(expired + "\n", 1)
        texts["autoupdate_versions"] = prefix + expired + "\n" + package.replace("Nov 23 2027", "Nov 23 2021", 1)
    if cluster:
        texts["ha_status"] = texts["ha_status"].replace("Standalone", "HA A-P")
        digest = " ".join(["00"] * 16)
        texts["ha_checksum"] = "".join(
            f"=== {name} ===\nchecksum\nglobal: {digest}\nall: {digest}\n" for name in ("unit-a", "unit-b", "unit-c"))
    if ntp_loss:
        texts["ntp_status"] = texts["ntp_status"].replace("synchronized: yes", "synchronized: no")
    if cut:
        texts[cut] = None

    texts.update(overrides or {})
    edit_captures(texts, edits)

    def read(query):
        answer = reader(texts)(query)
        if vdom:
            answer["vdom"] = vdom
            if query == "physical_interfaces":
                answer["interface_vdoms"] = {p["name"]: vdom for p in health.physical_interfaces(texts[query])}
        return answer

    result = target(health.run(read, clock))
    if not strict:
        return result
    with derived_visibility.collecting() as sources:
        derived_visibility.known((result["target"],))
        for query, text in texts.items():
            derived_visibility.record("fortinet", query, text)
        projected, coverage = derived_visibility.project(result, sources)
        return {**projected, **derived_visibility.strict_fields(coverage)}


def switch(*, broken=False, enabled=False, cut=None, supply=None, pair=False, topology=False, edits=None):
    module = plugin_host.xt_layer("read.triage_health_exos")
    texts = {q: (REAL / f"exos/switch-health/x440-{q}.out").read_text() for q in module.EXOS_HEALTH_QUERIES}
    if pair:
        texts["fans"] += texts["fans"].replace("Slot-1", "Slot-2")
        texts["power"] = texts["power"].replace("Empty", "Powered On")
    if topology:
        texts["stacking"] = ("Stack Topology\nActive Topology is a Ring\nNode MAC Address\n----\n"
                             "*00:00:5e:00:53:01 1 Active Master CA-\n* - Indicates local node")
        texts["mlag_peer"] = (REAL / "exos/switch-health/vm-mlag_peer.out").read_text()
    edit_captures(texts, edits)
    if broken:
        texts["fans"] = texts["fans"].replace("Operational", "Failed", 1)
    if supply:
        texts["power"] = texts["power"].replace("Powered On", supply)
    if enabled:
        texts["ntp"] = texts["ntp"].replace("Disabled", "Enabled", 1)
    if cut:
        texts[cut] = None
    return target(module.run_exos(reader(texts), clock, normalization=normalization))


def fabric(*, broken=False, cut=False, heat=None, edits=None, node="triage_9.3.3.0/hw_4220", overrides=None):
    # Reuse the hardware table and the fault injection of test_fabric_engine_triage_health.
    module = plugin_host.xt_layer("read.triage_health_fabric_engine")
    reads = plugin_host.xt_layer("read.fabric_engine_reads")
    table = json.loads((FIXTURES / "fabric_engine" / node / "index.json").read_text())
    texts = {q: entry["text"] for q, entry in table.items() if "text" in entry}
    texts.setdefault("poe_main", texts["poe_port"])
    texts.update(overrides or {})
    edit_captures(texts, edits)
    identity = fabric_engine.identity(table["version"]["text"], table["software"]["text"])

    def read(query):
        if query == "account":
            return {"ok": True}
        if query == "log_messages" and query not in texts:
            text = "1 2026-12-05T10:00:00.000Z CP1 GlobalRouter ISIS INFO Adjacency with core-sw2 on 1/3 is UP"
        else:
            text = texts[query]
        if query == "sys_info_fan" and broken:
            text = text.replace("OK  ", "FAIL", 1)
        if query == "temperature" and heat == "warning":
            text = text.replace("0            39         64", "0            64         64", 1)
        if query == "temperature" and heat == "alarm":
            text = text.replace("2            39        N/A         68", "2            68        N/A         68", 1)
        state = reads.read_state(SimpleNamespace(rc=0, complete=True, refusal=None), query, text, {})
        if query == "sys_info_fan" and cut:
            state = "incomplete"
        rows, unknown, _, status = reads.analyze(query, text, state, {}, {}, normalize_mac=normalization.normalize_mac)
        answer = dict(ok=True, text=text, read_state=state, rows=rows, unknown=unknown, status=status)
        if query == "version":
            answer.update(identity=dict(hostname=None, model=identity.model, serial_number=None,
                                        os_version=identity.version, build=identity.build, uptime=None),
                          firmware_support={"firmware_support": identity.firmware_support()})
        return answer

    return target(module.run(read, clock, normalization=normalization))


def cisco(profile, *, healthy=False, ha=False, edits=None):
    if profile == "cisco_nxos":
        texts = {q: (REAL / f"cisco_nxos/nxos_health_9.3.12/{q}.txt").read_text()
                 for q in health.NXOS_HEALTH_QUERIES}
        if healthy:
            for q in ("environment", "ntp_associations"):
                texts[q] = (FIXTURES / f"docs/cisco_nxos/nxos-health/{q}.txt").read_text()
            texts["ntp_associations"] = texts["ntp_associations"].replace("0   0.00000", "377   0.00000")
        edit_captures(texts, edits)
        return target(health.run_nxos(reader(texts), clock))
    if profile == "cisco_ios":
        texts = {q: (REAL / f"cisco_ios/router-health/iosv-ro-{q}.out").read_text()
                 for q in health.IOS_HEALTH_QUERIES}
    else:
        texts = {q: (REAL / f"cisco_xe/iolxe_17.18.2_xe_health/iol-xe-router-ro-{q}.out").read_text()
                 for q in health.XE_HEALTH_QUERIES}
    if profile == "cisco_xe" or healthy:
        for q in ("environment", "platform_resources", "ntp_status", "ntp_associations"):
            texts[q] = (FIXTURES / f"docs/cisco_xe/xe-health/{q}.out").read_text()
    if healthy:
        texts["environment"] = texts["environment"].replace("No Input Power", "OK").replace("NOT PRESENT", "OK")
    if ha:
        directory = REAL / "c9800_wireless_controller"
        uptime = next(line for line in texts["version"].splitlines() if " uptime is " in line)
        texts["version"] = (directory / "version.out").read_text() + "\n" + uptime
        for name in ("chassis_rmi", "redundancy"):
            texts["c9800_" + name] = (directory / f"{name}.out").read_text().replace("17.9.2", "17.3.5b")
    edit_captures(texts, edits)
    return target(health.run_ios_health(profile, reader(texts), clock, check_c9800_ha=ha))


def junos(profile="juniper_junos", *, healthy=False, edits=None):
    base = REAL / "juniper_junos_els"
    texts = {q: (base / f"vjunosswitch_26.2R1.7/{q}.txt").read_text()
             for q in ("routing_engine", "environment", "system_alarms", "chassis_alarms", "ntp_status")}
    texts["version"] = (base / "vjunosswitch_26.2R1.7/version.txt").read_text()
    if healthy:
        texts["environment"] = "Class Item Status Measurement\nPSU 0  OK\nPSU 1  OK"
        texts["system_alarms"] = texts["chassis_alarms"] = "No alarms currently active"
        texts["routing_engine"] = texts["routing_engine"].replace("Idle                       0", "Idle                      90")
        texts["ntp_status"] = texts["ntp_status"].replace("sync_unspec", "sync_ntp").replace("stratum=16", "stratum=3")
    edit_captures(texts, edits)
    module = plugin_host.family_layer(profile, "read.hdiag")
    return target(module.run_junos_health(profile, reader(texts), clock))


def ruckus(*, mesh=False, edits=None, overrides=None, member_edits=None):
    commands = {"system_info": "sysinfo", "access_points": "ap_all", "ethernet_info": "ethinfo",
                "events_activities": "events-activities", "mesh_topology": "mesh_topology"}
    texts = {q: (FIXTURES / f"ruckus_wireless_mesh/show_{name}.out").read_text() for q, name in commands.items()}
    if mesh:
        texts["system_info"] = texts["system_info"].replace("APs= 1", "APs= 3") + (
            "\nSmart Redundancy:\n  Status= Enabled\n  Local Connect Status= Active\n"
            "  Peer Connect Status= Standby\n  Peer IP Address= 192.0.2.10\n")
        member = texts["access_points"].split("  ID:", 1)[1].replace("Master", "Member")
        for number in ("2", "3"):
            block = member.replace("    1:", f"    {number}:", 1).replace("53:01", "53:0" + number)
            for old, new in (member_edits or {}).get(number, []):
                if old not in block:
                    raise AssertionError("Stale AP fixture")
                block = block.replace(old, new, 1)
            texts["access_points"] += block
        topology = (FIXTURES / "ruckus_wireless_mesh/mesh_topology_vendor.out").read_text()
        texts["mesh_topology"] = topology + topology[topology.index("  Mesh Access"):].replace("53:02", "53:03")
    if overrides and "events" in overrides:
        del texts["events_activities"]
    texts.update(overrides or {})
    edit_captures(texts, edits)
    module = plugin_host.family_layer("ruckus_unleashed", "read.triage_health_ruckus")
    return target(module.run_ruckus(reader(texts), clock, texts, host=plugin_host.host()))


def captures():
    """Each recorded health set, plus documented tables and supported mixed reads."""
    for base in sorted((REAL / "fortinet").glob("*_triage")):
        yield base.name, forti(base=base)
        routing = base / "triage_routing__sys_sdwan_health_check.txt"
        yield base.name + "-routing", forti(base=base, overrides={"sdwan_health": routing.read_text()})
    for path in [FIXTURES / "fortios_80f_802_routing_sdwan_health.txt",
                 *sorted((REAL / "fortinet/fortios_7.6.8_operational").glob("wan_health*.txt"))]:
        yield path.name, forti(overrides={"sdwan_health": path.read_text()})
    updates = REAL / "fortinet/fortigate60f_7.6.8_autoupdate_204/autoupdate_versions.txt"
    yield "packages", forti(overrides={"autoupdate_versions": updates.read_text()})
    yield "cluster", forti(cluster=True)
    yield "tenant", forti(vdom="customer-a")

    exos = plugin_host.xt_layer("read.triage_health_exos")
    for path in sorted((REAL / "exos").rglob("fans.txt")):
        folder = path.parent
        texts = {q: (folder / f"{q}.txt").read_text() for q in exos.EXOS_HEALTH_QUERIES
                 if (folder / f"{q}.txt").exists()}
        if "mlag_peer" not in texts:
            texts["mlag_peer"] = (folder / "peer_mlag.txt").read_text()
        yield folder.name, target(exos.run_exos(reader(texts), clock, normalization=normalization))
    for node in ("vm", "x440"):
        texts = {q: (REAL / f"exos/switch-health/{node}-{q}.out").read_text() for q in exos.EXOS_HEALTH_QUERIES}
        yield node, target(exos.run_exos(reader(texts), clock, normalization=normalization))
    yield "stack", switch(pair=True, topology=True)
    for path in sorted((REAL / "exos").glob("dom_*/*-temperature.txt")):
        text = (REAL / "exos/switch-health/x440-temperature.out").read_text()
        yield path.name, switch(edits={"temperature": [(text, path.read_text())]})

    tables = FIXTURES / "fabric_engine"
    for node in ("triage_9.3.1/node_a", "triage_9.3.1/node_b", "triage_9.3.3.0/hw_4220", "triage_9.3.3.0/hw_5320"):
        yield node, fabric(node=node)
    for filename, node, keys in (
            ("hw-5320-cpu-9.3.3.0", "triage_9.3.3.0/hw_5320", ("khi_performance_cpu",)),
            ("vm-9.3.1", "triage_9.3.1/node_a", ("temperature", "log_messages", "port_state")),
            ("hw-9.4.1.0", "triage_9.3.3.0/hw_4220", ("port_state",))):
        table = json.loads((tables / (filename + ".json")).read_text())
        yield filename, fabric(node=node, overrides={q: table[q]["text"] for q in keys})

    for profile in ("juniper_junos", "juniper_junos_els"):
        yield "virtual", junos(profile)
        yield "hardware", junos(profile, healthy=True)

    for profile, queries in (("cisco_ios", health.IOS_HEALTH_QUERIES), ("cisco_xe", health.XE_HEALTH_QUERIES),
                             ("cisco_nxos", health.NXOS_HEALTH_QUERIES)):
        def parse(texts):
            if profile == "cisco_nxos":
                return target(health.run_nxos(reader(texts), clock))
            return target(health.run_ios_health(profile, reader(texts), clock))

        folder = REAL / profile
        for path in sorted(folder.glob("*/environment.txt")):
            texts = {}
            for q in queries:
                capture = path.with_name(q + ".txt")
                if q == "processes_cpu" and not capture.exists():
                    capture = path.with_name("cpu.txt")
                texts[q] = capture.read_text()
            yield path.parent.name, parse(texts)
        for path in sorted(folder.glob("*health/*-ro-version.out")):
            node = path.name.removesuffix("-ro-version.out")
            texts = {}
            for q in queries:
                capture = path.with_name(f"{node}-ro-{q}.out")
                if not capture.exists():  # IOSv L2 uses the same unsupported reads as IOSv.
                    capture = path.with_name(f"iosv-ro-{q}.out")
                texts[q] = capture.read_text()
            yield node, parse(texts)
        if profile == "cisco_ios":
            texts = {q: (folder / f"router-health/iosv-ro-{q}.out").read_text() for q in queries}
            texts["environment"] = (FIXTURES / "docs/cisco_ios/router-health/environment.out").read_text()
            for q in ("ntp_status", "ntp_associations"):
                texts[q] = (FIXTURES / f"docs/cisco_xe/xe-health/{q}.out").read_text()
            yield "ios-hardware", parse(texts)
        elif profile == "cisco_nxos":
            texts = {q: (folder / f"nxos_health_9.3.12/{q}.txt").read_text() for q in queries}
            for q in ("environment", "ntp_associations"):
                texts[q] = (FIXTURES / f"docs/cisco_nxos/nxos-health/{q}.txt").read_text()
            yield "physical", parse(texts)
        else:
            yield "controller", cisco(profile, healthy=True, ha=True)
            yield "standard", cisco(profile)
        yield "healthy", cisco(profile, healthy=True)

    yield "single", ruckus()
    yield "mesh", ruckus(mesh=True)
    for path in sorted(FIXTURES.glob("ruckus_wireless_*/*show_sysinfo.out")):
        prefix = path.name.removesuffix("sysinfo.out")
        if path.parent.name != "ruckus_wireless_mesh":
            files = {"system_info": "sysinfo", "access_points": "ap_all", "ethernet_info": "ethinfo",
                     "events": "events"}
            yield path.parent.name, ruckus(overrides={
                q: p.read_text() for q, name in files.items() if (p := path.with_name(prefix + name + ".out")).exists()})
    yield "history", ruckus(overrides={"ethernet_info": (REAL / "ruckus_history_20261127/ethinfo.out").read_text()})
    mesh = FIXTURES / "ruckus_wireless_mesh"
    header = "Last 300 Events/Activities:\n"
    history = (mesh / "show_events-activities.out").read_text().replace(
        header, header + (mesh / "mesh_disconnect_vendor.out").read_text())
    for query in ("events", "events_activities"):
        yield query, ruckus(mesh=True, overrides={query: history})



# Healthy values with a meaningful worse state. No assessment of raw utilization
# without a rule, scaling, counters, event text, traffic, signal strength, latency,
# jitter, AP PoE mode, or virtual temperature placeholders. A different selected
# peer or active supervisor is not a fault. Test loss of selection separately.
TABLE_STATES = (
    ("chain.links.physical", "physical_interfaces", {"status": "down", "speed": "10Mbps (Duplex: half)"}),
    ("chain.links.sdwan", "sdwan_health", {"state": "dead", "packet_loss": 99}),
    ("chain.ntp.servers", "ntp_status", {"state": "unreachable"}),
    ("chain.ntp", "ntp_status", {"ntpsync": "disabled", "synchronized": False}),
    ("chain.ntp_status", "ntp_status", {"synchronized": False}),
    ("chain.updates", "autoupdate_versions", {"contract_expiry": "Tue Nov 23 2021"}),
    ("chain.ha.checksum.members.*", "ha_checksum", {"global": "different", "all": "different"}),
    ("chain.environment", "environment", {"status": "failed"}),
    ("chain.routing_engine", "routing_engine", {"cpu_used_percent": 99, "memory_used_percent": 99}),
    ("chain.chassis_alarms", "chassis_alarms", {"class": "Major"}),
    ("chain.system_alarms", "system_alarms", {"class": "Major"}),
    ("chain.access_points", "access_points", {"approved": False, "role": "Failed", "mesh": "Mesh AP"}),
    ("chain.access_points.lan_ports", "access_points", {"physical_link": "Down", "logical_link": "Down"}),
    ("chain.access_points.radios", "access_points", {"wlan_enabled": False}),
    ("chain.ethernet.ports", "ethernet_info", {"physical_link": "down", "speed": "10Mbps"}),
    ("chain.mesh_topology", "mesh_topology", {"role": "mesh"}),
    ("fans", "fans", {"state": "Failed"}), ("power", "power", {"state": "Failed"}),
    ("temperature", "temperature", {"state": "Alarm", "temperature_c": 120}),
    ("stacking.nodes", "stacking", {"state": "Failed", "flags": "CAO"}),
    ("mlag_peer.peers", "mlag_peer", {"checkpoint_status": "Down"}),
    ("sys_info_fan", "sys_info_fan", {"status": "FAIL"}),
    ("sys_info_power", "sys_info_power", {"status": "DOWN"}),
    ("khi_performance_cpu", "khi_performance_cpu", {"average_5_minutes_percent": 99}),
    ("khi_performance_memory", "khi_performance_memory", {"current_percent": 99}),
    ("poe_main", "poe_main", {"primary_power_status": "Failed", "redundant_power_status": "Failed",
                               "status": "FAULT"}),
    ("modules", "modules", {"state": "powered-dn", "online_diagnostic_status": "Fail"}),
    ("ntp", "ntp_status", {"synchronized": False, "enabled": False}),
    ("ntp.peers", "ntp_associations", {"reachable": False, "selected": False}),
    ("platform_resources.resources", "platform_resources", {"state": "C"}),
    ("ha.redundancy.processors", "c9800_redundancy", {"state": "FAILED", "version": "17.9.2"}),
    ("ha.chassis", "c9800_chassis_rmi", {"state": "Failed"}),
    ("ha.redundancy", "c9800_redundancy", {"communications": "Down", "hardware_mode": "Simplex",
                                          "operating_mode": "rpr", "configured_mode": "rpr"}),
    ("stacking", "stacking", {"active_topology": "Daisy-Chain"}),
    ("switch", "switch", {"state": "FAILED"}),
    ("cpu_monitoring", "cpu_monitoring", {"five_minutes_percent": 99}),
    ("memory", "memory", {"used_percent": 99}),
    ("system_resources", "system_resources", {"memory_status": "Critical"}),
    ("chain.master.smart_redundancy", "system_info", {"enabled": "Disabled", "peer_status": "Joining",
                                                     "local_status": "Joining"}),
    ("chain.ha", "ha_status", {"health_status": "Failed"}),
    ("chain.resources.conserve", "conserve_state", {"memory_conserve_mode": "on", "used_percent": 99}),
    *(("environment." + group, "environment", {"state": "RED"}) for group in
      ("fan", "fans", "temperature", "temperatures", "power", "power_supplies")),
)


def walk_rows(data, parts):
    if isinstance(data, list):
        for row in data:
            yield from walk_rows(row, parts)
    elif isinstance(data, dict):
        if not parts:
            yield data
        elif parts[0] == "*":
            for value in data.values():
                yield from walk_rows(value, parts[1:])
        else:
            yield from walk_rows(data.get(parts[0]), parts[1:])


def regressions(data):
    """Change one parsed field at a time. Leave the findings alone to also test contradictions."""
    for path, query, changes in TABLE_STATES:
        for i, row in enumerate(walk_rows(data, path.split("."))):
            for field, value in changes.items():
                current = row.get(field)
                if path == "ntp" and data["firmware_support"]["platform"] == "NX-OS":
                    query = "ntp_associations"
                if path == "ntp" and data["firmware_support"]["platform"] == "Switch Engine":
                    query = "ntp"
                if field == "synchronized" and current == "yes":
                    value = "no"
                if current is None or current == value or str(current).lower() in {
                        "down", "empty", "not present", "absent", "none", "no input power"}:
                    continue
                if field == "speed" and row.get("status", row.get("physical_link", "")).lower() != "up":
                    continue
                if field == "packet_loss" and row["state"] != "alive":
                    continue
                if field == "temperature_c" and row["sensor"] is None:
                    continue
                if field.endswith("_percent") and current >= 90:
                    continue
                if field == "contract_expiry" and current != "n/a":
                    expiry = datetime.strptime(" ".join(current.split()), "%a %b %d %Y")
                    if expiry.date() < clock().date():
                        continue
                if field == "cpu_used_percent" and row["cpu_sample"] != "5_minutes":
                    continue
                if field == "role" and value == "mesh" and current != "root":
                    continue
                variants = [value]
                if field == "physical_link" and "1000Mbps" in current:
                    variants += ["Up 10Mbps full", "Up 1000Mbps half"]
                if field == "speed" and "full" in current:
                    variants += [current.replace("full", "half"), current.replace("1000Mbps", "100Mbps")]
                for bad in variants:
                    changed = deepcopy(data)
                    table = list(walk_rows(changed, path.split(".")))
                    table[i][field] = bad
                    if path == "ntp" and field == "enabled" and query == "ntp_status":
                        table[i]["synchronized"] = False
                    yield query, (path, i, field, bad), changed


def with_gap(data, query):
    partial = deepcopy(data)
    partial["verdict"] = "incomplete"
    partial["missing"].append({"step": query, "reason": "unparsed"})
    partial["coverage"][query] = {"unparsed_lines_text": ["unrecognized row"]}
    return partial


def resampled(data):
    if isinstance(data, list):
        # Ordered provenance within a finding identifies its primary query.
        return [resampled(item) for item in reversed(data)]
    if not isinstance(data, dict):
        return data
    result = {}
    for key, value in data.items():
        if key in {"started_at", "finished_at", "captured_at"}:
            result[key] = "2026-12-26T12:00:00Z"
        elif key == "time" and "class" in data:
            result[key] = "2026-12-26 11:00:00 UTC"
        elif key in {"session_count", "setup_rate", "total_bytes", "successful_polls", "uptime",
                     "high_water_5_minutes_at", "when"}:
            result[key] = value + 1 if type(value) is int else "42"
        elif key == "with_counts":
            result[key] = [{name: number if name == "port" else number + 1 for name, number in row.items()}
                           for row in reversed(value)]
        elif key == "sources" and ("rule" in data or "id" in data):
            result[key] = [resampled(source) for source in value]
        else:
            result[key] = resampled(value)
    return result


class CaptureMatrix(unittest.TestCase):
    def test_recorded_health(self):
        counts = Counter()
        for name, data in captures():
            baseline = diff.Snapshot(data)
            profile = baseline.profile
            counts[profile] += 1
            with self.subTest(profile=profile, capture=name):
                same = diff.compare(baseline, baseline)
                expected_gap = any(m["reason"] != "not_applicable" for m in data["missing"])
                self.assertEqual(same["regression"], expected_gap, same)
                self.assertEqual(diff.compare(baseline, diff.Snapshot(resampled(data))), same)
                self.assertTrue(all(r["change"] in {"still faulty", "gap"} for r in same["changes"]))
            for query, mutation, changed in regressions(data):
                altered = diff.Snapshot(changed)
                for side in ("none", "before", "after"):
                    with self.subTest(profile=profile, capture=name, mutation=mutation, gap=side):
                        old = diff.Snapshot(with_gap(data, query)) if side == "before" else baseline
                        new = diff.Snapshot(with_gap(changed, query)) if side == "after" else altered
                        report = diff.compare(old, new)
                        affected = [r["change"] for r in report["changes"] if r["check"] == query]
                        self.assertTrue(report["regression"], affected)
                        self.assertTrue({"worse", "new gap", "gap"} & set(affected), affected)
                        self.assertNotIn("improved", affected)
                        reverse = diff.compare(new, old)
                        # A gap can still return 1, but a repair cannot be a new fault.
                        self.assertNotIn("worse", [r["change"] for r in reverse["changes"]])
                        if side != "before" and not expected_gap:
                            # An expired contract reverting to n/a loses its only
                            # comparable date. It cannot prove renewal.
                            lost_date = (query == "autoupdate_versions" and
                                         data["chain"]["updates"][mutation[1]]["contract_expiry"] == "n/a")
                            self.assertEqual(reverse["regression"], lost_date, reverse["changes"])
                            if lost_date:
                                self.assertIn("removed", [r["change"] for r in reverse["changes"]])
                        if side != "none":
                            self.assertNotIn("improved", [r["change"] for r in reverse["changes"]])
        self.assertEqual(set(counts), {p for profiles in diff.PROFILES.values() for p in profiles})



class HealthDiff(unittest.TestCase):
    def cli(self, before, after, rc, *, human=False):
        with tempfile.TemporaryDirectory() as work:
            args = [sys.executable, "-I", "-S", "-B", str(SCRIPT)]
            for name, data in (("before", before), ("after", after)):
                path = Path(work) / name
                path.write_bytes(data if isinstance(data, bytes) else json.dumps(data).encode())
                args.append(str(path))
            if before is after:
                args[-1] = args[-2]
            run = subprocess.run(args + ([] if human else ["--json"]), capture_output=True, text=True, cwd=work)
        self.assertEqual(run.returncode, rc, run.stdout + run.stderr)
        self.assertNotIn("Traceback", run.stderr)
        if rc == 2:
            self.assertFalse(run.stdout)
            self.assertTrue(run.stderr)
            return run.stderr
        self.assertFalse(run.stderr)
        if human:
            return run.stdout
        report = json.loads(run.stdout)
        self.assertEqual(report["regression"], bool(rc))
        return report

    def test_all_profiles_same_file(self):
        for result in (forti(), switch(), fabric(), ruckus(), junos("juniper_junos"), junos("juniper_junos_els"),
                       cisco("cisco_ios"), cisco("cisco_xe"), cisco("cisco_nxos")):
            with self.subTest(os=result["firmware_support"]["platform"]):
                gap = any(m["reason"] != "not_applicable" for m in result["missing"])
                rows = self.cli(result, result, int(gap))["changes"]
                self.assertTrue(all(r["change"] in ("gap", "still faulty") for r in rows))
                self.assertEqual({r["check"] for r in rows if r["change"] == "gap"},
                                 {m["step"] for m in result["missing"] if m["reason"] != "not_applicable"})
                if result["findings"]:
                    self.assertIn("still faulty", {r["change"] for r in rows})

    def test_sdwan_replaced_even_if_slot_reused(self):
        failed = forti(down=True)
        for replacement in (forti(replacement=True), forti()):
            replacement["chain"]["links"]["sdwan"][0]["member"] = "wan2"
            rows = self.cli(failed, replacement, 1)["changes"]
            self.assertEqual([(r["change"], r["seq"]) for r in rows], [
                ("removed", 1), ("added", replacement["chain"]["links"]["sdwan"][0]["seq"])])
            self.assertEqual(rows[0]["before"], "dead")
            self.assertIn("gap", rows[0]["after"])

    def test_sdwan_same_link_recovered_or_still_dead(self):
        failed = forti(down=True)
        self.assertEqual(self.cli(failed, forti(), 0)["changes"][0]["change"], "improved")
        self.assertEqual(self.cli(failed, failed, 0)["changes"][0]["change"], "still faulty")
        self.assertEqual(self.cli(forti(), failed, 1)["changes"][0]["change"], "worse")

    def test_ntp_loss_and_recovery(self):
        before, lost = forti(), forti(ntp_loss=True)
        self.assertIn("F-NTP-UNSYNC", self.cli(before, lost, 1, human=True))
        self.assertIn("improved", self.cli(lost, before, 0, human=True))
        self.assertIn("still faulty", self.cli(lost, lost, 0, human=True))

    def test_missing_in_both_directions(self):
        bad, cut = forti(ntp_loss=True), forti(cut="ntp_status")
        rows = self.cli(bad, cut, 1)["changes"]
        self.assertEqual([(r["change"], r["after"]) for r in rows], [("new gap", "gap (truncated)")])
        self.assertEqual(self.cli(cut, forti(), 0)["changes"][0]["change"], "added")
        self.assertIn("gap", self.cli(cut, cut, 1, human=True))
        self.assertNotIn("improved", self.cli(cut, bad, 1, human=True))

    def test_exos_ntp_is_not_proof_of_sync(self):
        text = self.cli(switch(), switch(enabled=True), 1, human=True)
        self.assertIn("ntp_synchronization_unreported", text)
        self.assertNotIn("improved", text)

    def test_hardware_alarms_and_severity(self):
        for run in (switch, fabric):
            with self.subTest(platform=run.__name__):
                ok, alarm = run(), run(broken=True)
                rows = self.cli(ok, alarm, 1)["changes"]
                self.assertEqual(rows[0]["change"], "worse")
                self.assertEqual(rows[0]["after"], "hardware_alarm")
                self.assertIn("improved", self.cli(alarm, ok, 0, human=True))
        rows = self.cli(switch(enabled=True), switch(broken=True), 1)["changes"]
        self.assertEqual([r["check"] for r in rows[:2]], ["fans", "ntp"])

    def test_hardware_partial_or_disappeared(self):
        for bad, partial in ((switch(broken=True), switch(cut="fans")), (fabric(broken=True), fabric(cut=True))):
            text = self.cli(bad, partial, 1, human=True)
            self.assertIn("gap", text)
            self.assertNotIn("improved", text)
        missing = fabric()
        missing["sys_info_fan"].pop()
        self.assertNotIn("improved", self.cli(fabric(broken=True), missing, 1, human=True))
        missing = fabric()
        del missing["sys_info_fan"][0]["status"]
        self.assertIn("gap", self.cli(fabric(broken=True), missing, 1, human=True))

    def test_removed_power_supply_is_not_a_repair(self):
        broken, empty = switch(supply="Failed"), switch(supply="Empty")
        text = self.cli(broken, empty, 1, human=True)
        self.assertIn("removed", text)
        self.assertIn("gap", text)
        self.assertNotIn("improved", text)

    def test_temperature_alarm_to_warning(self):
        alarm, warning = fabric(heat="alarm"), fabric(heat="warning")
        self.assertIn("worse", self.cli(warning, alarm, 1, human=True))
        text = self.cli(alarm, warning, 0, human=True)
        self.assertIn("still faulty", text)
        self.assertIn("improved", text)

    def test_global_truncation_in_either_direction(self):
        data = switch()
        cut = dict(data, truncated=True)
        self.assertIn("new gap", self.cli(data, cut, 1, human=True))
        self.assertIn("added", self.cli(cut, data, 0, human=True))
        self.assertIn("gap", self.cli(cut, cut, 1, human=True))

    def test_disappearing_check_without_missing_entry(self):
        after = forti()
        after["checked"].remove("ntp_status")
        text = self.cli(forti(ntp_loss=True), after, 1, human=True)
        self.assertIn("removed", text)
        self.assertIn("gap", text)
        self.assertNotIn("improved", text)
        self.assertIn("added", self.cli(after, forti(), 0, human=True))

    def test_unusable_evidence_blocks_recovery(self):
        for change in (
                lambda d: d.update(truncated=True),
                lambda d: d.update(verdict="incomplete"),
                lambda d: d["chain"].update(ntp=None),
                lambda d: d["chain"]["ntp"].update(complete=False),
                lambda d: d["chain"]["ntp"].update(synchronized=None),
                lambda d: d["coverage"].update(ntp_status={"unparsed_lines_text": ["unsafe"]})):
            after = forti()
            change(after)
            text = self.cli(forti(ntp_loss=True), after, 1, human=True)
            self.assertIn("gap", text)
            self.assertNotIn("improved", text)
        for flag in ({"status": "incomplete"}, {"truncated": True}, {"evaluated": False}):
            after = switch()
            next(s for s in after["sources"] if s["query"] == "fans").update(flag)
            self.assertNotIn("improved", self.cli(switch(broken=True), after, 1, human=True))

    def test_gap_on_one_check_does_not_hide_another(self):
        rows = self.cli(forti(ntp_loss=True), forti(cut="performance"), 1)["changes"]
        self.assertEqual([(r["check"], r["change"]) for r in rows],
                         [("performance", "new gap"), ("ntp_status", "improved")])

    def test_envelopes(self):
        data = switch()
        mcp = {"structuredContent": data, "isError": False, "content": [{"type": "text", "text": "ignored"}]}
        rpc = {"jsonrpc": "2.0", "id": 3, "result": mcp}
        self.assertEqual(self.cli(data, data, 0), self.cli(mcp, rpc, 0))
        for bad in (dict(mcp, isError=True), dict(mcp, **data), dict(rpc, structuredContent=data),
                    dict(rpc, error={}), {"result": data}, {"content": mcp["content"]}):
            self.cli(data, bad, 2)

    def test_different_target_or_platform(self):
        original = forti()
        self.assertIn("target", self.cli(original, dict(original, target="device-b"), 2))
        self.assertIn("operating system", self.cli(original, switch(), 2))
        self.cli(junos("juniper_junos"), junos("juniper_junos_els"), 2)
        self.cli(original, dict(original, vantage={"device": "device-b"}), 2)
        self.cli(original, dict(original, platform="exos"), 2)

    def test_different_scope(self):
        base = forti()
        tenant = forti(vdom="customer-a")
        scopes = tenant["data_scopes"]
        self.cli(tenant, tenant, 0)
        for other in (base, forti(vdom="customer-b"), dict(tenant, vdom=None),
                      dict(tenant, data_scopes=dict(scopes, ntp_status="vdom"))):
            self.assertIn("scope", self.cli(tenant, other, 2))
        self.cli(base, dict(base, scope={"vrf": "edge"}), 2)

    def test_strict_health(self):
        ok, loss = forti(strict=True), forti(strict=True, ntp_loss=True)
        self.assertIn("F-NTP-UNSYNC", self.cli(ok, loss, 1, human=True))
        # Hidden package identities still prevent an all-clear.
        text = self.cli(loss, ok, 1, human=True)
        self.assertIn("improved     ntp_status", text)
        self.assertIn("gap", text)

    def test_time_order_and_timezone(self):
        for result in (forti(), ruckus(), switch(), junos("juniper_junos")):
            after = deepcopy(result)
            if "started_at" in result:
                after.update(started_at="2026-12-25T10:00:00Z")
            elif "captured_at" in result:
                after.update(captured_at="2026-12-26T11:00:00+02:00")
            else:
                after["sources"]["version"]["captured_at"] = "2026-12-25T10:00:00Z"
            self.assertIn("reversed", self.cli(result, after, 2))
        self.cli(switch(), dict(switch(), captured_at="time"), 2)
        self.cli(forti(), dict(forti(), finished_at="2026-12-25T10:00:00Z"), 2)

    def test_malformed_and_legacy_results(self):
        data = forti()
        # EOS health summaries belong to individual ssh_read calls.
        module = plugin_host.family_layer("arista_eos", "read.hdiag")
        text = (REAL / "arista_eos/ceos_4.36.1F/ntp_status.txt").read_text()
        eos = module.eos_health_payload("ntp_status", text, "ok")
        self.assertEqual(eos["ntp_summary"]["state"], "ok")
        self.assertEqual(self.cli(eos, eos, 2), "health_diff: before: unknown or incompatible triage_health format\n")
        for bad in (b"", b"{", b"\xff", b'{"ok":true,"ok":true}', b'{"x":NaN}', b"[]", {}, None,
                    {"target": "device-a"}, dict(data, schema_version=0), dict(data, checked=[], missing=[]),
                    dict(data, ok=False), dict(data, firmware_support={"platform": "other"}),
                    dict(data, tool="triage_routing"), dict(data, findings=[{}]), dict(data, missing=[False])):
            self.cli(data, bad, 2)
        for field in ("firmware_support", "coverage", "findings", "identity", "vdom", "target", "checked"):
            self.cli(data, {k: v for k, v in data.items() if k != field}, 2)

    def test_unknown_fields_and_control_characters(self):
        marker = "HIDDEN\x1b[31m\n\r\u202e"
        data = forti(ntp_loss=True)
        data[marker] = marker
        data["chain"][marker] = marker
        data["identity"]["serial_number"] = marker
        data["findings"][0].update(fact=marker, object=marker, extra=marker)
        data["target"] = marker
        data["chain"]["ntp"]["servers"][0]["address"] = marker
        report = self.cli(data, data, 0)
        self.assertEqual(report["unknown_fields"], {"before": 3, "after": 3})
        for output in (json.dumps(report), self.cli(data, data, 0, human=True),
                       self.cli(data, dict(data, target="device-b"), 2)):
            self.assertNotIn("HIDDEN", output)
            self.assertNotIn("\x1b", output)
        other = deepcopy(data)
        other["findings"][0]["id"] = marker
        self.assertNotIn("HIDDEN", self.cli(data, other, 1, human=True))

    def test_large_input_and_stable_order(self):
        first, second = forti(), forti(ntp_loss=True, down=True)
        second["extra"] = "x" * 4_000_000
        text = self.cli(first, second, 1, human=True)
        self.assertLess(len(text), 300)
        second["findings"].reverse()
        second["chain"]["links"]["sdwan"].reverse()
        self.assertEqual(text, self.cli(first, second, 1, human=True))
        self.assertIn("32 MiB", self.cli(first, b" " * (32 * 1024 * 1024 + 1), 2))

    def test_unknown_or_hidden_hardware_status(self):
        broken, after = fabric(broken=True), fabric()
        after["sys_info_fan"][0]["status"] = "<UNVERIFIED:opaque-line>"
        text = self.cli(broken, after, 1, human=True)
        self.assertIn("gap", text)
        self.assertNotIn("improved", text)

    def test_a_partial_sdwan_table_cannot_clear_a_dead_member(self):
        broken, after = forti(down=True), forti()
        after["chain"]["links"]["sdwan"][0]["state"] = None
        text = self.cli(broken, after, 1, human=True)
        self.assertIn("gap", text)
        self.assertNotIn("improved", text)

    def assert_worse(self, before, after, query):
        with self.subTest(check=query):
            rows = self.cli(before, after, 1)["changes"]
            self.assertIn(("worse", query), [(r["change"], r["check"]) for r in rows])
            self.assertNotIn("improved", [r["change"] for r in rows if r["check"] == query])

    def test_persistent_table_alarm(self):
        for query, normal in (("fans", "Operational"), ("power", "Powered On")):
            def failed(*positions):
                texts = (REAL / f"exos/switch-health/x440-{query}.out").read_text()
                if query == "fans":
                    texts += texts.replace("Slot-1", "Slot-2")
                texts = texts.replace("Empty", "Powered On")
                blocks = texts.split("information:")
                for i in positions:
                    blocks[i] = blocks[i].replace(normal, "Failed", 1)
                return switch(pair=True, edits={query: [(texts, "information:".join(blocks))]})

            for positions in ((1, 2), (2,)):
                with self.subTest(query=query, positions=positions):
                    self.assert_worse(failed(1), failed(*positions), query)
            self.assertIn("still faulty", self.cli(failed(1), failed(1), 0, human=True))

    def test_junos_alarm_identity_class_and_environment(self):
        def alarm(level, description):
            line = f"1 alarm currently active\nAlarm time Class Description\n2026-12-01 10:00:00 UTC  {level}  {description}"
            return junos(healthy=True, edits={"chassis_alarms": [("No alarms currently active", line)]})

        before = alarm("Minor", "rescue configuration")
        for after in (alarm("Major", "PEM Not Powered"), alarm("Minor", "PEM Not Powered"),
                      alarm("Major", "rescue configuration")):
            self.assert_worse(before, after, "chassis_alarms")
        self.assertIn("improved", self.cli(before, junos(healthy=True), 0, human=True))

        def psu(slot, status):
            return junos(healthy=True, edits={"environment": [(f"PSU {slot}  OK", f"PSU {slot}  {status}")]})

        self.assert_worse(psu(0, "Failed"), psu(1, "Failed"), "environment")
        self.assert_worse(junos(healthy=True), psu(0, "Offline"), "environment")

    def test_cisco_severity_and_peers(self):
        for os in ("cisco_ios", "cisco_xe"):
            def change(query, old, new, count=1):
                return cisco(os, healthy=True, edits={query: [(old, new)] * count})

            with self.subTest(profile=os):
                self.assert_worse(change("environment", "GREEN", "YELLOW"), change("environment", "GREEN", "RED"),
                                  "environment")
                self.assert_worse(change("ntp_associations", "377", "000"),
                                  change("ntp_associations", "377", "000", 2), "ntp_associations")
                if os == "cisco_xe":
                    self.assert_worse(change("platform_resources", "95%             H", "95%             W"),
                                      change("platform_resources", "95%             H", "95%             C"),
                                      "platform_resources")

    def test_nxos_and_controller_persistent_faults(self):
        for query, old, new in (("modules", "Pass", "Fail"), ("environment", "Ok", "Failed")):
            with self.subTest(query=query):
                self.assert_worse(cisco("cisco_nxos", healthy=True, edits={query: [(old, new)]}),
                                  cisco("cisco_nxos", healthy=True, edits={query: [(old, new)] * 2}), query)
        fault = ("Communications = Up", "Communications = Down")
        first = cisco("cisco_xe", healthy=True, ha=True, edits={"c9800_redundancy": [fault]})
        second = cisco("cisco_xe", healthy=True, ha=True,
                       edits={"c9800_redundancy": [fault, ("STANDBY HOT", "STANDBY COLD")]})
        self.assertEqual(first["ha"]["state"], "degraded")
        self.assert_worse(first, second, "c9800_redundancy")

    def test_fortios_license_and_ha(self):
        self.assert_worse(forti(expired="AV Engine"), forti(expired="IPS Attack Engine"), "autoupdate_versions")

        def warnings(n):
            return forti(edits={"ha_status": [("Status: OK", "Status: OK" + "".join(
                f"\n  warning {i}" for i in range(n)))]})

        self.assert_worse(warnings(1), warnings(3), "ha_status")
        summary = forti(edits={"ha_status": [("Status: OK", "Status: Failed")]})
        text = self.cli(summary, summary, 1, human=True)
        self.assertIn("still faulty", text)
        self.assertIn("cannot rule out worsening", text)

    def test_different_sensor_is_not_cooling(self):
        warning = fabric(edits={"temperature": [("1            43", "1            81"),
                                               ("3            43", "3            81")]})
        self.assert_worse(fabric(heat="alarm"), warning, "temperature")

    def test_thresholds(self):
        def memory(red):
            return forti(edits={"conserve_state": [("63%", "90%"), ("12%", "1%"), ("88%", red)]})

        def poe(limit):
            return fabric(edits={"poe_main": [("124 Watts", "100 Watts"), ("3 Watts", "85 Watts"),
                                              ("Threshold  : 80", "Threshold  : " + limit)]})

        def sensor(low, high):
            return fabric(edits={"temperature": [("0            39         64", "0            65         " + low),
                                                 ("2            39        N/A         68",
                                                  "2            65        N/A         " + high)]})

        for before, after in ((memory("88%"), memory("95%")), (poe("80"), poe("99")),
                              (sensor("64", "68"), sensor("80", "84"))):
            with self.subTest(rule=before["findings"]):
                self.assertTrue(before["findings"])
                self.assertFalse(after["findings"])
                text = self.cli(before, after, 1, human=True)
                self.assertIn("not comparable", text)
                self.assertNotIn("improved", text)

    def test_ports_topology_and_redundancy(self):
        baseline = ruckus(mesh=True)
        self.assertEqual(len(baseline["chain"]["mesh_topology"]), 3)
        fewer = deepcopy(baseline)
        del fewer["chain"]["mesh_topology"][1:]
        self.assert_worse(baseline, fewer, "mesh_topology")
        self.assert_worse(baseline, ruckus(mesh=True, edits={"system_info": [("Status= Enabled", "Status= Disabled")]}),
                          "system_info")
        event = ("Radio [5G] of AP[host-event 00:00:5e:00:53:01] is ON", "Mesh ap-a disconnects from ap-b")
        recent = ruckus(mesh=True, edits={"events_activities": [event]})
        self.assert_worse(baseline, recent, "events_activities")
        self.assertFalse(self.cli(recent, recent, 0)["changes"])
        for data, ports, key in ((forti(), "links", "status"), (ruckus(), "ethernet", "physical_link")):
            after = deepcopy(data)
            rows = after["chain"][ports]["physical" if ports == "links" else "ports"]
            next(r for r in rows if r.get("name") == "wan1" or r.get("interface") == "eth0")[key] = "down"
            with self.subTest(ports=ports):
                self.assertIn("up -> down", self.cli(data, after, 1, human=True))
            self.assertNotIn("down", self.cli(data, data, 0, human=True))

    def test_product_and_model(self):
        for data, key in ((forti(), "product"), (switch(), "model")):
            after = deepcopy(data)
            after["identity"][key] = "FortiGate-80F" if key == "product" else "other"
            with self.subTest(key=key):
                self.assertIn("different", self.cli(data, after, 2))

    def test_contradiction_is_a_gap(self):
        for bad in ("Failed", "5", 5):
            data = switch()
            data["fans"][0]["state"] = bad
            text = self.cli(switch(broken=True), data, 1, human=True)
            self.assertIn("gap", text)
            self.assertNotIn("improved", text)

    def test_memory_contradiction(self):
        for value in ("97", 97):
            data = switch()
            data["memory"]["used_percent"] = value
            self.assertIn("gap", self.cli(switch(), data, 1, human=True))

    def test_dead_member_lost_in_partial_table(self):
        before = forti(down=True)
        before["chain"]["links"]["sdwan"][-1]["state"] = None
        after = deepcopy(before)
        after["chain"]["links"]["sdwan"].pop(0)
        after["findings"] = []
        self.assertIn("dead -> gap", self.cli(before, after, 1, human=True))

    def test_packet_loss(self):
        loss = forti(edits={"sdwan_health": [("0.000%", "99.000%")]})
        self.assert_worse(forti(), loss, "sdwan_health")

    def test_replacement_is_private(self):
        def unit(serial, status):
            return fabric(edits={"sys_info_power": [("110/220  --      ", "110/220  " + serial),
                                                   ("UP     370", status.ljust(7) + "370")]})

        before, after = unit("UNIT0001", "FAIL"), unit("UNIT0002", "UP")
        self.assertEqual(before["sys_info_power"][0]["serial"], "UNIT0001")
        for human in (False, True):
            text = str(self.cli(before, after, 1, human=human))
            self.assertIn("replaced", text)
            self.assertNotIn("UNIT", text)
            self.assertNotIn("improved", text)

    def test_all_status_rows(self):
        # Tables without a health state: process and memory samples, resource scaling,
        # port counters, raw logs. Event and alarm lists use presence (tested separately).
        # EXOS never reports sync when enabled. Its known NTP gap must not mask a row.
        cases = [
            (forti(cluster=True), [
                ("chain.links.physical", "status", "down"), ("chain.links.sdwan", "state", "dead"),
                ("chain.ntp.servers", "state", "unreachable"), ("chain.updates", "contract_expiry", "Tue Nov 23 2021")]),
            (switch(pair=True, enabled=True, topology=True), [
                ("fans", "state", "Failed"), ("power", "state", "Failed"), ("temperature", "state", "Alarm"),
                ("stacking.nodes", "state", "Failed"), ("mlag_peer.peers", "checkpoint_status", "Down")]),
            (fabric(), [("sys_info_fan", "status", "FAIL"), ("sys_info_power", "status", "DOWN"),
                        ("temperature", "temperature_c", 120), ("khi_performance_cpu", "average_5_minutes_percent", 99),
                        ("khi_performance_memory", "current_percent", 99)]),
            (ruckus(mesh=True), [("chain.access_points", "role", "Failed"), ("chain.mesh_topology", "role", "Failed"),
                                 ("chain.access_points.*.lan_ports", "physical_link", "Down"),
                                 ("chain.access_points.*.lan_ports", "logical_link", "Down"),
                                 ("chain.access_points.*.radios", "wlan_enabled", False),
                                 ("chain.ethernet.ports", "physical_link", "down")]),
            (cisco("cisco_nxos", healthy=True), [("modules", "state", "offline"),
                                                ("modules", "online_diagnostic_status", "Fail"),
                                                ("environment.fan", "state", "Failed"),
                                                ("environment.power", "state", "Failed"),
                                                ("environment.temperature", "state", "Major"),
                                                ("ntp.peers", "reachable", False)]),
        ]
        for profile in ("juniper_junos", "juniper_junos_els"):
            cases.append((junos(profile, healthy=True), [("chain.environment", "status", "failed"),
                                                       ("chain.routing_engine", "cpu_used_percent", 99),
                                                       ("chain.routing_engine", "memory_used_percent", 99)]))
        for profile in ("cisco_ios", "cisco_xe"):
            tables = [("environment." + group, "state", "RED") for group in ("fans", "temperatures", "power_supplies")]
            tables.append(("ntp.peers", "reachable", False))
            if profile == "cisco_xe":
                tables.extend([("platform_resources.resources", "state", "C"),
                               ("ha.redundancy.processors", "state", "FAILED"), ("ha.chassis", "state", "Failed")])
            cases.append((cisco(profile, healthy=True, ha=profile == "cisco_xe"), tables))

        def records(data, path):
            rows = [data]
            for part in path.split("."):
                rows = [entry for row in rows for entry in (row if part == "*" else [row[part]])]
            return [entry for table in rows for entry in table]

        for data, tests in cases:
            self.assertFalse(data["findings"])
            os = data["firmware_support"]["platform"]
            for path, key, bad in tests:
                rows = records(data, path)
                self.assertTrue(rows, path)
                for i, row in enumerate(rows):
                    if str(row.get(key)).lower().startswith("down") or row.get(key) is False:
                        continue  # already disabled
                    with self.subTest(os=os, path=path, key=key, index=i):
                        after = deepcopy(data)
                        records(after, path)[i][key] = bad
                        text = self.cli(data, after, 1, human=True)
                        self.assertNotIn("No changes", text)
                        self.assertTrue("worse" in text or "new gap" in text, text)
        data = cases[0][0]
        for name in data["chain"]["ha"]["checksum"]["members"]:
            after = deepcopy(data)
            after["chain"]["ha"]["checksum"]["members"][name]["global"] = "different"
            self.assert_worse(data, after, "ha_checksum")

    def test_alarm_lists_and_reordered_rows(self):
        for profile in ("juniper_junos", "juniper_junos_els"):
            for query in ("system_alarms", "chassis_alarms"):
                active = "1 alarm currently active\nAlarm time Class Description\n2026-12-01 10:00:00 UTC  Major  alarm"
                self.assert_worse(junos(profile, healthy=True),
                                  junos(profile, healthy=True, edits={query: [("No alarms currently active", active)]}),
                                  query)
        a = switch(pair=True, broken=True)
        b = deepcopy(a)
        b["fans"].reverse()
        self.assertEqual(self.cli(a, a, 0), self.cli(a, b, 0))
        b["fans"][0]["name"] = b["fans"][1]["name"]
        self.assertIn("ambiguous", self.cli(a, b, 1, human=True))

    def test_live_threshold_and_severity_consistency(self):
        normal = cisco("cisco_xe", healthy=True)
        data = deepcopy(normal)
        data["platform_resources"]["resources"][0]["usage"] = "99%"
        self.assertIn("gap", self.cli(normal, data, 1, human=True))
        normal = cisco("cisco_nxos", healthy=True)
        data = deepcopy(normal)
        data["environment"]["temperature"][0]["current_celsius"] = 99
        self.assertIn("gap", self.cli(normal, data, 1, human=True))
        alarm = cisco("cisco_xe", healthy=True, edits={"platform_resources": [("95%             H", "95%             C")]})
        normal["environment"]["temperature"][0]["major_celsius"] += 1
        self.assertIn("not comparable", self.cli(cisco("cisco_nxos", healthy=True), normal, 1, human=True))
        altered = cisco("cisco_xe", healthy=True)
        altered["platform_resources"]["resources"][0]["critical"] = "99%"
        self.assertIn("not comparable", self.cli(alarm, altered, 1, human=True))

    def test_persistent_summary_and_ha_member_replacement(self):
        high = switch(edits={"memory": [("695228", "1000"), ("286084", "980312")]})
        self.assertIn("memory_utilization_high", {item["rule"] for item in high["findings"]})
        self.assertIn("cannot rule out worsening", self.cli(high, high, 1, human=True))
        base = forti(cluster=True)
        first = forti(cluster=True, edits={"ha_checksum": [("global: 00", "global: 01")]})
        second = forti(cluster=True, edits={"ha_checksum": [("unit-b ===\nchecksum\nglobal: 00",
                                                             "unit-b ===\nchecksum\nglobal: 01")]})
        self.assert_worse(base, first, "ha_checksum")
        self.assert_worse(first, second, "ha_checksum")
        self.assertIn("still faulty", self.cli(first, first, 0, human=True))

    def test_c9800_failed_chassis_after_processor_recovery(self):
        first = cisco("cisco_xe", healthy=True, ha=True,
                      edits={"c9800_redundancy": [("STANDBY HOT", "STANDBY COLD")]})
        second = cisco("cisco_xe", healthy=True, ha=True, edits={"c9800_chassis_rmi": [("Ready", "Failed")]})
        self.assert_worse(first, second, "c9800_chassis_rmi")
        self.assertNotIn("improved", self.cli(first, second, 1, human=True))

    def test_more_faults_with_the_same_rule_show_counts(self):
        one = switch(pair=True, broken=True)
        both = switch(pair=True, edits={"fans": [("State:                  Operational", "State: Failed")] * 2})
        self.assertIn("hardware_alarm x2", self.cli(one, both, 1, human=True))

    def test_safe_cli_errors(self):
        args = [sys.executable, "-B", SCRIPT]
        run = subprocess.run([*args, "a", "b", "--HIDDEN\x1b[31m"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 2)
        self.assertEqual(run.stderr, "health_diff: invalid arguments (use --help)\n")

    def test_write_error(self):
        if Path("/dev/full").exists():
            with tempfile.TemporaryDirectory() as work, open("/dev/full", "wb") as full:
                path = Path(work) / "reading.json"
                path.write_text(json.dumps(forti()))
                for flags in ([], ["-u"]):
                    args = [sys.executable, "-I", "-B", *flags, SCRIPT]
                    for extra in (["--help"], [path, path], ["--json", path, path]):
                        with self.subTest(flags=flags, args=extra):
                            run = subprocess.run([*args, *extra], stdout=full, stderr=subprocess.PIPE, text=True)
                            self.assertEqual(run.returncode, 2)
                            self.assertEqual(run.stderr, "health_diff: cannot write output\n")

    def assert_partial_loss(self, before, after, query, kind="worse"):
        self.assertTrue(before["missing"])
        rows = self.cli(before, after, 1)["changes"]
        self.assertIn((query, kind), [(r["check"], r["change"]) for r in rows])
        self.assertFalse(any(r["change"] == "improved" for r in rows))
        self.assertNotIn("improved", self.cli(after, before, 1, human=True))

    def test_gap_ap_poe_link(self):
        before = ruckus(mesh=True, member_edits={"3": [("PoE Mode=", "Other=")]})
        after = ruckus(mesh=True, member_edits={"2": [("PhysicalLink= Up 1000Mbps full", "PhysicalLink= Down")]})
        self.assert_partial_loss(before, after, "access_points")

    def test_gap_ap_poe_radio(self):
        before = ruckus(mesh=True, member_edits={"3": [("PoE Mode=", "Other=")]})
        after = ruckus(mesh=True, member_edits={"2": [("WLAN Services enabled= Yes", "WLAN Services enabled= No")]})
        self.assert_partial_loss(before, after, "access_points")

    def test_gap_redundancy_ap_link(self):
        before = ruckus(mesh=True, edits={"system_info": [("Status= Standby", "Status= Joining")]})
        after = ruckus(mesh=True, member_edits={"2": [("PhysicalLink= Up 1000Mbps full", "PhysicalLink= Down")]})
        self.assert_partial_loss(before, after, "access_points")

    def test_gap_mesh_uplink_members(self):
        before = ruckus(mesh=True, edits={"mesh_topology": [("Uplink= 36", "Uplink=")]})
        topology = (FIXTURES / "ruckus_wireless_mesh/mesh_topology_vendor.out").read_text()
        after = ruckus(mesh=True, overrides={"mesh_topology": topology.split("  Mesh Access")[0]})
        self.assertEqual(len(after["chain"]["mesh_topology"]), 1)
        self.assert_partial_loss(before, after, "mesh_topology")

    def test_gap_exos_empty_supply(self):
        before = switch(pair=True, edits={"power": [("PowerSupply 1", "unknown\nPowerSupply 1")]})
        after = switch(pair=True, edits={"power": [("2 information:\n State             : Powered On",
                                                     "2 information:\n State             : Empty")]})
        self.assert_partial_loss(before, after, "power", "removed")

    def test_gap_exos_lost_fan(self):
        before = switch(pair=True, edits={"fans": [("Slot-1", "unknown\nSlot-1")]})
        after = switch(edits={"power": [("Empty", "Powered On")]})
        self.assert_partial_loss(before, after, "fans", "removed")

    def test_gap_xe_absent_supply(self):
        line = (FIXTURES / "docs/cisco_xe/xe-health/environment.out").read_text().splitlines()[-1]
        before = cisco("cisco_xe", healthy=True, edits={"environment": [(line, line + "\nunknown")]})
        after = cisco("cisco_xe", healthy=True, edits={"environment": [(line, "1B  Not Present")]})
        self.assert_partial_loss(before, after, "environment", "removed")

    def test_gap_nxos_absent_supply(self):
        text = (FIXTURES / "docs/cisco_nxos/nxos-health/environment.txt").read_text()
        line = next(r for r in text.splitlines() if "N9K-PAC" in r)
        second = "2" + line[1:]

        def pair(extra):
            return cisco("cisco_nxos", healthy=True, edits={"environment": [(line, line + "\n" + extra)]})

        self.assert_partial_loss(pair(second + "\nunknown"), pair(second.replace("Ok", "Absent")),
                                 "environment", "removed")

    def test_fortios_negotiation(self):
        for speed in ("10Mbps (Duplex: half)", "1000Mbps (Duplex: half)", "100Mbps (Duplex: full)"):
            with self.subTest(speed=speed):
                after = forti(edits={"physical_interfaces": [("1000Mbps (Duplex: full)", speed)]})
                self.assert_worse(forti(), after, "physical_interfaces")
                self.assertIn("improved", self.cli(after, forti(), 0, human=True))

    def test_ruckus_ap_negotiation(self):
        for speed in ("10Mbps half", "1000Mbps half", "100Mbps full"):
            with self.subTest(speed=speed):
                after = ruckus(mesh=True, member_edits={"2": [("Up 1000Mbps full", "Up " + speed)]})
                self.assert_worse(ruckus(mesh=True), after, "access_points")
                self.cli(after, ruckus(mesh=True), 0)

    def test_ruckus_ethernet_negotiation(self):
        after = ruckus(edits={"ethernet_info": [("1000Mbps", "10Mbps")]})
        self.assert_worse(ruckus(), after, "ethernet_info")
        self.cli(after, ruckus(), 0)

    def test_exos_ring_opened(self):
        ring = switch(topology=True)
        chain = switch(topology=True, edits={"stacking": [("a Ring", "a Daisy-Chain")]})
        self.assert_worse(ring, chain, "stacking")
        self.cli(chain, ring, 0)

    def test_loss_boundaries(self):
        def measured(loss):
            return forti(edits={"sdwan_health": [("0.000%", f"{loss:.3f}%")]})

        for start, end in [(0, 0.1), (0, 1), (4, 5), (4, 7), (0, 4.999), (0, 5), (4, 9), (0.1, 5.1), (4, 3)]:
            with self.subTest(start=start, end=end):
                rc = int(end >= start + 5)
                rows = self.cli(measured(start), measured(end), rc)["changes"]
                if start < end:
                    self.assertEqual([r["change"] for r in rows], ["worse" if rc else "info"])
                    self.assertIn("loss", rows[0]["after"])
                else:
                    self.assertFalse(rows)

    def test_loss_on_added_or_recovered_member(self):
        loss = forti(edits={"sdwan_health": [("0.000%", "99.000%")]})
        for before in (forti(down=True), forti(replacement=True)):
            with self.subTest(replaced=not before["findings"]):
                rows = self.cli(before, loss, int(not before["findings"]))["changes"]
                self.assertIn("99", next(r["after"] for r in rows if r["seq"] == 1))

    def test_mesh_cable_repaired(self):
        wireless = ruckus(mesh=True, member_edits={"2": [("Status= Disabled", "Status= Mesh AP"),
                                                         ("PhysicalLink= Up 1000Mbps full", "PhysicalLink= Down"),
                                                         ("LogicalLink= Up", "LogicalLink= Down")]})
        wired = ruckus(mesh=True, member_edits={"2": [("Status= Disabled", "Status= Root AP")]},
                       edits={"mesh_topology": [("Mesh Access Points=", "Root Access Points=")]})
        self.assertEqual(wired["chain"]["mesh_topology"][1]["role"], "root")
        self.assertIn("improved", self.cli(wireless, wired, 0, human=True))
        self.assert_worse(wired, wireless, "mesh_topology")
        self.assert_worse(wired, wireless, "access_points")

    def test_fortios_ntp_address_rotation(self):
        before = forti()
        after = deepcopy(before)
        servers = after["chain"]["ntp"]["servers"]
        servers[0]["address"] = "192.0.2.99"
        servers.reverse()
        self.assertFalse(self.cli(before, after, 0)["changes"])
        servers[-1]["state"] = "unreachable"
        self.assert_worse(before, after, "ntp_status")
        self.cli(after, before, 0)

    def test_junos_alarm_reannounced(self):
        before = junos()
        after = junos(edits={"chassis_alarms": [("01:05:45", "01:06:45")]})
        # The real virtual switch also has an empty environment read.
        self.assertEqual(self.cli(before, before, 1), self.cli(before, after, 1))
        first = "2026-12-01 10:00:00 UTC  Minor  Rescue configuration is not set"

        def alarms(*rows):
            listing = f"{len(rows)} alarms currently active\nAlarm time Class Description\n" + "\n".join(rows)
            return junos(healthy=True, edits={"chassis_alarms": [("No alarms currently active", listing)]})

        self.cli(alarms(first), alarms(first.replace("10:", "11:")), 0)
        self.assert_worse(alarms(first), alarms(first, first), "chassis_alarms")
        self.cli(alarms(first, first), alarms(first), 0)
        self.cli(alarms(first.replace("Minor", "Major")), alarms(first), 0)

    def test_xe_stack_sensor_groups(self):
        source = (FIXTURES / "docs/cisco_xe/xe-health/environment.out").read_text()
        sensors = source[source.index("Switch 1:"):source.index("SW  PID")]

        def stack(second):
            return cisco("cisco_xe", healthy=True, edits={"environment": [
                (sensors, sensors + second.replace("Switch 1:", "Switch 2:"))]})

        green = stack(sensors)
        self.assertEqual(len(green["environment"]["temperatures"]), 4)
        self.assertFalse(green["findings"])
        self.assertFalse(self.cli(green, green, 0)["changes"])
        yellow = stack(sensors.replace("GREEN", "YELLOW", 1))
        reordered = deepcopy(yellow)
        reordered["environment"]["temperatures"].reverse()
        self.assertEqual(self.cli(yellow, yellow, 0), self.cli(yellow, reordered, 0))
        self.assert_worse(green, yellow, "environment")
        self.assert_worse(yellow, stack(sensors.replace("GREEN", "RED", 1)), "environment")
        self.assertIn("removed", self.cli(green, cisco("cisco_xe", healthy=True), 1, human=True))

    def test_nxos_none_fan(self):
        absent = cisco("cisco_nxos", healthy=True, edits={"environment": [("Ok", "None")]})
        self.assertFalse(absent["findings"])
        self.assertFalse(self.cli(absent, absent, 0)["changes"])
        self.assertIn("removed", self.cli(cisco("cisco_nxos", healthy=True), absent, 1, human=True))

    def test_samples_without_rules(self):
        for data, field in ((cisco("cisco_ios", healthy=True), "cpu"), (forti(), "performance")):
            with self.subTest(field=field):
                self.assertIn(field, self.cli(data, data, 0)["not_assessed"])
                self.assertIn(field, self.cli(data, data, 0, human=True))

    def test_review_nxos(self):
        normal = cisco("cisco_nxos", healthy=True)
        for group, key, extra in (("fan", "fan", "Fan2"), ("power", "supply", 2)):
            row = normal["environment"][group][0]
            normal["environment"][group].append(dict(row, **{key: extra}))

        def failed(path, *positions, state="Failed"):
            data = deepcopy(normal)
            for i in positions:
                diff.at(data, path)[i]["state"] = state
            query = path.split(".")[0]
            rule = "module_status" if query == "modules" else "environment_status"
            data.update(verdict="fault_found", findings=[{"query": query, "rule": rule}])
            return data

        for path in ("modules", "environment.fan", "environment.power"):
            with self.subTest(path=path):
                first = failed(path, 0)
                self.assert_worse(first, failed(path, 0, 1), path.split(".")[0])
                self.assert_worse(first, failed(path, 1), path.split(".")[0])
                self.cli(first, normal, 0)
        self.assert_worse(normal, failed("modules", 1, state="powered-dn"), "modules")
        self.assert_worse(failed("environment.temperature", 0, state="Minor"),
                          failed("environment.temperature", 0, state="Major"), "environment")
        missing = deepcopy(normal)
        missing["environment"]["power"].pop()
        self.assertIn("removed", self.cli(normal, missing, 1, human=True))
        swapped = deepcopy(normal)
        swapped["modules"][0]["state"], swapped["modules"][1]["state"] = "active", "standby"
        for peer in swapped["ntp"]["peers"]:
            peer["selected"] = not peer["selected"]
        self.cli(normal, swapped, 0)
        memory = [cisco("cisco_nxos", healthy=True, edits={"system_resources": [("status: OK", "status: " + level)]})
                  for level in ("OK", "Minor", "Critical")]
        for start, end in zip(memory, memory[1:]):
            self.assert_worse(start, end, "system_resources")

    def test_review_ios(self):
        def unit(*edits):
            return cisco("cisco_ios", healthy=True, edits={"environment": edits})

        one = unit(("FAN 1 is OK", "FAN 1 is Failed"))
        self.assert_worse(one, unit(("FAN 1 is OK", "FAN 1 is Failed"), ("FAN 2 is OK", "FAN 2 is Failed")),
                          "environment")
        self.cli(one, unit(), 0)
        self.assert_worse(unit(("OK  Bad", "Failed  Bad")),
                          unit(("OK              Good", "Failed          Good")), "environment")
        line = (FIXTURES / "docs/cisco_xe/xe-health/environment.out").read_text().splitlines()[-1]
        self.assertIn("removed", self.cli(unit(), unit((line, "1B  Not Present")), 1, human=True))
        for status in ("Clock is unsynchronized, stratum 16, no reference clock", "%NTP is not enabled."):
            text = (FIXTURES / "docs/cisco_xe/xe-health/ntp_status.out").read_text()
            after = cisco("cisco_ios", healthy=True, edits={"ntp_status": [(text, status)]})
            self.assert_worse(unit(), after, "ntp_status")

    def test_review_peer_selection(self):
        for profile in ("cisco_ios", "cisco_xe", "cisco_nxos"):
            normal = cisco(profile, healthy=True)
            a, b = deepcopy(normal), deepcopy(normal)
            for i, data in enumerate((a, b)):
                for j, peer in enumerate(data["ntp"]["peers"]):
                    peer.update(selected=j == 1 - i, reachable=j != i)
                data.update(verdict="fault_found", findings=[{"query": "ntp_associations",
                                                              "rule": "ntp_peer_unreachable"}])
            self.assert_worse(a, b, "ntp_associations")
            if profile == "cisco_nxos":
                lost = deepcopy(normal)
                for peer in lost["ntp"]["peers"]:
                    peer["selected"] = False
                lost["ntp"]["synchronized"] = False
                lost.update(verdict="fault_found", findings=[{"query": "ntp_associations",
                                                               "rule": "ntp_not_synchronized"}])
                self.assert_worse(normal, lost, "ntp_associations")

    def test_review_c9800(self):
        def pair(**changes):
            return cisco("cisco_xe", healthy=True, ha=True, edits=changes)

        normal = pair()
        down = pair(c9800_redundancy=[("Communications = Up", "Communications = Down")])
        self.assert_worse(normal, down, "c9800_redundancy")
        self.cli(down, normal, 0)
        self.cli(down, down, 0)
        second = ("532d     1      V02     Ready", "532d     1      V02     Failed")
        self.assert_worse(pair(c9800_chassis_rmi=[("Ready", "Failed")]), pair(c9800_chassis_rmi=[second]),
                          "c9800_chassis_rmi")
        lost = deepcopy(normal)
        lost["ha"]["redundancy"]["processors"].pop()
        self.cli(normal, lost, 1)
        swapped = deepcopy(normal)
        for processor in swapped["ha"]["redundancy"]["processors"]:
            processor["slot"] = 3 - processor["slot"]
        for member in swapped["ha"]["chassis"]:
            member.update(local=not member["local"], role="Standby" if member["local"] else "Active")
        self.cli(normal, swapped, 0)
        upgrade = deepcopy(normal)
        upgrade["identity"]["os_version"] = "17.9.2"
        for processor in upgrade["ha"]["redundancy"]["processors"]:
            processor["version"] = "17.9.2"
        self.cli(normal, upgrade, 0)

    def test_bad_first_row_keeps_later_evidence(self):
        for before, query, path, changes in (
                (forti(), "sdwan_health", "chain.links.sdwan", {"packet_loss": 20}),
                (switch(pair=True), "fans", "fans", {"state": "Failed"}),
                (ruckus(mesh=True), "access_points", "chain.access_points", {"approved": False}),
                (cisco("cisco_xe", healthy=True, ha=True), "c9800_chassis_rmi", "ha.chassis", {"state": "Failed"})):
            with self.subTest(query=query):
                after = deepcopy(before)
                table = diff.at(after, path)
                table[1].update(changes)
                diff.at(before, path)[0] = None
                self.assert_worse(before, after, query)
                self.assertNotIn("improved", self.cli(after, before, 1, human=True))

    def test_partial_after_keeps_link_and_member_losses(self):
        baseline = ruckus(mesh=True)
        lost = ruckus(mesh=True, member_edits={"2": [("PhysicalLink= Up 1000Mbps full", "PhysicalLink= Down")],
                                               "3": [("PoE Mode=", "Other=")]})
        self.assert_worse(baseline, lost, "access_points")
        self.assertNotIn("improved", self.cli(lost, baseline, 0, human=True))
        before = forti()
        after = with_gap(before, "sdwan_health")
        after["chain"]["links"]["sdwan"].pop(0)
        self.assertIn("removed", self.cli(before, after, 1, human=True))

    def test_one_dead_member_one_change(self):
        changes = self.cli(forti(), forti(down=True), 1)["changes"]
        self.assertEqual([(r["change"], r.get("seq")) for r in changes], [("worse", 1)])

    def test_missing_speed_or_role_is_not_recovery(self):
        data = ruckus(mesh=True, member_edits={"2": [("Status= Disabled", "Status= Mesh AP")]})
        missing = deepcopy(data)
        missing["chain"]["access_points"][1]["mesh"] = None
        self.assertNotIn("improved", self.cli(data, missing, 1, human=True))
        after = deepcopy(data)
        after["chain"]["ethernet"]["ports"][0]["speed"] = "HIDDEN\x1b[31m"
        text = self.cli(data, after, 1, human=True)
        self.assertNotIn("HIDDEN", text)
        self.assertIn("gap (speed)", text)

    def test_ntp_reachable_counts(self):
        before = forti()
        after = deepcopy(before)
        servers = after["chain"]["ntp"]["servers"]
        servers.pop(0)
        self.assertIn("reachable x2 -> reachable x1", self.cli(before, after, 1, human=True))
        self.cli(after, before, 0)
        servers[:] = [s for s in servers if s["server"] != servers[0]["server"]]
        self.assertIn("removed", self.cli(before, after, 1, human=True))

    def test_unassessed_samples_and_counters(self):
        for data, path, field in (
                (cisco("cisco_ios", healthy=True), "cpu", "five_minutes_percent"),
                (cisco("cisco_xe", healthy=True), "memory.Processor", "used_percent"),
                (cisco("cisco_nxos", healthy=True), "system_resources.cpu_percent", "user"),
                (forti(), "chain.sessions", "memory_tension_drop"),
                (ruckus(), "chain.resources.memory", "used_percent")):
            with self.subTest(path=path):
                after = deepcopy(data)
                sample = diff.at(after, path)
                self.assertIn(field, sample)
                sample[field] = 99
                self.assertEqual(self.cli(data, after, 0), self.cli(data, data, 0))

    def test_unassessed_ruckus_poe_and_signal(self):
        data = ruckus(mesh=True)
        after = ruckus(mesh=True, member_edits={"2": [("802.3at", "802.3af")]},
                       edits={"mesh_topology": [("Uplink= 36", "Uplink= 18")]})
        self.assertFalse(self.cli(data, after, 0)["changes"])

    def test_exos_summary_still_above_limit(self):
        def high(free):
            return switch(edits={"memory": [("695228", str(free)), ("286084", str(981312 - free))]})

        self.assertIn("still faulty", self.cli(high(52429), high(94372), 1, human=True))

    def test_ios_peer_address_is_identity(self):
        before = cisco("cisco_ios", healthy=True)
        after = deepcopy(before)
        after["ntp"]["peers"][0]["address"] = "192.0.2.90"
        self.assertIn("removed", self.cli(before, after, 1, human=True))

    def test_enable_ntp_while_unsynchronized(self):
        source = (FIXTURES / "docs/cisco_xe/xe-health/ntp_status.out").read_text()
        disabled, waiting = [
            cisco("cisco_xe", healthy=True, edits={"ntp_status": [(source, text)]})
            for text in ("%NTP is not enabled.", "Clock is unsynchronized, stratum 16, no reference clock")]
        self.assert_worse(waiting, disabled, "ntp_status")
        self.assertEqual(["still faulty"], [r["change"] for r in self.cli(disabled, waiting, 0)["changes"]])

    def test_unassessed_fabric_tables(self):
        base = fabric()
        after = deepcopy(base)
        after["khi_resource_scaling"].reverse()
        after["log_messages"]["untrusted_device_output"] = "different log"
        after["port_errors_all"]["ports"] += 1
        self.assertFalse(self.cli(base, after, 0)["changes"])
        self.assertNotIn("port_state", base)

    def test_unassessed_sdwan_metrics(self):
        base = forti()
        after = deepcopy(base)
        after["chain"]["links"]["sdwan"][0].update(latency=1000, jitter=500)
        self.assertFalse(self.cli(base, after, 0)["changes"])

    def test_usage_and_file_errors(self):
        run = subprocess.run([sys.executable, "-B", SCRIPT, "--help"], text=True, capture_output=True)
        self.assertEqual(run.returncode, 0)
        self.assertFalse(run.stderr)
        unbuffered = subprocess.run([sys.executable, "-u", "-B", SCRIPT, "--help"], text=True, capture_output=True)
        self.assertEqual(unbuffered.returncode, 0)
        self.assertFalse(unbuffered.stderr)
        self.assertEqual(unbuffered.stdout, run.stdout)
        for code in ("0 no worsening", "1 worsening", "2 invalid"):
            self.assertIn(code, " ".join(run.stdout.split()))
        run = subprocess.run([sys.executable, "-B", SCRIPT, "absent", "absent"], text=True, capture_output=True)
        self.assertEqual(run.returncode, 2)
        self.assertIn("cannot read file", run.stderr)


if __name__ == "__main__":
    unittest.main()
