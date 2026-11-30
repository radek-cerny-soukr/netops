"""Replay discovery output at the transport boundary of Admin previews."""

from pathlib import Path

from netops_admin import endpoint_neighbors


FIXTURES = Path(__file__).parent / "fixtures" / "oneshot_endpoints"


def capture(name):
    return (FIXTURES / (name + ".out")).read_text(encoding="utf-8")


def replay(monkeypatch, device, answers):
    real_query = device.query

    def query(command):
        if command in answers:
            return answers[command]
        return real_query(command)

    monkeypatch.setattr(device, "query", query)


def replace_endpoint_on_recheck(monkeypatch, device, detail, switch):
    """Keep the approved endpoint through plan rebuilding, then expose a switch before the write."""
    read = device.query
    reads = []

    def query(command):
        if command == detail:
            reads.append(command)
            if len(reads) == 2:
                return switch
        return read(command)

    monkeypatch.setattr(device, "query", query)
    return reads


def ready(preview, port):
    assert preview["result"] == "ready", preview
    assert preview["endpoint_impact"] == port and preview["plan_sha256"]
    return preview["port_impact"]["neighbors"]


def identity(protocol, chassis_id, system_name, *capabilities):
    return endpoint_neighbors.identity(protocol, chassis_id, system_name, list(capabilities))


def refused(preview, code):
    assert preview["result"] == "rejected" and preview["reason_codes"] == [code], preview


STP_ROOT = """                   Root ID          Root    Hello  Max  Fwd
Instance     Priority    MAC addr   Cost    Time   Age  Dly  Root Port
----------   -------------------- --------- -----  ---  ---  ------------
MST0         32768 0000.5e00.5302         0    2    20  15   None
"""
GATEWAY = "198.51.100.1"
HARDWARE = "0000.5e00.5350"


def ios_route(prefix, descriptor):
    return (f"Routing entry for {prefix}\nKnown via \"static\", distance 1, metric 0\n"
            f"Routing Descriptor Blocks:\n  * {descriptor}\n      Route metric is 0, traffic share count is 1\n")


def nx_route(vrf, prefix, gateway, interface, protocol="static"):
    return (f'IP Route Table for VRF "{vrf}"\n'
            "'*' denotes best ucast next-hop\n"
            f"{prefix}, ubest/mbest: 1/0\n    *via {gateway}, {interface}, [1/0], 1d13h, {protocol}\n")


def nx_macs(hardware, port):
    return (" VLAN MAC Address Type age Secure NTFY Ports\n"
            "-----+-------------+-------+-----+-----+----+-------\n"
            f"* 30 {hardware} dynamic 1 F F {port}\n")


def safety_answers(platform, *, peer="192.0.2.36", port=None, interfaces=None):
    import json

    stp = "show spanning-tree root"
    result = {stp: STP_ROOT}
    if platform in ("ios", "iosxe"):
        result.update({
            "show ip route 0.0.0.0 0.0.0.0": "% Network not in table\n",
            "show ipv6 route ::/0": "% Route not found\n",
            "show ip interface brief": interfaces,
            f"show ip route {peer}": ios_route(f"{peer}/32", "directly connected, via Vlan99"),
            "show ip arp": ("Protocol  Address  Age (min)  Hardware Addr  Type  Interface\n"
                            "Internet 192.0.2.1 0 0000.5e00.5301 ARPA Vlan1\n"
                            f"Internet {peer} 0 0000.5e00.5301 ARPA Vlan99\n"),
        })
    elif platform == "nxos":
        for vrf in ("default", "management"):
            result[f"show ip route 0.0.0.0/0 vrf {vrf}"] = "Route not found\n"
            result[f"show ipv6 route ::/0 vrf {vrf}"] = "Route not found\n"
        result[f"show ip route {peer} vrf management"] = nx_route("management", f"{peer}/32", peer, "mgmt0", "direct")
        result[f"show ip arp {peer} vrf management"] = (
            "IP ARP Table\nTotal number of entries: 1\nAddress Age MAC Address Interface Flags\n"
            f"{peer} 00:00:01 0000.5e00.5301 mgmt0\n")
        result["show mac address-table address 0000.5e00.5301"] = nx_macs("0000.5e00.5301", "Eth1/9")
        result[f"show mac address-table count interface {port}"] = "Total Address Count: 0\n"
    elif platform == "junos":
        result = {"show spanning-tree interface | no-more": "Spanning-tree is not enabled at global level.\n"}
        for prefix in ("0.0.0.0/0", "::/0"):
            result[f"show route {prefix} exact | display json | no-more"] = json.dumps({
                "route-information": [{"attributes": {"xmlns": "http://xml.juniper.net/junos/26.2R0/junos-routing"}}]
            })
        result[f"show arp no-resolve expiration-time hostname {peer} | no-more"] = "Total entries: 0\n"
    return result


def replay_check(monkeypatch, device, answers, *, discovery=None):
    read = device.check_query

    def check(command):
        if command in answers:
            return answers[command]
        if discovery is not None and command in discovery:
            return discovery[command]
        return read(command)

    monkeypatch.setattr(device, "check_query", check)
