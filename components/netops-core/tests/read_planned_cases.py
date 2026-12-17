"""Inputs and stand-in services of the planned-read tests (shared with the one-off parity capture against the
original reader of the role). The stand-ins are deterministic; they replace the services the reader is handed
(table registry, joins, device reads), never the reader itself."""

from types import SimpleNamespace


def auth(profile, alias="t1", *, enabled=("route_table",), inventory=None):
    return SimpleNamespace(alias=alias, ssh_platform=profile, device_types=("switch",), enabled_queries=tuple(enabled),
                           read_inventory=inventory if inventory is not None else {"switches": ["S1"]},
                           host="192.0.2.1", port=22, locate_read_limit=3)


def simplify(value):
    if callable(value):
        return "<fn>"
    if isinstance(value, SimpleNamespace):
        return value.alias
    if isinstance(value, dict):
        return {key: simplify(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [simplify(item) for item in value]
    return value


RECORDS = {
    "mac_entry": [{"mac": "aa", "vlan": 10}, {"mac": "bb", "vlan": 20}],
    "route": [{"prefix": "198.51.100.0/24", "hop": "1"}, {"prefix": "198.51.100.0/25", "hop": "2"}],
    "vlan": [{"vlan_id": 10, "name": "users"}],
}


def _result(profile, query, table, parameters=None):
    return {"status": "ok", "ok": True, "table": table, "records": [dict(row) for row in RECORDS.get(table, [{"id": 1}])],
            "sources": [{"query": query}], "unparsed": [], "warnings": [],
            "coverage": {"complete": True, "parsed_records": 1}, "profile": profile}


# (profile, table, managed) -> (query, parameters); a missing entry is ("generic_" + table, {})
REQUESTS = {
    ("fortinet", "mac_entry", False): ("bridge_mac", {}),
    ("fortinet", "dhcp_binding", False): ("leases", {}),
    ("fortinet", "arp", False): (None, {}),
    ("fortinet", "lldp_neighbor", True): (None, {"managed_switch": "S1"}),
    ("fortinet", "port_vlan", True): ("port_vlan_q", {"switch": "S1"}),
    ("fortinet", "lldp_outside", True): (None, {"managed_switch": "S1", "outside": True}),
    ("cisco_ios", "route", False): ("route_table", {}),
    ("cisco_ios", "ip_interface", False): ("ip_interface", {}),
    ("cisco_ios", "unknown", False): (None, {}),
}

READ_QUERIES = {
    "cisco_ios": {"route_table": SimpleNamespace(command="show ip route"),
                  "route_lookup": SimpleNamespace(command="show ip route {address}")},
    "fortinet": {"bridge_mac": SimpleNamespace(command="get switch mac-address list")},
}


class Services:
    """The services of `switch_table_data` (K) and the module attributes the original reader looks up."""

    def __init__(self):
        self.calls = []
        self.read_queries = READ_QUERIES
        self.tables = SimpleNamespace(
            request=self.request, parse=self.parse, literal=lambda ip: ("ipv4", ip),
            longest_prefix=self.longest_prefix, MANAGED_READERS={"lldp_neighbor": self.managed_lldp, "lldp_outside": self.managed_lldp},
            managed_sources=self.managed_sources, vlan=lambda name: name)
        self.port_errors = SimpleNamespace(
            SUMMARY_MODES=("counts", "changes"), key=self.counters_key, _key=self.counters_key,
            decode_baseline=self.decode_baseline, shape=self.shape, read=self.read_counters)
        self.port_vlan = SimpleNamespace(read=self.port_vlan_read, join_vlans=self.join_vlans)
        self.ip_interfaces = SimpleNamespace(join=self.join_ip)
        self.families = ()

    def log(self, name, *args):
        self.calls.append([name, *simplify(args)])

    # the table registry
    def request(self, profile, table, vlan_id=None, mac=None, ip=None, device_types=None, interface=None,
                managed_switch=None, vr=None, vrf=None, address_family=None, enabled_queries=None):
        self.log("tables.request", profile, table, vlan_id, mac, ip, interface, managed_switch, vr, vrf,
                 address_family, enabled_queries)
        query, parameters = REQUESTS.get((profile, table, managed_switch is not None), ("generic_" + table, {}))
        if table == "route" and vr == "lookup":
            query = "route_lookup"
        filters = {}
        if table == "mac_entry" and mac is not None:
            filters["mac"] = mac
        if table == "mac_entry" and vlan_id is not None:
            filters["vlan"] = vlan_id
        return query, dict(parameters), filters

    def parse(self, profile, table, query, text, status=None, **options):
        self.log("tables.parse", profile, table, query, text, status)
        return {"status": status, "ok": False, "table": table, "records": [], "sources": [], "unparsed": [],
                "warnings": [], "coverage": {"complete": False, "parsed_records": 0}, "profile": profile}

    def longest_prefix(self, records, address):
        self.log("tables.longest_prefix", records, address)
        return records[-1:]

    def managed_sources(self, table, serial, inventory):
        self.log("tables.managed_sources", table, serial, inventory)
        if serial not in inventory.get("switches", ()):
            raise ValueError("managed_switch is not an enrolled FortiSwitch serial")
        return [{"query": "managed_switch_lldp", "parameters": {}}]

    def managed_lldp(self, auth, parameters, read):
        self.log("managed_reader", auth, parameters)
        if parameters.get("outside"):
            return read("not_planned", "lldp_neighbor", None)
        return read("managed_switch_lldp", "lldp_neighbor")

    # the counters
    def counters_key(self, alias, profile, interface, managed_switch):
        self.log("port_errors.key", alias, profile, interface, managed_switch)
        return "%s|%s|%s|%s" % (alias, profile, interface, managed_switch)

    def decode_baseline(self, baseline, key):
        self.log("port_errors.decode_baseline", baseline, key)
        return {"baseline": baseline, "key": key}

    def shape(self, result, key, previous, summary):
        self.log("port_errors.shape", result["table"] if "table" in result else None, key, previous, summary)
        return {**result, "shaped": [key, previous, summary]}

    def read_counters(self, auth, interface, reader):
        self.log("port_errors.read", auth, interface)
        return {**reader(auth, auth.ssh_platform, "interface_counters", "interface_errors", None), "counters": True}

    # the joins
    def port_vlan_read(self, auth, reader, interface):
        self.log("port_vlan.read", auth, interface)
        return {**reader("port_vlan_q", "port_vlan"), "via": "port_vlan"}

    def join_vlans(self, auth, result, reader):
        self.log("port_vlan.join_vlans", auth)
        return {**result, "vlan_join": reader("vlans", "vlan")["records"]}

    def join_ip(self, profile, result, enabled, reader):
        self.log("ip_interfaces.join", profile, enabled)
        return {**result, "ip_join": reader("arp_q", "arp")["records"]}

    # the device reads
    def normalized_query(self, auth, profile, query, table, parameters=None):
        self.log("normalized_query", auth, profile, query, table, parameters)
        return _result(profile, query, table, parameters)

    # the Fortinet readers
    def read_mac(self, auth, reader):
        self.log("read_mac", auth)
        return {**reader("bridge_mac_table", "mac_entry", {"switch": "S1"}), "mac_scope": "all"}

    def read_leases(self, auth, interface, reader):
        self.log("read_leases", auth, interface)
        return {**reader({"interface": interface}), "leases": True}

    def read_vlan(self, auth, parameters, reader):
        self.log("read_vlan", auth, parameters)
        return {**reader("port_vlan_q", "port_vlan", {"switch": "S1"}), "managed_vlan": True}

    def supported_tables(self):
        self.log("supported_tables")
        return ["interface", "lldp_neighbor"]


# name -> (profile, keyword arguments of the table read)
SWITCH_CASES = {
    "ft_mac_all": ("fortinet", {"table": "mac_entry"}),
    "ft_mac_filtered": ("fortinet", {"table": "mac_entry", "mac": "bb", "vlan_id": 20}),
    "ft_dhcp": ("fortinet", {"table": "dhcp_binding", "interface": "port1"}),
    "ft_unsupported": ("fortinet", {"table": "arp"}),
    "ft_managed": ("fortinet", {"table": "lldp_neighbor", "managed_switch": "S1"}),
    "ft_managed_not_enrolled": ("fortinet", {"table": "lldp_neighbor", "managed_switch": "S9"}),
    "ft_managed_outside_plan": ("fortinet", {"table": "lldp_outside", "managed_switch": "S1"}),
    "ft_port_vlan_managed": ("fortinet", {"table": "port_vlan", "managed_switch": "S1"}),
    "ft_port_vlan_unmanaged": ("fortinet", {"table": "port_vlan"}),
    "ft_plain": ("fortinet", {"table": "interface"}),
    "ft_counters": ("fortinet", {"table": "interface_errors", "interface": "port1", "summary": "counts"}),
    "ios_unsupported": ("cisco_ios", {"table": "unknown"}),
    "ios_vlan_join": ("cisco_ios", {"table": "vlan"}),
    "ios_ip_interface": ("cisco_ios", {"table": "ip_interface"}),
    "ios_route_longest": ("cisco_ios", {"table": "route", "ip": "198.51.100.3"}),
    "ios_route_lookup": ("cisco_ios", {"table": "route", "ip": "198.51.100.3", "vr": "lookup"}),
    "ios_port_vlan": ("cisco_ios", {"table": "port_vlan", "interface": "Gi0/1"}),
    "ios_counters": ("cisco_ios", {"table": "interface_errors", "interface": "Gi0/1", "baseline": "b64",
                                   "summary": "changes"}),
    "ios_bad_summary": ("cisco_ios", {"table": "interface_errors", "summary": "bogus"}),
    "ios_baseline_wrong_table": ("cisco_ios", {"table": "route", "baseline": "b64"}),
}


# ---- planned step (run_planned vs the original `_execute_planned_read`)

def _item(query, required=True):
    return {"profile": "cisco_ios", "query": query, "parameters": {}, "transport": "ssh", "required": required}


PLANNED_SOURCES = [_item("route_table"), _item("arp", required=False)]

# name -> (cost, sources, behaviour of the reader)
PLANNED_CASES = {
    "ok_all": (2, PLANNED_SOURCES, "ok_all"),
    "ok_required_only": (2, PLANNED_SOURCES, "ok_required"),
    "required_missing": (2, PLANNED_SOURCES, "ok_none"),
    "failed_result_unchecked": (2, PLANNED_SOURCES, "failed_result"),
    "charge_within_cost": (2, PLANNED_SOURCES, "charge_two"),
    "charge_over_cost": (1, PLANNED_SOURCES, "charge_two"),
    "refusal_swallowed": (1, PLANNED_SOURCES, "charge_two_swallowed"),
    "reader_fails": (3, PLANNED_SOURCES, "fails_after_charge"),
    "sessions_counted": (2, PLANNED_SOURCES, "sessions"),
    "deadline_after_read": (2, PLANNED_SOURCES, "deadline"),
    "no_sources": (2, [], "ok_all"),
    "zero_cost": (0, PLANNED_SOURCES, "ok_all"),
    "bool_cost": (True, PLANNED_SOURCES, "ok_all"),
}


class Budget:
    def __init__(self):
        self.sessions = 5
        self.expired = False
        self.began = 0

    def begin_read(self):
        self.began += 1

    def remaining(self):
        if self.expired:
            raise TimeoutError("overview deadline elapsed")
        return 1.0


def planned_reader(behaviour, sources, budget, current):
    """The reader of a planned step; `current()` returns the (allowed, used, counter) published to it."""
    def read(arguments):
        allowed, used, counter = current()
        if behaviour in ("ok_all", "sessions", "deadline", "fails_after_charge", "charge_two", "charge_two_swallowed"):
            used.extend(dict(item) for item in sources)
        elif behaviour == "ok_required":
            used.extend(dict(item) for item in sources if item["required"])
        if behaviour == "sessions":
            budget.sessions += 2
        if behaviour == "deadline":
            budget.expired = True
        if behaviour in ("charge_two", "charge_two_swallowed"):
            try:
                counter.charge()
                counter.charge()
            except Exception:
                if behaviour == "charge_two":
                    raise
                return {"ok": False, "status": "refused"}
        if behaviour == "fails_after_charge":
            counter.charge()
            raise RuntimeError("device failed")
        if behaviour == "failed_result":
            return {"ok": False, "status": "x"}
        return {"ok": True, "records": [1], "allowed": len(allowed)}
    return read


def outcome(call):
    """('result', value) or ('error', type name, message, commands sent by the failed step or None)."""
    try:
        return ["result", call()]
    except Exception as error:
        return ["error", type(error).__name__, str(error), getattr(error, "planned_commands", None)]


# ---- the Fortinet decisions inside the role's reads (P/ft planned.py vs the original functions)

STATUS_NOVDOM = "Version: FortiGate-60F v8.0.2,build0251\nVirtual domain configuration: disable\n"
STATUS_MULTI = "Version: FortiGate-60F v8.0.2,build0251\nVirtual domain configuration: multiple\nCurrent virtual domain: root\n"
STATUS_NOMODE = "Version: FortiGate-60F v8.0.2,build0251\n"
SERIAL = "S124EPTW19000001"

# name -> (status text, query, inventory, result of the overview read)
PLANNED_SSH_CASES = {
    "novdom_ok": (STATUS_NOVDOM, "interface", {}, {"ok": True, "records": [1]}),
    "novdom_failed": (STATUS_NOVDOM, "interface", {}, {"ok": False, "status": "x"}),
    "multi_user_devices": (STATUS_MULTI, "user_devices", {"diagnostic_vdoms": ["root"]}, {"ok": True}),
    "multi_other": (STATUS_MULTI, "interface", {"diagnostic_vdoms": ["root"]}, {"ok": True, "records": [1]}),
    "unverified": (STATUS_NOMODE, "interface", {}, {"ok": True}),
    "multi_not_enrolled": (STATUS_MULTI, "interface", {}, {"ok": True}),
    "membership": (STATUS_MULTI, "interface", {"diagnostic_vdoms": ["root"]},
                   {"ok": True, "records": [1], "interface_vdoms": {"port1": "root"}}),
}

# name -> (table, query, parameters, output, scope found by the read)
MANAGED_CASES = {
    "lldp_ok": ("lldp_neighbor", "managed_switch_lldp", {"managed_switch": SERIAL},
                "Managed Switch : %s 0\n Vdom: root\n" % SERIAL, {"vdom": "root"}),
    "lldp_other_switch": ("lldp_neighbor", "managed_switch_lldp", {"managed_switch": SERIAL},
                          "Managed Switch : S124EPTW19000002 0\n Vdom: root\n", {"vdom": "root"}),
    "lldp_no_serial": ("lldp_neighbor", "managed_switch_lldp", {},
                       "Managed Switch : %s 0\n Vdom: root\n" % SERIAL, {"vdom": "root"}),
    "lldp_two_switches": ("lldp_neighbor", "managed_switch_lldp", {"managed_switch": SERIAL},
                          "Managed Switch : %s 0\nManaged Switch : %s 1\n Vdom: root\n" % (SERIAL, SERIAL),
                          {"vdom": "root"}),
    "lldp_other_vdom": ("lldp_neighbor", "managed_switch_lldp", {"managed_switch": SERIAL},
                        "Managed Switch : %s 0\n Vdom: other\n" % SERIAL, {"vdom": "root"}),
    "lldp_no_scope": ("lldp_neighbor", "managed_switch_lldp", {"managed_switch": SERIAL},
                      "Managed Switch : %s 0\n Vdom: root\n" % SERIAL, None),
    "stats_ok": ("interface", "managed_switch_port_stats", {"managed_switch": SERIAL},
                 "%s:\n Vdom: root\n" % SERIAL, {"vdom": "root"}),
    "stats_other_switch": ("interface", "managed_switch_port_stats", {"managed_switch": SERIAL},
                           "S124EPTW19000002:\n Vdom: root\n", {"vdom": "root"}),
    "other_query": ("interface", "managed_switch_port_status", {"managed_switch": "bad"},
                    "nothing to see\n", {"vdom": "root"}),
}

STP_OFF = "Spanning-tree is not enabled at global level\n"
# name -> (query, output, rc) of a local FortiGate table read
STP_CASES = {
    "empty_rc0": ("local_stp_ports", "", 0),
    "empty_rc1": ("local_stp_ports", "", 1),
    "not_applicable_rc0": ("local_stp_ports", STP_OFF, 0),
    "not_applicable_rc1": ("local_stp_ports", STP_OFF, 1),
    "not_applicable_none": ("local_stp_ports", STP_OFF, None),
    "not_applicable_other_query": ("local_ports", STP_OFF, 0),
    "listing": ("local_stp_ports", "port1 forwarding\n", 0),
    "other_query": ("local_ports", "", 1),
}

CAPTURE_LIMIT = 100
SWITCH_VLANS = "VLAN 10\n"
LOCAL_SWITCH_CASES = {
    "companion_ok": (SWITCH_VLANS, "port1 up\n", 0),
    "companion_unreadable": (SWITCH_VLANS, "port1 up\n", 1),
    "too_large": (SWITCH_VLANS, "x" * 100 + "\n", 0),
}

# name -> (status text, table, command, output of the device): the location read of a FortiGate
def _redrawn(command):
    return command[:12] + "XY\b\b" + command[12:] + "\nLINE1\nLINE2\n"


LOCATE_COMMAND = "get switch lldp neighbors-summary"
LOCATE_CASES = {
    "redrawn": (STATUS_NOVDOM, "interface", LOCATE_COMMAND, _redrawn(LOCATE_COMMAND)),
    "redrawn_leading_newlines": (STATUS_NOVDOM, "interface", LOCATE_COMMAND, "\r\n" + _redrawn(LOCATE_COMMAND)),
    "backspace_not_the_command": (STATUS_NOVDOM, "interface", LOCATE_COMMAND, "other\b\nLINE1\n"),
    "plain": (STATUS_NOVDOM, "interface", LOCATE_COMMAND, LOCATE_COMMAND + "\nLINE1\n"),
    "multi_vdom_enrolled": (STATUS_MULTI, "interface", LOCATE_COMMAND, "plain\nLINE1\n"),
    "unverified_scope": (STATUS_NOMODE, "interface", LOCATE_COMMAND, "plain\nLINE1\n"),
    "identity_table_unscoped": (STATUS_NOMODE, "identity", LOCATE_COMMAND, "hostname fw1\n"),
}

# the location of a host name (the resolution step in front of the wireless result)
RESOLVED = {"resolution": {"mac": "00:00:5e:00:53:01", "ip": "192.0.2.9"}, "missing": [], "endpoint": {"hostname": "h1"},
            "vantage": [{"v": "resolution"}]}
LOCATION_CASES = {
    "not_found": {"verdict": "not_found_in_checked_data", "coverage": {"complete": True}, "missing": [],
                  "vantage": [{"v": "wired"}]},
    "found": {"verdict": "found", "coverage": {"complete": True}, "missing": [{"x": 1}], "vantage": []},
}
LOCATE_LIMIT = 3
LOCATE_ATTEMPTS = 5


# ---- the REST client read of a planned step
REST_ENDPOINTS = ("/api/v2/monitor/wifi/client", "/api/v2/monitor/wifi/managed_ap", "/api/v2/monitor/user/device/query")
REST_QUERIES = ("client", "managed_ap", "device_identity")


def rest_clients_result(log):
    """The REST reader of the plugin: every GET asks `before_read`; the first and the last endpoint answer."""
    def read(auth, before_read=None):
        seconds = [before_read(auth, endpoint) for endpoint in REST_ENDPOINTS]
        log.append(["seconds", seconds])
        return {"ok": True, "records": [1], "sources": [{"endpoint": REST_ENDPOINTS[0]}, {"endpoint": REST_ENDPOINTS[2]}]}
    return read
