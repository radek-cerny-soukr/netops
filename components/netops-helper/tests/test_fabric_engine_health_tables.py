"""Fabric Engine health, port error and PoE parsers on the recorded replies of four switches.

Captures: fixtures/fabric_engine/triage_9.3.1 (two virtual 5520-24T) and triage_9.3.3.0 (5320-48T-8XE, 4220-12P-4X),
see their PROVENANCE.md. Damaged and cut replies are derived from them here.
"""
import json
from pathlib import Path

import pytest

from netops_core.plugins.xt.read import fabric_engine_health_tables as health, fabric_engine_tables

FIXTURES = Path(__file__).parent / "fixtures/fabric_engine"
SWITCHES = {"node_a": "triage_9.3.1", "node_b": "triage_9.3.1",
            "hw_5320": "triage_9.3.3.0", "hw_4220": "triage_9.3.3.0"}
CAPTURES = {name: json.loads((FIXTURES / release / name / "index.json").read_text(encoding="utf-8"))
            for name, release in SWITCHES.items()}
PARSERS = {
    "khi_performance_cpu": health.performance_cpu, "khi_performance_memory": health.performance_memory,
    "khi_resource_scaling": health.resource_scaling, "sys_info_power": health.power_supplies,
    "sys_info_fan": health.fans, "temperature": health.temperatures, "port_errors": health.port_errors,
    "port_errors_all": health.port_errors, "poe_port": health.poe_ports, "poe_main": health.poe_main,
    "poe_power_measurement": health.poe_power,
}
LOW_CPU = json.loads((FIXTURES / "hw-5320-cpu-9.3.3.0.json").read_text(encoding="utf-8"))["khi_performance_cpu"]
CASES = [(switch, query) for switch, captures in CAPTURES.items() for query in PARSERS if query in captures]
NO_POE = [case for case in CASES if case[1].startswith("poe_") and case[0] != "hw_4220"]
TABLES = [case for case in CASES if case not in NO_POE]
# These replies carry no closing line, so a cut between two rows needs the transport or the port list.
OPEN_ENDED = {"sys_info_power", "sys_info_fan", "temperature", "port_errors", "port_errors_all"}


def text(switch, query):
    return CAPTURES[switch][query]["text"]


def read(switch, query):
    records, unknown, coverage = PARSERS[query](text(switch, query))
    assert not unknown and coverage["complete"], (unknown, coverage)
    return records


def port_names(switch):
    state = text(switch, "port_state")
    rows, unknown, coverage = fabric_engine_tables.parse("port_state", state, {}, normalize_mac=str)
    assert coverage["complete"] and not unknown
    return [row["name"] for row in rows if row["name"] != "mgmt"]


def test_the_measured_replies_cover_every_parser():
    assert len(CASES) == 40
    assert {query for _, query in TABLES} == set(PARSERS)


@pytest.mark.parametrize("switch, query", CASES)
def test_recorded_reply_is_complete_in_the_shared_shape(switch, query):
    records, unknown, coverage = PARSERS[query](text(switch, query))
    assert unknown == []
    assert coverage["complete"] is True
    assert coverage["parsed_records"] == len(records)
    _, _, shared = fabric_engine_tables.parse("port_state", text(switch, "port_state"), {}, normalize_mac=str)
    assert coverage.keys() - {"applicable"} == shared.keys()


def test_cpu():
    assert read("hw_5320", "khi_performance_cpu") == [{
        "slot": 1, "current_percent": 4, "average_5_minutes_percent": 4, "high_water_5_minutes_percent": 11,
        "high_water_5_minutes_at": "12/21/26 22:02:02"}]
    assert [read(switch, "khi_performance_cpu")[0]["current_percent"] for switch in SWITCHES] == [13, 15, 4, 6]


def test_a_high_water_mark_below_ten_percent_is_read():
    """The switch pads the number to two characters: `11 (` and `7  (`."""
    assert "         5-minute high water mark: 7  (12/25/26 13:17:17)\n" in LOW_CPU["text"]
    records, unknown, coverage = health.performance_cpu(LOW_CPU["text"])
    assert records == [{"slot": 1, "current_percent": 7, "average_5_minutes_percent": 4,
                        "high_water_5_minutes_percent": 7, "high_water_5_minutes_at": "12/25/26 13:17:17"}]
    assert unknown == [] and coverage["complete"] is True


def test_the_padded_high_water_mark_accepts_no_cut_or_shifted_line():
    text, mark = LOW_CPU["text"], "7  (12/25/26 13:17:17)"
    for end in range(len(text)):
        assert not health.performance_cpu(text[:end])[2]["complete"], end
    for damaged in ("", "7", "7  ", "7  (", "7  (12/25/26", "7  (12/25/26 13:17:17", "(12/25/26 13:17:17)",
                    "7(12/25/26 13:17:17)", "7 7 (12/25/26 13:17:17)", "101 (12/25/26 13:17:17)",
                    "7  (12/25/26 13:17:17) 4"):
        records, unknown, coverage = health.performance_cpu(text.replace(mark, damaged))
        assert unknown == [{"line": 7}] and not coverage["complete"], damaged
        assert "high_water_5_minutes_percent" not in records[0]


def test_memory_with_and_without_the_longer_high_water_marks():
    virtual, = read("node_a", "khi_performance_memory")
    assert (virtual["used_kb"], virtual["free_kb"], virtual["current_percent"]) == (1445220, 582544, 71)
    assert virtual["average_1_hour_percent"] == 0 and "high_water_1_hour_percent" not in virtual
    assert read("hw_4220", "khi_performance_memory") == [{
        "slot": 1, "used_kb": 925832, "free_kb": 1103944, "current_percent": 45,
        "average_5_minutes_percent": 45, "high_water_5_minutes_percent": 45,
        "average_10_minutes_percent": 45, "high_water_10_minutes_percent": 45,
        "average_1_hour_percent": 45, "high_water_1_hour_percent": 45,
        "average_1_day_percent": 45, "high_water_1_day_percent": 45,
        "average_1_month_percent": 44, "average_1_year_percent": 0}]


@pytest.mark.parametrize("switch", SWITCHES)
def test_resource_scaling_sections(switch):
    rows = read(switch, "khi_resource_scaling")
    sections = [row["section"] for row in rows]
    assert {name: sections.count(name) for name in sections} == {
        "SPBM nodes": 1, "BMACs": 4, "ISIS": 4, "Services": 6, "Services - IP multicast": 3}


def test_resource_scaling_values():
    rows = {row["resource"]: row for row in read("hw_4220", "khi_resource_scaling")}
    assert rows["Private VLANs"] == {"section": "Services", "resource": "Private VLANs", "current": 1, "maximum": 5,
                                     "available": 4, "usage_percent": 20}
    assert rows["VIST virtual BMACs"] == {"section": "BMACs", "resource": "VIST virtual BMACs", "current": 0,
                                          "maximum": None, "available": None, "usage_percent": None}
    assert rows["MCoSPB source BMACs"]["maximum"] == 128
    assert rows["Multicast ingress streams (received on UNI)"]["maximum"] == 64


def test_no_missing_line_of_the_performance_and_scaling_replies_looks_complete():
    """Every line with a value counts, also one in the middle of the reply. Rulers and empty lines carry nothing."""
    for switch in SWITCHES:
        for query in ("khi_performance_memory", "khi_resource_scaling"):
            lines = text(switch, query).splitlines(keepends=True)
            for index, line in enumerate(lines):
                if content(line):
                    shortened = "".join([*lines[:index], *lines[index + 1:]])
                    assert not PARSERS[query](shortened)[2]["complete"], (switch, line)


@pytest.mark.parametrize("averages, marks, complete", [
    # The vendor's example: a day has not passed yet, so there is no mark of the day.
    ({"1-Day": 76}, ("10-minute", "1-Hour"), True), ({"1-Day": 76}, ("10-minute",), False),
    ({"1-Day": 76, "1-Month": 44, "1-Year": 40}, ("10-minute", "1-Hour", "1-Day", "1-Month"), True),
    ({"1-Day": 76, "1-Month": 44, "1-Year": 40}, ("10-minute", "1-Hour", "1-Day"), False),
])
def test_a_high_water_mark_is_required_once_its_period_has_passed(averages, marks, complete):
    rows = ["Slot:1", "Used: 6259174 (KB)", "Free: 1914190 (KB)", "Current utilization: 76 %"]
    for period in ("5-minute", "10-minute", "1-Hour", "1-Day", "1-Month", "1-Year"):
        value = averages.get(period, 76 if period in ("5-minute", "10-minute", "1-Hour") else 0)
        rows.append(f"{period} average utilization: {value} %")
        if period in ("5-minute", *marks):
            rows.append(f"{period} high water mark: 80 (%)")
    reply = "\n".join([*rows, "SMLT socket buffer memory usage 0 KB on 0 blocks", ""])
    records, unknown, coverage = health.performance_memory(reply)
    assert len(records) == 1 and not unknown and coverage["complete"] is complete


def test_power_supplies():
    assert read("hw_5320", "sys_info_power") == [{
        "supply": 1, "type": "AC", "input_voltage": "110/220", "serial": None, "part_number": None, "status": "UP",
        "max_watts": 90, "airflow": "left-right", "hardware_revision": None}]
    assert read("hw_4220", "sys_info_power")[0]["max_watts"] == 370
    columns = ("supply", "serial", "part_number", "status", "max_watts", "hardware_revision")
    assert [tuple(row[name] for name in columns)
            for row in read("node_a", "sys_info_power")] == [
        (1, None, "XN-ACPWR-1100W-FB", "UP", 1100, "02"), (2, None, "XN-ACPWR-1100W-FB", "UP", 1100, "02")]


def test_a_failed_supply_keeps_its_status():
    records, unknown, coverage = health.power_supplies(text("node_a", "sys_info_power").replace("UP  ", "DOWN", 1))
    assert not unknown and coverage["complete"]
    assert [row["status"] for row in records] == ["DOWN", "UP"]


def test_unmeasured_power_readings_are_reported():
    reply = text("node_a", "sys_info_power") + "PS#1             230.0      54.0             1.0        2.0\n"
    records, unknown, coverage = health.power_supplies(reply)
    assert len(records) == 2 and unknown == [{"line": len(reply.splitlines())}] and not coverage["complete"]


def test_zero_rpm_with_status_ok():
    assert read("hw_4220", "sys_info_fan") == [
        {"tray": 1, "unit": 1, "speed": "LOW", "rpm": 0, "airflow": "L2R", "status": "OK"}]
    assert [row["rpm"] for row in read("hw_5320", "sys_info_fan")] == [988, 967]


def test_board_sensor_rows_are_joined():
    assert read("hw_4220", "temperature") == [
        {"sensor": "MAIN BOARD 0", "temperature_c": 39, "warning_c": 64, "critical_c": 68,
         "rows": ["MAIN BOARD 0", "MAIN BOARD 2"]},
        {"sensor": "MAIN BOARD 1", "temperature_c": 43, "warning_c": 80, "critical_c": 84,
         "rows": ["MAIN BOARD 1", "MAIN BOARD 3"]},
        {"sensor": "AMBIENT 0", "temperature_c": 42, "warning_c": 65, "critical_c": 69,
         "rows": ["AMBIENT 0", "AMBIENT 1"]},
        {"sensor": "INTERNAL MAC", "temperature_c": 48, "warning_c": 100, "critical_c": 110, "rows": ["INTERNAL MAC"]}]
    assert [(row["sensor"], row["warning_c"], row["critical_c"]) for row in read("hw_5320", "temperature")] == [
        ("PSU 0", 72, 75), ("MAC 0", 70, 73), ("AMBIENT 0", 65, 68), ("INTERNAL MAC", 100, 110),
        ("PHY1", 100, 110), ("PHY2", 100, 110), ("PHY3", 100, 110)]


def test_joined_sensor_keeps_the_higher_reading():
    reply = text("hw_5320", "temperature").replace("PSU 1            50", "PSU 1            76")
    records, _, coverage = health.temperatures(reply)
    assert coverage["complete"] and records[0]["temperature_c"] == 76


def test_virtual_sensors_have_no_name_or_threshold():
    assert read("node_a", "temperature") == [
        {"sensor": None, "temperature_c": 0, "warning_c": None, "critical_c": None, "rows": []}] * 7


def test_sensor_without_its_critical_row_is_incomplete():
    lines = text("hw_5320", "temperature").splitlines(keepends=True)
    records, unknown, coverage = health.temperatures("".join(line for line in lines if "PSU 1" not in line))
    assert records[0]["critical_c"] is None and not unknown and not coverage["complete"]


@pytest.mark.parametrize("switch", SWITCHES)
def test_port_errors_cover_the_port_list(switch):
    ports = port_names(switch)
    records, unknown, coverage = health.port_errors(text(switch, "port_errors_all"), ports)
    assert [row["port"] for row in records] == ports and not unknown and coverage["complete"]
    shared, _, _ = fabric_engine_tables.parse("port_errors", text(switch, "port_errors_all"), {}, normalize_mac=str)
    assert records == shared


def test_port_error_values():
    rows = {row["port"]: row for row in read("hw_4220", "port_errors_all")}
    assert (rows["1/11"]["link_failures"], rows["1/11"]["discards"], rows["1/12"]["discards"]) == (1, 19, 995129)
    assert read("hw_4220", "port_errors") == [rows["1/11"]]


@pytest.mark.parametrize("switch, query", NO_POE)
def test_switch_without_poe(switch, query):
    records, unknown, coverage = PARSERS[query](text(switch, query))
    assert (records, unknown, coverage["complete"], coverage["applicable"]) == ([], [], True, False)


def test_poe_ports():
    records, unknown, coverage = health.poe_ports(text("hw_4220", "poe_port"), port_names("hw_4220"))
    assert not unknown and coverage["complete"] and coverage["applicable"]
    assert [row["port"] for row in records] == [f"1/{port}" for port in range(1, 13)]
    assert [row["port"] for row in records if row["status"] == "DeliveringPower"] == ["1/11"]
    assert records[10] == {"port": "1/11", "admin_status": "Enable", "status": "DeliveringPower",
                           "classification": "Class4", "limit_watts": 32.0, "priority": "Low", "fast_poe": False,
                           "perpetual_poe": False, "pd_detection": "802.3at and Legacy"}


def test_poe_main():
    assert read("hw_4220", "poe_main") == [{
        "available_watts": 124, "status": "NORMAL", "consumption_watts": 3, "usage_threshold_percent": 80,
        "pd_detect_type": "802.3at and Legacy", "power_source": "AC Only",
        "primary_power_status": "Present and operational", "redundant_power_status": "Not Present",
        "fast_poe": False, "perpetual_poe": False, "firmware_version": "1.0.1.9"}]


def test_poe_power():
    records, unknown, coverage = health.poe_power(text("hw_4220", "poe_power_measurement"), port_names("hw_4220"))
    assert not unknown and coverage["complete"] and len(records) == 12
    assert records[10] == {"port": "1/11", "voltage_v": 54.5, "current_ma": 57, "power_w": 3.1}


def content(line):
    """Neither empty, a ruler nor the execution time."""
    return line.strip(" -=*\n") and "Command Execution Time" not in line


@pytest.mark.parametrize("switch, query", TABLES)
def test_an_empty_line_changes_nothing(switch, query):
    lines = text(switch, query).splitlines(keepends=True)
    expected = PARSERS[query](text(switch, query))[0]
    for index in range(1, len(lines)):
        records, unknown, coverage = PARSERS[query]("".join([*lines[:index], "\n", *lines[index:]]))
        assert (records, unknown, coverage["complete"]) == (expected, [], True), index


@pytest.mark.parametrize("switch, query", CASES)
def test_a_reply_cut_inside_a_line_is_incomplete(switch, query):
    reply = text(switch, query)
    for end in range(len(reply)):
        if end == 0 or reply[end - 1] != "\n":
            assert not PARSERS[query](reply[:end])[2]["complete"], end


@pytest.mark.parametrize("switch, query", CASES)
def test_a_reply_cut_between_lines_is_incomplete(switch, query):
    lines = text(switch, query).splitlines(keepends=True)
    ports = port_names(switch) if query in {"port_errors_all", "poe_port", "poe_power_measurement"} else None
    accepted = []
    for end in range(len(lines)):
        # A cut that drops only rulers and empty lines loses no information.
        if any(content(line) for line in lines[end:]):
            reply = "".join(lines[:end])
            coverage = (PARSERS[query](reply, ports) if ports else PARSERS[query](reply))[2]
            if coverage["complete"]:
                accepted.append(end)
    if query in OPEN_ENDED - {"port_errors_all"}:
        # Known limit: the reply has no closing line. At least the first record must have been read.
        assert all(PARSERS[query]("".join(lines[:end]))[0] for end in accepted)
    else:
        assert accepted == []


@pytest.mark.parametrize("switch, query", CASES)
def test_a_damaged_line_is_reported(switch, query):
    lines = text(switch, query).splitlines(keepends=True)
    for index, line in enumerate(lines):
        if content(line):
            damaged = [*lines[:index], "?" + line.lstrip()[1:], *lines[index + 1:]]
            _, unknown, coverage = PARSERS[query]("".join(damaged))
            assert {"line": index + 1} in unknown and not coverage["complete"], line


@pytest.mark.parametrize("query", PARSERS)
@pytest.mark.parametrize("reply", ["", "\n", "% Invalid input detected at '^' marker.\n", "Error: unexpected\n"])
def test_an_unknown_reply_is_not_an_empty_table(query, reply):
    records, unknown, coverage = PARSERS[query](reply)
    assert records == [] and not coverage["complete"]
    assert unknown == ([{"line": 1}] if reply.strip() else [])


@pytest.mark.parametrize("switch, query", [("hw_4220", query) for query in PARSERS])
def test_a_heading_without_rows_is_incomplete(switch, query):
    lines = text(switch, query).splitlines(keepends=True)
    for index in range(len(lines)):
        if PARSERS[query]("".join(lines[:index + 1]))[0]:
            assert not PARSERS[query]("".join(lines[:index]))[2]["complete"]
            return
    pytest.fail("no record")


def cell(width):
    """A left-aligned cell of the measured width with at least one space behind the number."""
    return lambda number: f"{number:<{width - 1}} "


def right(width):
    return lambda number: f"{number:>{width}}"


PERCENT = (0, 7, 42, 100)
COUNT = (0, 7, 42, 100, 1234)
# (switch, query, measured cell with the text around it, the layout of the number, values, field, record)
NUMBERS = [
    ("hw_5320", "khi_performance_cpu", "Current utilization: {4   }", cell(4), PERCENT, "current_percent", 0),
    ("hw_5320", "khi_performance_cpu", "5-minute average utilization: {4   }", cell(4), PERCENT,
     "average_5_minutes_percent", 0),
    ("hw_5320", "khi_performance_cpu", "mark: {11 }(", cell(3), PERCENT, "high_water_5_minutes_percent", 0),
    ("hw_4220", "khi_performance_memory", "Used: {925832} (KB)", str, (0, 7, 42, 100, 99999, 6259174), "used_kb", 0),
    ("hw_4220", "khi_performance_memory", "Used: {925832 }(KB)", cell(7), (0, 7, 42, 100, 99999), "used_kb", 0),
    ("hw_4220", "khi_performance_memory", "Free: {1103944 }(KB)", cell(8), (0, 7, 42, 100, 99999), "free_kb", 0),
    ("hw_4220", "khi_performance_memory", "Current utilization: {45} %", str, PERCENT, "current_percent", 0),
    ("hw_4220", "khi_performance_memory", "5-minute average utilization: {45} %", str, PERCENT,
     "average_5_minutes_percent", 0),
    ("hw_4220", "khi_performance_memory", "1-Month average utilization: {44} %", str, PERCENT,
     "average_1_month_percent", 0),
    ("hw_4220", "khi_performance_memory", "5-minute high water mark: {45} (%)", str, PERCENT,
     "high_water_5_minutes_percent", 0),
    ("hw_4220", "khi_performance_memory", "5-minute high water mark: {45 }(%)", cell(3), PERCENT,
     "high_water_5_minutes_percent", 0),
    ("hw_4220", "khi_performance_memory", "1-Day high water mark: {45 }(%)", cell(3), PERCENT,
     "high_water_1_day_percent", 0),
    ("hw_4220", "khi_resource_scaling", "Private VLANs                                {1             }5 ", cell(14),
     (*COUNT, 1000000), "current", 13),
    ("hw_4220", "khi_resource_scaling", "Private VLANs                                1             {5             }4",
     cell(14), (*COUNT, 1000000), "maximum", 13),
    ("hw_4220", "khi_resource_scaling", "5             {4              }20 %", cell(15), (*COUNT, 1000000),
     "available", 13),
    ("hw_4220", "khi_resource_scaling", "4              {20} %", str, PERCENT, "usage_percent", 13),
    ("hw_4220", "sys_info_power", "PS#{1   }AC", cell(4), (1, 42), "supply", 0),
    ("hw_4220", "sys_info_power", "UP     {370      }left", cell(9), (0, 7, 90, 370, 1100), "max_watts", 0),
    ("hw_5320", "sys_info_fan", "{1         }1         LOW             988", cell(10), (1, 42), "tray", 0),
    ("hw_5320", "sys_info_fan", "1         {1         }LOW             988", cell(10), (1, 42), "unit", 0),
    ("hw_5320", "sys_info_fan", "LOW             {988              }L2R", cell(17), (*COUNT, 12000), "rpm", 0),
    ("hw_4220", "temperature", "INTERNAL MAC{            48}", right(14), (-12, -5, 0, 7, 42, 100), "temperature_c", 3),
    ("hw_4220", "temperature", "48{        100}", right(11), (0, 7, 42, 100), "warning_c", 3),
    ("hw_4220", "temperature", "100{        110}", right(11), (0, 7, 42, 100), "critical_c", 3),
    ("hw_4220", "port_errors_all", "\n1/11     {0       }0 ", cell(8), (*COUNT, 1234567), "alignment", 10),
    ("hw_4220", "port_errors_all", "{995129  }0 ", cell(8), (*COUNT, 1234567), "discards", 11),
    ("hw_4220", "port_errors", "19      {0           }", cell(12), (*COUNT, 4294967295), "rate_limit_drops", 0),
    ("hw_4220", "poe_port", "DeliveringPower Class4         {32      }Low", cell(8), (0, 7, 32, 100),
     "limit_watts", 10),
    ("hw_4220", "poe_main", "Available DTE Power        : {124} Watts", str, (0, 7, 42, 124, 1440),
     "available_watts", 0),
    ("hw_4220", "poe_main", "DTE Power Consumption      : {3} Watts", str, (0, 7, 42, 124, 1440),
     "consumption_watts", 0),
    ("hw_4220", "poe_main", "DTE Power Usage Threshold  : {80}\n", str, PERCENT, "usage_threshold_percent", 0),
    ("hw_4220", "poe_power_measurement", "{54.5     }57", cell(9), (0.0, 7.5, 54.5, 100.5), "voltage_v", 10),
    ("hw_4220", "poe_power_measurement", "54.5     {57            }3", cell(14), COUNT, "current_ma", 10),
    ("hw_4220", "poe_power_measurement", "57            {3.100       }", cell(12), (0.0, 3.1, 30.2, 100.125),
     "power_w", 10),
]


def with_number(switch, query, place, layout, number):
    before, rest = place.split("{")
    measured, after = rest.split("}")
    recorded = text(switch, query)
    assert before + measured + after in recorded, (query, place)
    return recorded.replace(before + measured + after, before + layout(number) + after, 1)


@pytest.mark.parametrize("switch, query, place, layout, numbers, field, record", NUMBERS)
def test_a_number_is_read_with_any_count_of_digits(switch, query, place, layout, numbers, field, record):
    """Derived: the recorded reply with one number replaced in the measured layout of its cell."""
    expected = read(switch, query)
    for number in numbers:
        records, unknown, coverage = PARSERS[query](with_number(switch, query, place, layout, number))
        assert not unknown and coverage["complete"], (number, unknown)
        assert records[record][field] == number
        if field not in {"supply", "tray", "unit"}:
            assert [{**row, field: None} for row in records] == [{**row, field: None} for row in expected]


@pytest.mark.parametrize("switch, query, place, layout, numbers, field, record", NUMBERS)
def test_a_missing_number_is_reported_in_every_layout(switch, query, place, layout, numbers, field, record):
    _, unknown, coverage = PARSERS[query](with_number(switch, query, place, lambda _: " " * len(layout(7)), 7))
    assert len(unknown) == 1 and not coverage["complete"]


def test_error_counters_that_fill_their_columns_are_not_read_as_other_numbers():
    reply = text("hw_4220", "port_errors").replace("19      0", "123456780", 1)
    records, unknown, coverage = health.port_errors(reply)
    assert records == [] and len(unknown) == 1 and not coverage["complete"]


# The tables that the port and routing checks read through the shared parser.
SHARED = {**{query: CAPTURES["node_a"][query] for query in (
    "lag", "lacp_actor_port", "lldp_neighbors_port", "mac_table", "port_vlan")},
    **{query: entry for query, entry in json.loads(
        (FIXTURES / "triage_9.3.1/routing_a/index.json").read_text(encoding="utf-8")).items()
       if query in ("arp", "ip_interfaces", "route_table", "ospf_neighbors", "bgp_summary")},
    "isis_neighbors": json.loads(
        (FIXTURES / "fabric3-9.3.1.json").read_text(encoding="utf-8"))["node-1"]["isis_neighbors"]}
SHARED_NUMBERS = [
    ("lag", "{512   }6655    AUTO", cell(6), None, None),  # the other sections repeat the number
    ("lag", "AUTO-SENSE    {4051 }4052", cell(5), None, 0),
    ("lacp_actor_port", "1/1      {1216  }0", cell(6), "key", 0),
    ("lacp_actor_port", "1216  {0        }0", cell(9), "selected_aggregate", 0),
    ("lacp_actor_port", "0        {0        }false", cell(9), "attached_aggregate", 0),
    ("lldp_neighbors_port", "Index    : {1    }", cell(5), None, 0),
    ("mac_table", "{4051 }self       01:00:5e:90:10:05", cell(5), "vlan_id", 0),
    ("port_vlan", "false     {0       }4051", cell(8), "pvid", 0),
    ("arp", "00:00:5e:00:53:0a  {3928  }1/2", cell(6), "vlan_id", 1),
    ("arp", "DYNAMIC {2159       }", cell(11), "ttl_10s", 1),
    ("ip_interfaces", "192.0.2.1        255.255.255.252  enable     up       {3928  }", cell(6), "vlan_id", 1),
    ("route_table", "GlobalRouter     {20     }3928", cell(7), "cost", 4),
    ("route_table", "GlobalRouter     20     {3928     }OSPF", cell(9), "interface", 4),
    ("route_table", "OSPF {0   }IB", cell(4), None, 4),
    ("route_table", "IB     {20 }", cell(3), "preference", 4),
    ("ospf_neighbors", "192.0.2.2       {1       }Full", cell(8), None, 0),
    ("ospf_neighbors", "Dyn   {37   }NotHelping", cell(5), None, 0),
    ("isis_neighbors", "00:03:18{ 127}         24", right(4), "priority", 0),
    ("isis_neighbors", "00:03:18 127{         24}", right(11), "holdtime", 0),
    ("bgp_summary", "192.0.2.2        {65002        }Established", cell(13), "remote_as", 0),
    ("bgp_summary", "Established {180   }60", cell(6), None, 0),
    ("bgp_summary", "number of routes is   {1}", str, None, 0),
    ("bgp_summary", "number of routes is{   1}", right(4), None, 0),
]


@pytest.mark.parametrize("query, place, layout, field, record", SHARED_NUMBERS)
def test_a_number_of_the_port_and_routing_tables_is_read_with_any_count_of_digits(query, place, layout, field, record):
    before, rest = place.split("{")
    measured, after = rest.split("}")
    recorded = SHARED[query]["text"]
    assert before + measured + after in recorded, (query, place)
    expected, _, coverage = fabric_engine_tables.parse(query, recorded, {}, normalize_mac=str)
    assert coverage["complete"]
    for number in (0, 7, 42, 100):
        if place.startswith("{512"):
            # Each section starts its row with the number of the MLT.
            reply = recorded.replace("\n512   ", "\n" + layout(number))
        else:
            reply = recorded.replace(before + measured + after, before + layout(number) + after, 1)
        records, unknown, coverage = fabric_engine_tables.parse(query, reply, {}, normalize_mac=str)
        assert not unknown and coverage["complete"] and len(records) == len(expected), number
        if place.startswith("{512"):
            assert records == [{**expected[0], "mlt_id": number}]
        elif field is None:
            assert records == expected
        elif field in {"cost", "preference"}:
            changed = expected.copy()
            values = {"cost": number, "metric": number} if field == "cost" else {"preference": number}
            changed[record] = {**expected[record], **values}
            assert records == changed
        else:
            value = {"interface": str(number), "pvid": number or None}.get(field, number)
            assert records[record] == {**expected[record], field: value}
