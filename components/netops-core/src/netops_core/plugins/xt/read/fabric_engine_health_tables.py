"""Device health, port error and PoE projections from Fabric Engine ACLI output.

Each function takes the text of one reply and returns ``(records, unknown, coverage)`` in the shape of
``fabric_engine_tables.parse``: unknown lines by number only, and ``complete`` only when the measured layout was
recognized from start to end. The PoE functions add ``applicable``, false on a switch without PoE.

The transport ends every reply with a line feed, so a last line without one is a cut reply. The power supply, fan,
temperature and port error tables have no closing line or row count. When such a reply ends between two rows, only
the transport can tell (``read_state`` returns ``incomplete``), or for ports the caller, by naming the ports of
``show interfaces gigabitethernet state`` in ``ports``.

Measured on 9.3.1.0 (virtual 5520-24T) and 9.3.3.0 (5320-48T-8XE, 4220-12P-4X).
"""

from __future__ import annotations

import re

from netops_core.port_protection import FABRIC_ENGINE_PORT

from .fabric_engine_tables import EXECUTION_TIMESTAMP, _PORT

_RULER = re.compile(r"[-=* ]{3,}")
_SLOT = re.compile(r"Slot:(\d+)")
_NO_POE = re.compile(r"Info: Device is not a POE device", re.I)
_NO_POE_PORT = re.compile(rf"Port (mgmt|{FABRIC_ENGINE_PORT}) does not support DTE power")
_PERCENT = r"(100|[1-9]?[0-9])"

# The switch pads some numbers to a fixed width, so more spaces can follow a shorter one: `11 (` and `7  (`.
_CPU = {
    "current_percent": re.compile(rf"Current utilization: {_PERCENT}"),
    "average_5_minutes_percent": re.compile(rf"5-minute average utilization: {_PERCENT}"),
    "high_water_5_minutes_percent": re.compile(
        rf"5-minute high water mark: {_PERCENT} +\((\d\d/\d\d/\d\d \d\d:\d\d:\d\d)\)"),
}
_MEMORY_SIZE = re.compile(r"(Used|Free): (\d+) +\(KB\)")
_MEMORY_PERCENT = re.compile(
    rf"(Current|(?:5|10)-minute average|1-(?:Hour|Day|Month|Year) average) utilization: {_PERCENT} %")
_MEMORY_HIGH_WATER = re.compile(rf"((?:5|10)-minute|1-(?:Hour|Day|Month|Year)) high water mark: {_PERCENT} +\(%\)")
_MEMORY_END = re.compile(r"SMLT socket buffer memory usage \d+ KB on \d+ blocks")
_MEMORY_PERIODS = ("5_minutes", "10_minutes", "1_hour", "1_day", "1_month", "1_year")
_MEMORY_REQUIRED = {"used_kb", "free_kb", "current_percent", "high_water_5_minutes_percent"} | {
    f"average_{period}_percent" for period in _MEMORY_PERIODS}

_SCALING_HEADINGS = (r"KHI resource-scaling", r"Resource +Current +Maximum +Available +Usage", r"\(theoretical\)")
# The rows of each section, the same on all measured models and releases.
_SCALING_RESOURCES = {
    "SPBM nodes": ("Total SPBM nodes",),
    "BMACs": ("Nodal SYS Id BMACs", "VIST virtual BMACs", "MCoSPB source BMACs", "Total BMACs"),
    "ISIS": ("Physical ISIS interfaces", "L2FE ISIS interfaces", "L3FE ISIS interfaces", "Total ISIS interfaces"),
    "Services": ("Multicast-fib entries", "L2VSNs", "Transparent UNIs", "Switched UNIs", "Private VLANs", "L3VSNs"),
    "Services - IP multicast": ("Multicast ingress streams (received on UNI)",
                                "Multicast egress streams (received on NNI)", "Total multicast streams"),
}
_SCALING_ROW = re.compile(r"([A-Za-z][A-Za-z0-9 *,()/-]*?) {2,}(\d+) +(?:(\d+) +(\d+) +(\d+) %|N/A +- +-)")
_SCALING_REFERENCE = re.compile(r" \(((?:\*N\d+(?:, )?)+)\)$")
_SCALING_NOTE = re.compile(r"(\*N\d+) - \S.*")

_POWER_HEADINGS = (r"Power Info :", r"Power +Type +Input +Serial +Part +Oper +Max +Fan +Hardware",
                   r"Supply +Voltage +Num +Num +Status +Power +FlowType +Revision")
_POWER_READING_HEADINGS = (r"Power +Voltage +Voltage +Current +Current +Power +Power",
                           r"Supply +in\[V\] +out\[V\] +in\[A\] +out\[A\] +in\[W\] +out\[W\]")
_POWER_LEFT = re.compile(r"PS#(\d+) +(\S+) +(\S+) *")
_POWER_RIGHT = re.compile(r"([A-Za-z]+) +(\d+) +(\S+) +(\S+)")
_FAN_HEADINGS = (r"Tray +Unit +Oper Speed +Oper Speed \(Rpm\) +Airflow Type +Status",)
_FAN_ROW = re.compile(r"(\d+) +(\d+) +([A-Za-z]+) +(\d+) +(\S+) +([A-Za-z]+(?: [A-Za-z]+)*)")
_TEMPERATURE_HEADINGS = (r"Temperature Info :", r"Sensor +Warning +Critical",
                         r"Description +Temperature +Threshold +Threshold")
_TEMPERATURE_ROW = re.compile(r" *(?:(\S+(?: \S+)*) +)?(-?\d+) +(\d+|N/A) +(\d+|N/A)")

_ERROR_HEADINGS = (r"Port Ethernet Error",
                   r"PORT +ERROR +ERROR +FRAMES +TOO +LINK +CARRIER +CARRIER +SQETEST +IN +RATE-LIMIT",
                   r"NUM +ALIGN +FCS +LONG +SHORT +FAILURE +SENSE +ERRORS +ERRORS +DISCARD +DROP-COUNTER")
# Insight ports (1/s*) were measured in the port state and both LACP tables. Their error rows are derived.
_ERROR_ROW = re.compile(rf"({_PORT.pattern})((?: +\d+){{10}})")
# The names of the port_errors query of fabric_engine_tables.
_ERROR_COLUMNS = ("alignment", "crc", "long_frames", "short_frames", "link_failures", "carrier_sense",
                  "carrier_errors", "sqe_test", "discards", "rate_limit_drops")

_POE_PORT_HEADINGS = (r"POE Port Status", r"ADMIN +CURRENT +LIMIT +FAST +PERPETUAL +PD DETECTION",
                      r"PORT +STATUS +STATUS +CLASSIFICATION +\(Watts\) +PRIORITY +POE +POE +TYPE")
_POE_PORT_ROW = re.compile(rf"({FABRIC_ENGINE_PORT}) +(Enable|Disable) +(\S+) +(\S+) +(\d+(?:\.\d+)?) +(\S+)"
                           r" +(Enable|Disable) +(Enable|Disable) +(\S+(?: \S+)*)")
_POE_POWER_HEADINGS = (r"POE Port Measurement", r"PORT +Volt\(V\) +CURRENT \(mA\) +POWER\(Watt\)")
_POE_POWER_ROW = re.compile(rf"({FABRIC_ENGINE_PORT}) +(\d+\.\d+) +(\d+) +(\d+\.\d+)")
_POE_MAIN_HEADINGS = (r"PoE Main Status - Stand-alone",)
_POE_MAIN = {
    "available_watts": re.compile(r"Available DTE Power +: (\d+) Watts"),
    "status": re.compile(r"DTE Power Status +: (\S+(?: \S+)*)"),
    "consumption_watts": re.compile(r"DTE Power Consumption +: (\d+) Watts"),
    "usage_threshold_percent": re.compile(rf"DTE Power Usage Threshold +: {_PERCENT}"),
    "pd_detect_type": re.compile(r"PD Detect Type +: (\S+(?: \S+)*)"),
    "power_source": re.compile(r"Power Source Present +: (\S+(?: \S+)*)"),
    "primary_power_status": re.compile(r"Primary Power Status +: (\S+(?: \S+)*)"),
    "redundant_power_status": re.compile(r"Redundant Power Status +: (\S+(?: \S+)*)"),
    "fast_poe": re.compile(r"Fast POE Status +: (Enabled|Disabled)"),
    "perpetual_poe": re.compile(r"Perpetual POE Status +: (Enabled|Disabled)"),
    "firmware_version": re.compile(r"POE Firmware Version +: (\S+)"),
}


def _lines(text):
    """Numbered lines with content; pages leave empty lines anywhere inside a table."""
    for number, line in enumerate(text.splitlines(), 1):
        value = line.strip()
        if value and not _RULER.fullmatch(value) and not EXECUTION_TIMESTAMP.fullmatch(value):
            yield number, line.rstrip(), value


def _result(text, records, unknown, recognized, **extra):
    unknown = [{"line": number} for number in sorted(unknown)]
    complete = bool(recognized and not unknown and text.endswith("\n") and "\ufffd" not in text)
    return records, unknown, {"complete": complete, "parsed_records": len(records), "unparsed_lines": len(unknown),
                              "scope_verified": True, "reported_counts": [], **extra}


def _table(text, headings):
    """Rows below the complete heading, the unknown lines before it, and whether the heading was complete."""
    expected, rows, unknown = list(headings), [], []
    for number, line, value in _lines(text):
        if not expected:
            rows.append((number, line, value))
        elif re.fullmatch(expected[0], value):
            del expected[0]
        else:
            unknown.append(number)
    return rows, unknown, not expected


def _slots(text):
    """Lines of the performance replies grouped under their slot, and the lines outside a slot."""
    slots, outside = {}, []
    current = None
    for number, _, value in _lines(text):
        if (match := _SLOT.fullmatch(value)) and int(match[1]) not in slots:
            current = slots[int(match[1])] = []
        elif current is None or match:
            outside.append((number, value))
        else:
            current.append((number, value))
    return slots, outside


def performance_cpu(text):
    """``show khi performance cpu``: one record per slot.

    Health check, query ``khi_performance_cpu``: sustained load from ``average_5_minutes_percent``;
    ``current_percent`` and the high water mark with its switch-local time are shown as facts.
    """
    slots, outside = _slots(text)
    records, unknown = [], [number for number, _ in outside]
    for slot, lines in slots.items():
        row = {"slot": slot}
        for number, value in lines:
            name, match = next(((name, match) for name, pattern in _CPU.items()
                                if (match := pattern.fullmatch(value))), (None, None))
            if name is None or name in row:
                unknown.append(number)
                continue
            row[name] = int(match[1])
            if name == "high_water_5_minutes_percent":
                row["high_water_5_minutes_at"] = match[2]
        records.append(row)
    return _result(text, records, unknown, records and all(_CPU.keys() <= row.keys() for row in records))


def performance_memory(text):
    """``show khi performance memory``: one record per slot.

    Health check, query ``khi_performance_memory``: ``current_percent`` with ``used_kb`` and ``free_kb``, sustained
    use from ``average_5_minutes_percent``. Longer periods read 0 until the switch has run that long, so a 0 there
    is no measurement.

    The switch prints the high water mark of a period once the period has passed, together with the first average of
    the next longer one. A mark missing below such an average is a missing line, so the reply is incomplete.
    """
    slots, outside = _slots(text)
    records, unknown = [], [number for number, _ in outside]
    ended = False
    for slot, lines in slots.items():
        row = {"slot": slot}
        for number, value in lines:
            if not ended and _MEMORY_END.fullmatch(value):
                ended = True
                continue
            if match := _MEMORY_SIZE.fullmatch(value):
                name = match[1].lower() + "_kb"
            elif match := _MEMORY_PERCENT.fullmatch(value):
                period = match[1].removesuffix(" average")
                name = "current_percent" if period == "Current" else f"average_{_period(period)}_percent"
            elif match := _MEMORY_HIGH_WATER.fullmatch(value):
                name = f"high_water_{_period(match[1])}_percent"
            if ended or match is None or name in row:
                unknown.append(number)
                continue
            row[name] = int(match[2])
        records.append(row)
    return _result(text, records, unknown,
                   ended and records and all(_MEMORY_REQUIRED <= row.keys() and _high_water_complete(row)
                                             for row in records))


def _high_water_complete(row):
    return all(f"high_water_{period}_percent" in row or not row[f"average_{longer}_percent"]
               for period, longer in zip(_MEMORY_PERIODS, _MEMORY_PERIODS[1:]))


def _period(value):
    return value.lower().replace("-minute", "_minutes").replace("-", "_")


def resource_scaling(text):
    """``show khi resource-scaling``: one record per resource.

    Health check, query ``khi_resource_scaling``: a table close to its limit from ``usage_percent``, shown with
    ``section``, ``resource``, ``current`` and ``maximum``. ``maximum``, ``available`` and ``usage_percent`` are
    null for a resource without a limit of its own. ``available`` is printed by the switch and can be lower than
    the difference of the other two. A reply without one of the known rows is incomplete.
    """
    lines, unknown, headed = _table(text, _SCALING_HEADINGS)
    records, sections, references, notes = [], [], set(), set()
    details = False
    for number, _, value in lines:
        if value == "** Details:" and not details:
            details = True
        elif details:
            if note := _SCALING_NOTE.fullmatch(value):
                notes.add(note[1])
            else:
                unknown.append(number)
        elif value in _SCALING_RESOURCES and value not in sections:
            sections.append(value)
        elif sections and (match := _SCALING_ROW.fullmatch(value)):
            name, current, maximum, available, usage = match.groups()
            if reference := _SCALING_REFERENCE.search(name):
                references.update(reference[1].split(", "))
                name = name[:reference.start()]
            records.append({"section": sections[-1], "resource": name, "current": int(current),
                            "maximum": None if maximum is None else int(maximum),
                            "available": None if available is None else int(available),
                            "usage_percent": None if usage is None else int(usage)})
        else:
            unknown.append(number)
    printed = {(row["section"], row["resource"]) for row in records}
    known = {(section, name) for section, names in _SCALING_RESOURCES.items() for name in names}
    return _result(text, records, unknown, headed and details and known <= printed
                   and references and references <= notes)


def power_supplies(text):
    """``show sys-info power``: one record per installed power supply.

    Health check, query ``sys_info_power``: a supply whose ``status`` is not ``UP``; ``max_watts`` is a fact. An
    empty bay is not listed here, so a missing supply is no finding from this reply. Serial and part number are
    null when the switch prints nothing or ``--``.
    """
    lines, unknown, headed = _table(text, _POWER_HEADINGS)
    # Serial and part number can be blank; only the heading gives their boundaries.
    header = next((line for _, line, value in _lines(text) if re.fullmatch(_POWER_HEADINGS[1], value)), "")
    serial_at, part_at, status_at = (header.find(title) for title in ("Serial", "Part", "Oper"))
    readings = list(_POWER_READING_HEADINGS)
    records = []
    for number, line, value in lines:
        if readings and records and re.fullmatch(readings[0], value):
            del readings[0]
            continue
        left = _POWER_LEFT.fullmatch(line[:serial_at])
        serial, part = line[serial_at:part_at].strip(), line[part_at:status_at].strip()
        right = _POWER_RIGHT.fullmatch(line[status_at:])
        # The rows of the second table (voltage, current, power) have not been measured and stay unknown.
        if (len(readings) != len(_POWER_READING_HEADINGS) or not left or not right or " " in serial or " " in part
                or line[part_at - 1] != " " or line[status_at - 1] != " "
                or any(row["supply"] == int(left[1]) for row in records)):
            unknown.append(number)
            continue
        records.append({"supply": int(left[1]), "type": left[2], "input_voltage": left[3],
                        "serial": None if serial in {"", "--"} else serial,
                        "part_number": None if part in {"", "--"} else part,
                        "status": right[1], "max_watts": int(right[2]), "airflow": right[3],
                        "hardware_revision": None if right[4] == "--" else right[4]})
    return _result(text, records, unknown, headed and records and len(readings) in {0, len(_POWER_READING_HEADINGS)})


def fans(text):
    """``show sys-info fan``: one record per fan.

    Health check, query ``sys_info_fan``: a fan whose ``status`` is not ``OK``. ``rpm`` is a fact only; a healthy
    4220 and the virtual node report 0 rpm with ``OK``.
    """
    lines, unknown, headed = _table(text, _FAN_HEADINGS)
    records = []
    for number, _, value in lines:
        match = _FAN_ROW.fullmatch(value)
        if not match or any((row["tray"], row["unit"]) == (int(match[1]), int(match[2])) for row in records):
            unknown.append(number)
            continue
        records.append({"tray": int(match[1]), "unit": int(match[2]), "speed": match[3], "rpm": int(match[4]),
                        "airflow": match[5], "status": match[6]})
    return _result(text, records, unknown, headed and records)


def temperatures(text):
    """``show sys-info temperature``: one record per sensor.

    Health check, query ``temperature``: ``temperature_c`` at or above ``critical_c`` or ``warning_c``. A record
    without either threshold cannot be judged (the virtual node prints 0 without a name or a threshold).

    A board sensor takes two rows, first all warning rows of a kind and then its critical rows (``PSU 0`` and
    ``PSU 1``). They are joined in that order; ``rows`` keeps the printed names, ``sensor`` is the first of them and
    ``temperature_c`` the higher reading. A row without its counterpart stays separate and the reply is incomplete.
    """
    lines, unknown, headed = _table(text, _TEMPERATURE_HEADINGS)
    header = next((line for _, line, value in _lines(text) if re.fullmatch(_TEMPERATURE_HEADINGS[2], value)), "")
    records, waiting = [], {}
    paired = True
    for number, line, _ in lines:
        match = _TEMPERATURE_ROW.fullmatch(line)
        # The columns are right-aligned, so a number that lost digits does not reach the end of the heading.
        if not match or len(line) != len(header) or (match[1] and any(match[1] in row["rows"] for row in records)):
            unknown.append(number)
            continue
        name, value = match[1], int(match[2])
        warning, critical = (None if cell == "N/A" else int(cell) for cell in match.groups()[2:])
        kind = re.sub(r" \d+$", "", name) if name else None
        if kind and warning is None and critical is not None:
            if waiting.get(kind):
                row = waiting[kind].pop(0)
                row.update(temperature_c=max(row["temperature_c"], value), critical_c=critical)
                row["rows"].append(name)
                paired &= row["warning_c"] < critical
                continue
            paired = False
        row = {"sensor": name, "temperature_c": value, "warning_c": warning, "critical_c": critical,
               "rows": [name] if name else []}
        records.append(row)
        if kind and warning is not None and critical is None:
            waiting.setdefault(kind, []).append(row)
    return _result(text, records, unknown, headed and records and paired and not any(waiting.values()))


def _port_rows(lines, pattern, unknown):
    """Matches by port, and the ports named as having no PoE."""
    rows, without = {}, set()
    for number, _, value in lines:
        if (match := pattern.fullmatch(value)) and match[1] not in rows and match[1] not in without:
            rows[match[1]] = match
        elif (note := _NO_POE_PORT.fullmatch(value)) and pattern is not _ERROR_ROW and (
                note[1] not in rows and note[1] not in without):
            without.add(note[1])
        else:
            unknown.append(number)
    return rows, without


def port_errors(text, ports=None):
    """``show interfaces gigabitethernet error``, for all ports or one: one record per port.

    Port check, query ``port_errors`` with the port: ``crc``, ``alignment``, ``long_frames``, ``short_frames``,
    ``carrier_errors`` and ``link_failures``. Health check, query ``port_errors_all``: the same fields over all
    ports. ``discards`` is a separate fact, a sound access port counts them too. The counters are totals since they
    were cleared, so a present fault needs two reads.
    ``ports`` names the ports the reply must contain.
    """
    lines, unknown, headed = _table(text, _ERROR_HEADINGS)
    rows, _ = _port_rows(lines, _ERROR_ROW, unknown)
    records = [{"port": port, **dict(zip(_ERROR_COLUMNS, map(int, match[2].split())))} for port, match in rows.items()]
    return _result(text, records, unknown, headed and records and set(ports or ()) <= rows.keys())


def _without_poe(text):
    """The complete answer of a switch without PoE, or None."""
    values = [value for _, _, value in _lines(text)]
    if len(values) == 1 and _NO_POE.fullmatch(values[0]):
        return _result(text, [], [], True, applicable=False)
    return None


def _closed(text):
    """The PoE replies end with a ruler."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return bool(lines) and re.fullmatch(r"-{3,}", lines[-1]) is not None


def poe_ports(text, ports=None):
    """``show poe-port-status``: one record per PoE port.

    Port check, query ``poe_port``: ``status`` of the port (``DeliveringPower``, ``Searching``) with
    ``admin_status``, ``classification`` and ``limit_watts``. Health check: the number of ports by ``status``. A port
    that the reply names as having no PoE has no record. ``ports`` names the ports the reply must mention.
    """
    if answer := _without_poe(text):
        return answer
    lines, unknown, headed = _table(text, _POE_PORT_HEADINGS)
    rows, without = _port_rows(lines, _POE_PORT_ROW, unknown)
    records = [{"port": port, "admin_status": match[2], "status": match[3], "classification": match[4],
                "limit_watts": float(match[5]), "priority": match[6], "fast_poe": match[7] == "Enable",
                "perpetual_poe": match[8] == "Enable", "pd_detection": match[9]} for port, match in rows.items()]
    return _result(text, records, unknown, headed and records and _closed(text)
                   and set(ports or ()) <= rows.keys() | without, applicable=True)


def poe_main(text):
    """``show poe-main-status``: one record for the switch.

    Health check, query ``poe_main``: ``status`` other than ``NORMAL``, and ``consumption_watts`` against
    ``available_watts`` with the switch's own ``usage_threshold_percent``. ``Not Present`` in
    ``redundant_power_status`` is no fault.
    """
    if answer := _without_poe(text):
        return answer
    lines, unknown, headed = _table(text, _POE_MAIN_HEADINGS)
    row = {}
    for number, _, value in lines:
        name, match = next(((name, match) for name, pattern in _POE_MAIN.items()
                            if (match := pattern.fullmatch(value))), (None, None))
        if name is None or name in row:
            unknown.append(number)
        elif name in {"fast_poe", "perpetual_poe"}:
            row[name] = match[1] == "Enabled"
        else:
            row[name] = int(match[1]) if name.endswith(("_watts", "_percent")) else match[1]
    return _result(text, [row] if row else [], unknown, headed and _POE_MAIN.keys() == row.keys() and _closed(text),
                   applicable=True)


def poe_power(text, ports=None):
    """``show poe-power-measurement``: one record per PoE port.

    Port check, query ``poe_power_measurement``: ``power_w``, ``voltage_v`` and ``current_ma`` of the port, read
    together with its ``status`` from ``poe_ports``; zeros on a port that delivers no power are normal.
    ``ports`` as in ``poe_ports``.
    """
    if answer := _without_poe(text):
        return answer
    lines, unknown, headed = _table(text, _POE_POWER_HEADINGS)
    rows, without = _port_rows(lines, _POE_POWER_ROW, unknown)
    records = [{"port": port, "voltage_v": float(match[2]), "current_ma": int(match[3]), "power_w": float(match[4])}
               for port, match in rows.items()]
    return _result(text, records, unknown, headed and records and _closed(text)
                   and set(ports or ()) <= rows.keys() | without, applicable=True)


_TABLES = {
    "khi_performance_cpu": performance_cpu, "khi_performance_memory": performance_memory,
    "khi_resource_scaling": resource_scaling, "sys_info_power": power_supplies, "sys_info_fan": fans,
    "temperature": temperatures, "port_errors": port_errors, "port_errors_all": port_errors,
    "poe_port": poe_ports, "poe_main": poe_main, "poe_power_measurement": poe_power,
}


def table(query, state, text, ports=None):
    """Records, unknown lines and coverage of one catalogue query for the health and port checks.

    ``state`` is the ``read_state`` of the reply, or the ``status`` of its ``ssh_read``. ``complete`` needs both the
    state ``ok`` and a reply recognized from start to end; the rows of an ``incomplete`` reply are kept without it.
    Every other state gives no records. ``coverage`` repeats the state as ``read_state``; ``applicable`` is false only
    on a switch without PoE, in the state ``not_applicable``. ``ports`` (port and PoE port queries only) names the ports
    that the reply must mention; ``port_errors_all`` without them is neither complete nor verified in scope.
    """
    parser = _TABLES[query]
    if state in {"ok", "incomplete"}:
        records, unknown, coverage = parser(text) if ports is None else parser(text, ports)
    else:
        records, unknown, coverage = _result("", [], [], False)
    # Only the confirmed state says that the switch has no PoE; an unfinished reply with that text does not.
    complete = state == "ok" and coverage["complete"] and coverage.get("applicable", True)
    if query == "port_errors_all" and not ports:
        # The table has no closing line; without the port list a cut reply would look whole.
        complete, coverage = False, {**coverage, "scope_verified": False}
    return records, unknown, {**coverage, "complete": complete, "applicable": state != "not_applicable",
                              "read_state": state}
