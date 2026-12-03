"""FortiOS 7.6.8 administrator trusthost slots and management path checks."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from datetime import datetime

from netops_admin.errors import Rejected
from netops_admin.fortios_tables import TableHooks

TABLE = "system admin"
PROFILE_TABLE = "system accprofile"
API_TABLE = "system api-user"
MANAGEMENT_TABLES = frozenset((PROFILE_TABLE, API_TABLE))
MANAGEMENT_READBACK = "fortios_service_readback_unreadable"
BUILTIN_PROFILES = {"super_admin", "super_admin_readonly", "prof_admin"}
TRUSTED_IP = "trusted-ipv4"
API_DEFAULTS = {"peer-auth": "disable", "vdom": "root", "comments": "", "cors-allow-origin": "",
                "peer-group": "", "schedule": "", "api-key": ""}
API_CHECKSUM = "diagnose sys ha checksum show global system.api-user"
API_CHECKSUM_VALUE = re.compile(r"(?i)(?<![0-9a-f])(?:(?:[0-9a-f]{2} ){15}[0-9a-f]{2}|[0-9a-f]{32})(?![0-9a-f])")
CONFIG_ACTIONS = {"create": "Add", "update": "Edit", "delete": "Delete"}
EVENT_FIELD = re.compile(r'(?:^|\s)(eventtime|cfgpath|cfgobj|action|user)=(?:"([^"\\]*)"|([^\s"]+))')
SCOPE = "fortios_admin_scope"
SOURCE = "fortios_session_source_unknown"
CUTS_MANAGEMENT = "fortios_trusthost_cuts_management"
UNRESTRICTED = "fortios_trusthost_unrestricted"
UNRESTRICTED_FAMILY = ("the trusthost update would leave an address family of the administrator unrestricted "
                       "(an empty list resets the family to its default slots); this weakens the access control and "
                       "is refused; only the undo of the earlier trusthost update returns exactly to the default slots")
FAMILIES = {"trusted": "trusthost", "ip6-trusted": "ip6-trusthost"}
SLOTS = {prefix: tuple(f"{prefix}{index}" for index in range(1, 11)) for prefix in FAMILIES.values()}
NAMES = frozenset(name for names in SLOTS.values() for name in names)
DEFAULTS = {"trusthost": "0.0.0.0 0.0.0.0", "ip6-trusthost": "::/0"}
ACCOUNT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
HEADER = "username local device vdom profile remote started".split()
INGRESS = re.compile(r"[A-Za-z0-9_.-]{1,64}(?:\([A-Za-z0-9_.-]{1,64}\))?")


def refuse(message, code=SCOPE):
    return Rejected([message], reason_codes=[code])


def canonical_network(value, family, *, default=False):
    if not isinstance(value, str) or "/" not in value or "%" in value:
        raise ValueError
    network = ipaddress.ip_network(value, strict=True)
    if network.version != family or str(network) != value or (not default and not network.prefixlen):
        raise ValueError
    return network


def slot_changes(changes):
    if not changes or not changes.keys() <= FAMILIES.keys():
        raise refuse("system admin updates require trusted or ip6-trusted lists")
    slots = {}
    for name, values in changes.items():
        prefix = FAMILIES[name]
        family = 4 if name == "trusted" else 6
        try:
            if not isinstance(values, list) or len(values) > 10:
                raise ValueError
            networks = [canonical_network(value, family) for value in values]
            if len(networks) != len(set(networks)):
                raise ValueError
        except ValueError:
            raise refuse("supply up to ten distinct canonical CIDRs per family, without a default route") from None
        if any(net.prefixlen == 0 for net in ipaddress.collapse_addresses(networks)):
            raise refuse("the proposed trusthost prefixes cover an entire address family")
        cli = ([f"{net.network_address} {net.netmask}" for net in networks] if family == 4
               else [str(net) for net in networks])
        slots.update(zip(SLOTS[prefix], cli + [None] * (10 - len(cli))))
    return slots


def networks(state, family):
    prefix = "trusthost" if family == 4 else "ip6-trusthost"
    result = []
    for name in SLOTS[prefix]:
        value = state.get(name, DEFAULTS[prefix])
        if value == DEFAULTS[prefix]:
            continue
        try:
            if family == 4:
                address, mask = value.split()
                net = ipaddress.IPv4Network(f"{address}/{mask}")
                if f"{net.network_address} {net.netmask}" != value:
                    raise ValueError
            else:
                net = canonical_network(value, family)
        except (AttributeError, ValueError):
            raise refuse("a FortiOS administrator trusthost slot could not be verified", SOURCE) from None
        result.append(net)
    return result


def covers(state, required):
    for family in (4, 6):
        allowed = networks(state, family)
        if not allowed:
            continue
        union = tuple(ipaddress.collapse_addresses(allowed))
        if any(not any(net.subnet_of(segment) for segment in union)
               for net in required if net.version == family):
            return False
    return True


def state(entry):
    return {name: " ".join(attr.values) for name, attr in entry.attrs.items() if name in NAMES and not attr.unset}


def audit_evidence(name, slots):
    """The evidence fortios.mgmt.admin-no-trusthost reports for an account with these (non-default) slots."""
    counts = {family: sum(1 for slot in SLOTS[prefix] if slots.get(slot, DEFAULTS[prefix]) != DEFAULTS[prefix])
              for family, prefix in (("ipv4", "trusthost"), ("ipv6", "ip6-trusthost"))}
    return {"admin": name, "trusthost_count": counts["ipv4"], "ip6_trusthost_count": counts["ipv6"],
            "unrestricted": " ".join(family for family, count in counts.items() if not count)}


def check_accounts_table(node):
    if any(attr.unset for entry in node.entries.values() for name, attr in entry.attrs.items() if name in NAMES):
        raise refuse("a FortiOS administrator trusthost slot could not be read", SOURCE)
    for entry in node.entries.values():
        for family in (4, 6):
            networks(state(entry), family)


def trust_digest(node, key=None, replacement=None):
    body = {name: clean(replacement if name == key else state(entry))
            for name, entry in sorted(node.entries.items())}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def clean(slots):
    return {name: value for name, value in slots.items() if value not in DEFAULTS.values()}


def snap_prechecks(snapshot, profile, op, key, before, after, protected, impact, undo):
    for family in (4, 6):
        previous = networks(before, family)
        current = networks(after, family)
        if not undo and previous and not current:
            raise refuse(UNRESTRICTED_FAMILY, UNRESTRICTED)
    return []


def endpoint(raw):
    address, port = raw.rsplit(":", 1)
    if not port.isascii() or not port.isdecimal() or not 1 <= int(port) <= 65535 or "%" in address:
        raise ValueError
    ip = ipaddress.ip_address(address.removeprefix("[").removesuffix("]"))
    return ip, int(port)


def session_rows(text, logins, *, local_ip=None):
    """Keep all matching rows so a refusal can explain missing and ambiguous evidence."""
    lines = [line.split() for line in text.splitlines() if line.strip()]
    if not lines or lines[0] != HEADER:
        return None
    rows = {name: [] for name in logins}
    for words in lines[1:]:
        name = words[0]
        if name not in rows:
            continue
        evidence = {"ingress": None, "source": None}
        row = None
        try:
            if len(words) != 8 or words[1] != "ssh":
                raise ValueError
            # FortiOS prints the ingress interface before the local SSH endpoint.
            interface, local = words[2].split(":", 1)
            local_address, _ = endpoint(local)
            if local_ip is not None and local_address != local_ip:
                continue
            if INGRESS.fullmatch(interface):
                evidence["ingress"] = interface
            source, _ = endpoint(words[5])
            if not source.is_unspecified:
                evidence["source"] = str(source)
            started = datetime.fromisoformat(" ".join(words[6:]))
            if not interface or started.tzinfo or source.is_unspecified or local_address.is_unspecified:
                raise ValueError
            row = (interface, local_address, source, words[4], started)
        except ValueError:
            pass
        rows[name].append((evidence, row))
    return rows


def _session_detail(role, account, path):
    return {"code": SOURCE, "role": role, "account": account, "path": path,
            "row_count": None, "rows": [], "result": "unproved", "reason": None}


def _session_refusal(details):
    # A failed check login can leave the write and rescue sessions unobserved.
    failed = next(detail for detail in details if detail["result"] != "proved" and detail["reason"])
    # The apply audit and journal require a short reason. Keep the full evidence in reason_details.
    if failed["code"] == SCOPE:
        message = "the rescue administrator did not use a distinct management path"
    else:
        cause = failed["reason"].partition(". ")[0]
        message = f'{failed["role"]} session for {failed["account"]} ({failed["path"]}): {cause}'
    return Rejected([message], reason_codes=[failed["code"]], reason_details=details)


def _observe_sessions(access, details, opened, clock, monotonic, *, local_ip=None, held_login_times=None):
    try:
        matches = session_rows(access.query("get system admin list"), [d["account"] for d in details],
                               local_ip=local_ip)
        list_failure = "the administrator session list header could not be verified" if matches is None else None
    except Rejected:
        raise
    except Exception:
        matches = None
        list_failure = "the administrator session list could not be read through the write session"
    if matches is None:
        for detail in details:
            detail["reason"] = detail["reason"] or list_failure
        return {}

    candidates = {}
    for detail in details:
        name = detail["account"]
        found = matches[name]
        detail["row_count"] = len(found)
        detail["rows"] = [evidence for evidence, _ in found]
        if detail["reason"]:
            continue
        if not found:
            detail["reason"] = "no matching row in the administrator session list"
        elif len(found) != 1:
            detail["reason"] = "multiple matching rows in the administrator session list"
        elif found[0][1] is None:
            detail["reason"] = "the matching row is not a readable SSH session"
        else:
            candidates[name] = found[0][1]

    if not candidates:
        return {}
    try:
        current = clock(access)
        now = monotonic()
    except Rejected:
        raise
    except Exception:
        for detail in details:
            if detail["account"] in candidates:
                detail["reason"] = "the FortiGate clock needed to verify the SSH login time could not be read"
        return {}

    if held_login_times is not None:
        try:
            opened = {**held_login_times(), **opened}
        except Rejected:
            raise
        except Exception:
            # The rows are still available when the held login intervals cannot be read.
            pass

    proved = {}
    for detail in details:
        name = detail["account"]
        if name not in candidates:
            continue
        if name not in opened:
            detail["reason"] = "the held SSH login interval is unavailable"
            continue
        row = candidates[name]
        start, end = opened[name]
        delta = (current - row[-1]).total_seconds()
        if now - end - 4 <= delta <= now - start + 4:
            proved[name] = row
            detail.update(result="proved", reason="a single matching SSH row agrees with the held login time")
        else:
            detail["reason"] = "the listed SSH session does not match the held login time"
    return proved


def _observe_independent(access, connect, details, clock, monotonic, *, local_ip=None, held_login_times=None):
    detail = details[-1]
    name = detail["account"]
    rows = None
    try:
        with connect() as interval:
            rows = _observe_sessions(access, details, {name: interval}, clock, monotonic,
                                     local_ip=local_ip, held_login_times=held_login_times)
    except Rejected:
        raise
    except Exception:
        session = "rescue SSH session" if detail["role"] == "rescue" else "managed SSH login at the rescue address"
        detail.update(result="unproved", reason=f"the {session} could not be opened or verified")
        if rows is None:
            return _observe_sessions(access, details, {}, clock, monotonic,
                                     local_ip=local_ip, held_login_times=held_login_times)
        rows.pop(name, None)
    return rows


def _compare_rescue(details, rows, rescue):
    rescue_detail = details[-1]
    rescue_row = rows.get(rescue["name"])
    rescue_detail["primary_comparisons"] = comparisons = []
    for detail in details[:-1]:
        primary = rows.get(detail["account"])
        comparisons.append({
            "role": detail["role"], "account": detail["account"],
            "ingress_differs": rescue_row[0] != primary[0] if rescue_row and primary else None,
            "source_differs": rescue_row[2] != primary[2] if rescue_row and primary else None,
            "local_address_differs": rescue_row[1] != primary[1] if rescue_row and primary else None,
        })
    if rescue_row is None:
        return
    _, address, _, profile, _ = rescue_row
    failures = []
    if profile != "super_admin":
        failures.append("the listed rescue profile is not super_admin")
    if str(address) != rescue["address"]:
        failures.append("the listed rescue session did not use the configured local address")
    for comparison in comparisons:
        for field, label in (("ingress_differs", "ingress"), ("source_differs", "source"),
                             ("local_address_differs", "local address")):
            if comparison[field] is False:
                failures.append(f'the rescue session has the same {label} as the {comparison["role"]} session')
    if failures:
        rescue_detail.update(result="unproved", reason=". ".join(failures))
        if all(detail["result"] == "proved" for detail in details[:-1]):
            rescue_detail["code"] = SCOPE


def path_prechecks(access, device, plan, table, clock, monotonic, *, side="after"):
    if device.rescue_admin is None or not device.management_sources:
        raise refuse("trusthost updates require management_sources and an independent rescue administrator")
    rescue = device.rescue_admin
    names = (access.credential.login, access.check_credential.login)
    if set(names) != set(device.accounts) or rescue["name"] in names:
        raise refuse("only the two held NetOps accounts may be in the trusthost write scope")
    admin = table.entries.get(rescue["name"])
    if admin is None or admin.value("accprofile") != "super_admin":
        raise refuse("the independent rescue administrator must have the super_admin profile")
    check_accounts_table(table)
    details = [_session_detail(role, name, "primary") for role, name in zip(("write", "check"), names)]
    details.append(_session_detail("rescue", rescue["name"], "independent"))
    try:
        access.check_query("get system status")
    except Rejected:
        raise
    except Exception:
        details[1]["reason"] = "the check SSH session could not be opened or its status could not be read"
        raise _session_refusal(details) from None
    rows = _observe_independent(access, lambda: access.fortios_rescue(rescue), details,
                                clock, monotonic, held_login_times=access.fortios_login_times)
    _compare_rescue(details, rows, rescue)
    if any(detail["result"] != "proved" for detail in details):
        raise _session_refusal(details)
    rescue_interface, rescue_address, rescue_source, _, _ = rows[rescue["name"]]
    if not any(rescue_source in prefix for prefix in networks(state(admin), rescue_source.version)):
        raise refuse("the rescue administrator's configured trusthosts must cover its observed SSH source",
                     CUTS_MANAGEMENT)
    required = [ipaddress.ip_network(rows[name][2]) for name in names]
    required += [ipaddress.ip_network(cidr) for values in device.management_sources.values() for cidr in values]
    backup_sources = {}
    for check, (name, primary_detail) in enumerate(zip(names, details[:2])):
        detail = _session_detail(primary_detail["role"], name, "independent")
        details.append(detail)
        backup = _observe_independent(
            access, lambda: access.fortios_managed_path(rescue["address"], check=bool(check)),
            [detail], clock, monotonic, local_ip=rescue_address,
        )
        if name in backup:
            if backup[name][0] == rescue_interface:
                backup_sources[name] = ipaddress.ip_network(backup[name][2])
            else:
                detail.update(result="unproved", reason="the session did not use the verified rescue ingress")
        if detail["result"] != "proved":
            raise _session_refusal(details)
    for name in names:
        observed = plan["predicted"][side] if name == plan["key"] else state(table.entries[name])
        if not covers(observed, [*required, backup_sources[name]]):
            raise refuse("the effective trusthost slots would exclude a required management source", CUTS_MANAGEMENT)
    return details


def readback_command(plan):
    return 'show system admin "%s"' % plan["key"]


def readback_parse(text, plan):
    from netops_admin.fortios import _admin_table

    node = _admin_table(text)
    check_accounts_table(node)
    entry = node.entries.get(plan["key"])
    return None if entry is None else clean(state(entry))


def profile_prechecks(snapshot, profile, op, key, before, after, protected, impact, undo):
    if key.casefold() in BUILTIN_PROFILES:
        raise refuse("the built-in administrator access profile is protected")
    if any(entry.value("accprofile-override") == "enable" for entry in (snapshot.entries(TABLE) or {}).values()):
        raise refuse("a remote administrator can select an access profile through RADIUS or TACACS")
    if snapshot.references(PROFILE_TABLE, key):
        raise refuse("the administrator access profile is referenced by the configuration")
    _management_impact(key, impact, undo)
    return []


def _management_impact(key, impact, undo):
    if impact != key and not undo:
        raise refuse("the administrator table change requires endpoint_impact naming the target",
                     "endpoint_impact_required")


def _management_inventory(query, table):
    from netops_admin import fortios

    text = query("show " + table)
    if "--More--" in text or "\ufffd" in text or fortios.cli_error("\n" + text) or fortios._repetitions(text):
        raise ValueError("unreadable administrator inventory")
    root = fortios.parse_snapshot(text)
    node = root.section(table)
    if (node is None or set(root.sub) != {table}
            or len({name.casefold() for name in node.entries}) != len(node.entries)):
        raise ValueError("incomplete administrator inventory")
    return node.entries


def _profile_state(node):
    return ({name: (attr.values, attr.unset) for name, attr in node.attrs.items()},
            {name: _profile_state(child) for name, child in node.sub.items()},
            {name: _profile_state(child) for name, child in node.entries.items()})


def verify_management_inventory(access):
    """Prove that the independent read-only session can inventory accounts and profiles."""
    try:
        access.space_fortios_login(check=True)
        admins = _management_inventory(access.query, TABLE)
        check_admins = _management_inventory(access.check_query, TABLE)
        if (admins[access.credential.login].value("accprofile") != "super_admin"
                or check_admins[access.check_credential.login].value("accprofile") != "super_admin_readonly"):
            raise refuse("management table writes require super_admin and an independent super_admin_readonly account")
        for inventory in (admins, check_admins):
            if any(not entry.value("accprofile") for entry in inventory.values()):
                raise ValueError("administrator profile missing from inventory")
        if {name: item.value("accprofile") for name, item in admins.items()} != {
            name: item.value("accprofile") for name, item in check_admins.items()
        }:
            raise ValueError("administrator accounts differ between the two inventories")
        profiles = _management_inventory(access.query, PROFILE_TABLE)
        check_profiles = _management_inventory(access.check_query, PROFILE_TABLE)
        if "super_admin_readonly" in profiles:
            raise refuse("the check account needs the built-in super_admin_readonly profile")
        if {name: _profile_state(item) for name, item in profiles.items()} != {
            name: _profile_state(item) for name, item in check_profiles.items()
        }:
            raise ValueError("administrator profiles differ between the two inventories")
    except Rejected:
        raise
    except Exception:
        raise refuse("the independent administrator and access-profile inventories could not be verified",
                     MANAGEMENT_READBACK) from None


def api_prechecks(snapshot, profile, op, key, before, after, protected, impact, undo):
    if key.casefold().startswith("netops-sg-") or snapshot.references(API_TABLE, key):
        raise refuse("the API administrator is reserved or referenced by the configuration")
    if after is not None:
        name = after.get("accprofile", "")
        profiles = snapshot.entries(PROFILE_TABLE) or {}
        if name not in profiles or name.casefold() in BUILTIN_PROFILES:
            raise refuse("the API administrator needs an existing non-built-in access profile")
        if TRUSTED_IP not in after:
            raise refuse("the API administrator needs a single IPv4 trusted host")
        ip = ipaddress.IPv4Address(after[TRUSTED_IP])
        if ip.is_unspecified or ip.is_loopback or ip.is_multicast or ip.is_reserved:
            raise refuse("the API administrator needs a unicast IPv4 trusted host")
    _management_impact(key, impact, undo)
    return []


def api_state(entry):
    """Read the scoped account and its single trusted-host slot."""
    attrs = {name: " ".join(attr.values) for name, attr in entry.attrs.items() if not attr.unset}
    for name, default in API_DEFAULTS.items():
        if attrs.get(name) == default:
            del attrs[name]
    trusthost = entry.section("trusthost")
    if (trusthost is None or trusthost.attrs or trusthost.sub or set(trusthost.entries) != {"1"}
            or set(entry.sub) != {"trusthost"}):
        raise refuse("the API administrator does not have exactly one trusted host slot")
    host = trusthost.entries["1"]
    values = host.values("ipv4-trusthost")
    if (host.sub or host.entries or not host.attrs.keys() <= {"ipv4-trusthost", "type", "ipv6-trusthost"}
            or any(attr.unset for attr in host.attrs.values())
            or len(values) != 2 or values[1] != "255.255.255.255"
            or host.value("type", "ipv4-trusthost") != "ipv4-trusthost"
            or host.value("ipv6-trusthost", "::/0") != "::/0"):
        raise refuse("the API administrator trusted host slot is not a single IPv4 address")
    return {**attrs, TRUSTED_IP: values[0]}


def render_api(profile, op, key, assign, remove):
    from netops_admin import fortios

    if op == "delete":
        return None
    address = assign.pop(TRUSTED_IP, None)
    lines = [f"config {API_TABLE}", "    edit " + fortios._quoted(key)]
    lines += [f"        set {name} {fortios._value(profile, name, value)}" for name, value in sorted(assign.items())]
    lines += [f"        unset {name}" for name in sorted(remove)]
    if address is not None:
        lines += ["        config trusthost", "            edit 1",
                  f"                set ipv4-trusthost {address} 255.255.255.255",
                  "            next", "        end"]
    return lines + ["    next", "end"]


def predict_api(tree, plan):
    from netops_admin.fortios import l1_fortios

    key = plan["key"]
    section = tree.sub.setdefault(API_TABLE, l1_fortios.Node((API_TABLE,), 0))
    after = plan["predicted"]["after"]
    if after is None:
        section.entries.pop(key, None)
        if not section.entries:
            tree.sub.pop(API_TABLE)
        return
    path = (API_TABLE, key)
    old = section.entries.get(key)
    entry = section.entries[key] = l1_fortios.Node(path, 0)
    entry.attrs.update({name: l1_fortios.Attr((value,), 0) for name, value in after.items() if name != TRUSTED_IP})
    if old is not None and "vdom" in old.attrs:
        entry.attrs["vdom"] = old.attrs["vdom"]
    slot = entry.sub["trusthost"] = l1_fortios.Node((*path, "trusthost"), 0)
    host = slot.entries["1"] = l1_fortios.Node((*slot.path, "1"), 0)
    host.attrs["ipv4-trusthost"] = l1_fortios.Attr((after[TRUSTED_IP], "255.255.255.255"), 0)


def api_checksum(access):
    from netops_admin import fortios

    try:
        accounts = _management_inventory(access.query, API_TABLE)
        text = access.query(API_CHECKSUM)
        fields = API_CHECKSUM_VALUE.findall(text)
        if ("--More--" in text or "\ufffd" in text or fortios.cli_error("\n" + text)
                or len(fields) != len(accounts)):
            raise ValueError("incomplete API administrator checksums")
        return hashlib.sha256(b"".join(sorted(bytes.fromhex(value) for value in fields))).hexdigest()
    except Exception:
        raise refuse("the FortiOS API administrator configuration checksum could not be verified",
                     MANAGEMENT_READBACK) from None


def api_events(access):
    from netops_admin import fortios

    filters = ("execute log filter device memory", "execute log filter category event",
               "execute log filter field cfgpath system.api-user", "execute log filter view-lines 25")
    try:
        for command in (*filters, "execute log display"):
            rc, text = access.check_query_status(command)
            if rc or "--More--" in text or "\ufffd" in text or fortios.cli_error("\n" + text):
                raise ValueError("unreadable FortiOS log result")
        returned = re.findall(r"(?m)^\s*(\d+) logs? returned\.\s*$", text)
        events = {}
        for line in text.splitlines():
            if not re.match(r"^\s*\d+:\s", line) and not line.startswith("date="):
                continue
            matches = EVENT_FIELD.findall(line)
            fields = {name: quoted or plain for name, quoted, plain in matches}
            tick = fields.get("eventtime", "")
            if (len(matches) != len(fields) or not re.fullmatch(r"[0-9]{10,20}", tick)
                    or fields.get("cfgpath") != "system.api-user" or fields.get("action") not in CONFIG_ACTIONS.values()
                    or not fields.get("cfgobj") or tick in events):
                raise ValueError("unreadable FortiOS configuration event")
            # FortiOS omits user on a scheduled automation event. Such events establish the
            # cursor, but only a new event naming the write identity can confirm a write.
            events[tick] = (fields["cfgobj"], fields["action"], fields.get("user"))
        if len(returned) != 1 or int(returned[0]) != len(events):
            raise ValueError("incomplete FortiOS configuration event window")
        return events
    except Exception:
        raise refuse("the FortiOS API administrator configuration events could not be verified",
                     MANAGEMENT_READBACK) from None


def verify_api_change(access, plan, before):
    after = api_events(access)
    latest = max(before, key=int, default=None)
    if latest is not None and after.get(latest) != before[latest]:
        raise refuse("the FortiOS configuration event window no longer covers the write", MANAGEMENT_READBACK)
    new = [event for tick, event in after.items() if latest is None or int(tick) > int(latest)]
    expected = (plan["key"], CONFIG_ACTIONS[plan["op"]], access.credential.login)
    if new != [expected]:
        raise refuse("the FortiOS configuration event does not match the API administrator write",
                     MANAGEMENT_READBACK)
    checksum = api_checksum(access)
    if checksum == plan["api_checksum"] or ("api_return_checksum" in plan and checksum != plan["api_return_checksum"]):
        raise refuse("the FortiOS API administrator checksum does not match the expected transition",
                     MANAGEMENT_READBACK)
    return checksum


TABLES = {
    TABLE: TableHooks(TABLE, prechecks=snap_prechecks, readback_command=readback_command,
                      readback_parse=readback_parse, changeset_step=False, managed_attrs=tuple(sorted(NAMES))),
    PROFILE_TABLE: TableHooks(PROFILE_TABLE, prechecks=profile_prechecks, impact=True, changeset_step=False,
                              readback_code=MANAGEMENT_READBACK),
    API_TABLE: TableHooks(API_TABLE, prechecks=api_prechecks, render=render_api, predict=predict_api,
                         child_sections=("trusthost",), impact=True, changeset_step=False,
                         readback_code=MANAGEMENT_READBACK),
}
