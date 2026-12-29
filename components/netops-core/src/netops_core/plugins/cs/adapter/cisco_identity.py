"""Shared configuration scope for Cisco management and SNMP profiles."""
import hashlib
import re

from netops_core.domain import Role
from netops_core.host import current_host

_SHARED_KEY = "account-ssh-key"


def __getattr__(name):
    if name != "TABLES":
        raise AttributeError(name)
    from ..plan import cisco_accounts as accounts, cisco_management_auth as management, cisco_snmp_profile as snmp

    global TABLES
    # Reserve the shared SSH key table too: it is never a valid Cisco profile.
    TABLES = (*management.TABLES, *snmp.TABLES, *accounts.TABLES, _SHARED_KEY)
    return TABLES


def _accounts(platform, table):
    from ..plan import cisco_accounts, cisco_port_settings

    # Native parsers and unrelated tables must also work without an Admin host.
    if platform in cisco_port_settings.PLATFORMS or table not in (*cisco_accounts.TABLES, _SHARED_KEY):
        return cisco_accounts
    return current_host(Role.ADMIN).admin_accounts


def supports(platform, table):
    from ..plan import cisco_management_auth as management
    from ..plan import cisco_port_settings as ports, cisco_snmp_profile as snmp

    accounts = _accounts(platform, table)
    return (accounts.supports(platform, table) or platform in ports.PLATFORMS
            and table in (*management.TABLES, *snmp.TABLES)
            and (platform != "nxos" or table != snmp.GROUP)
            and (table != snmp.vacm.VIEW or platform == "iosxe"))


def entries(platform, snapshot, table, key, entry_type):
    from ..plan import cisco_management_auth as management
    from ..plan import cisco_snmp_profile as snmp

    accounts = _accounts(platform, table)
    if accounts.supports(platform, table):
        state = accounts.read(platform, table, key, accounts.scope(snapshot, table, key))
    elif table in snmp.TABLES:
        state = snmp.parse(platform, table, key, snapshot.lines)
    elif table == management.VTY:
        header = management.header(platform, table, key)
        blocks = [block for block in snapshot.blocks if block.header == header]
        if len(blocks) != 1:
            raise management.refuse("the VTY block is absent or ambiguous")
        state = management.parse(platform, table, [line.strip() for line in blocks[0].children])
    else:
        state = management.parse(platform, table, snapshot.lines)
    if state is None:
        return {}
    entry = entry_type(key)
    entry.attributes.update(state)
    return {key: entry}


def render(platform, snapshot, table, key, before, after, *, undo=False, generated_notify=None):
    from ..plan import cisco_management_auth as management
    from ..plan import cisco_snmp_profile as snmp

    if table in snmp.TABLES:
        snmp.validate(platform, table, snapshot, key, before, after)
        if generated_notify is not None:
            before, after = (snmp.vacm.with_notify(state, generated_notify) for state in (before, after))
        renderer = snmp.render
    else:
        management.validate(platform, table, snapshot, key, before, after, undo=undo)
        renderer = management.render
    return renderer(platform, table, key, before, after), renderer(platform, table, key, after, before)


def _without_target(lines, platform, table, key):
    from ..plan import cisco_management_auth as management
    from ..plan import cisco_snmp_profile as snmp

    accounts = _accounts(platform, table)
    if accounts.supports(platform, table):
        return accounts.omit_scope(lines, table, key, platform=platform)
    if table in snmp.TABLES:
        return [line for line in lines if not snmp.owns(table, key, line)]
    spec = management.settings(platform, table)
    header = management.header(platform, table, key)
    scope = header is None
    kept = []
    for line in lines:
        if header is not None and line and not line.startswith(" "):
            scope = line == header
        if scope and any(setting.owns(line.strip() if header else line) for setting in spec.values()):
            continue
        kept.append(line)
    return kept


def rest_digest(platform, snapshot, table, key, volatile, *, safeguard=None):
    from ..plan import cisco_port_settings as ports

    lines = ports.digest_lines(snapshot.lines, volatile)
    if safeguard:
        kept, skipping = [], False
        for line in lines:
            if not line.startswith(" ") and not (skipping and line == "end-job"):
                skipping = line in ("scheduler job name " + safeguard, "scheduler schedule name " + safeguard)
            if not skipping:
                kept.append(line)
        lines = kept
    lines = _without_target(lines, platform, table, key)
    return hashlib.sha256("\n".join(lines).encode()).hexdigest()


def snapshot_after(text, plan):
    from ..plan import cisco_management_auth as management
    from ..plan import cisco_snmp_profile as snmp

    platform, table, key = (plan[field] for field in ("platform", "table", "key"))
    accounts = _accounts(platform, table)
    after = plan["predicted"]["after"]
    lines = _without_target(text.splitlines(), platform, table, key)
    if after is not None:
        if accounts.supports(platform, table):
            new = accounts.predicted_lines(plan)
            index = len(lines) - (lines[-1] == "end")
        elif table in snmp.TABLES:
            new = snmp.render(platform, table, key, None, after)[1:-1]
            index = len(lines) - (lines[-1] == "end")
        else:
            new = [setting.write(after[name]) for name, setting in management.settings(platform, table).items()
                   if name in after]
            header = management.header(platform, table, key)
            if header:
                index = lines.index(header) + 1
                indent = "  " if platform == "nxos" else " "
                new = [indent + line for line in new]
            else:
                index = len(lines) - (lines[-1] == "end")
        lines[index:index] = new
    return "\n".join(lines) + "\n"


def live_prechecks(access, device, plan, snapshot_text):
    from ..plan import cisco_accounts as accounts, cisco_management_auth as management
    from ..plan import cisco_snmp_profile as snmp

    if plan["table"] in snmp.TABLES:
        return snmp.live_prechecks(access, device, plan, snapshot_text)

    from ..plan import ios, nxos
    from . import exec_ios, exec_nxos

    AccessError = current_host(Role.ADMIN).access.AccessError

    platform = device.platform
    try:
        adapter = exec_nxos if platform == "nxos" else exec_ios
        if platform == "nxos":
            exec_nxos._require_oob_management(access, nxos.load(snapshot_text, plan["firmware"]))
        else:
            exec_ios._management(access, ios.load(snapshot_text, plan["firmware"]), require_all=True)
        spec = adapter.prompt_spec(adapter.hostname(access, snapshot_text))
        management.fresh_logins(access, platform, plan, spec)
        if accounts.supports(platform, plan["table"]):
            accounts.fresh_check(access, platform)
    except (AccessError, OSError):
        raise management.refuse("the current administrator SSH login cannot be verified") from None
    plan["prechecks"].append("proved the current SSH management path and a new privileged login")
    return []


def observe(access, plan):
    from ..plan import cisco_accounts as accounts, cisco_management_auth as management
    from ..plan import cisco_port_settings as ports, cisco_snmp_profile as snmp

    platform, table, key = (plan[field] for field in ("platform", "table", "key"))
    if accounts.supports(platform, table):
        return accounts.observe(access, plan)
    header = management.header(platform, table, key)
    if header is not None:
        pattern = r"^line vty"
        expression = '"' + pattern + '"' if platform == "nxos" else pattern
        text = ports._check_query(access, platform, "show running-config | section " + expression)
        lines = text.splitlines()
        if lines.count(header) != 1:
            raise management.refuse("the scoped VTY readback is incomplete")
        index = lines.index(header) + 1
        body = []
        while index < len(lines) and lines[index].startswith(" "):
            body.append(lines[index].strip())
            index += 1
        return management.parse(platform, table, body)
    prefix = (snmp.prefix(table, key).replace(".", "[.]") + "( |$)" if table in snmp.TABLES
              else "ip ssh " if platform != "nxos" else "ssh ")
    pattern = "^hostname |^" + prefix + "|^no " + prefix
    expression = '"' + pattern + '"' if platform == "nxos" else pattern
    command = "show running-config | include " + expression
    vacm = snmp.vacm.manages(platform, table)
    text = snmp.vacm.read(access, command, check=True) if vacm else ports._check_query(access, platform, command)
    lines = [line.rstrip() for line in text.splitlines() if line.strip()]
    if sum(bool(re.fullmatch(r"hostname \S+", line)) for line in lines) != 1 or any(
            not re.match(pattern, line) for line in lines):
        message = "the scoped Cisco configuration readback is incomplete"
        raise snmp.vacm.refuse(message) if vacm else management.refuse(message)
    if table in snmp.TABLES:
        state = snmp.parse(platform, table, key, lines)
        if vacm:
            expected = snmp.vacm.with_notify(state, plan.get(snmp.vacm.OPERATIONAL_NOTIFY))
            snmp.vacm.operational(access, table, key, expected, check=True)
        return state
    return management.parse(platform, table, lines)
