"""Scoped Cisco SNMPv3 authPriv groups and trap receivers."""
from ipaddress import IPv4Address
import re

from netops_admin import plugin_host
import netops_admin
from netops_admin import cisco_snmp_vacm as vacm
from netops_admin.errors import Rejected
from netops_admin.slots import SECRET_CREATE, SECRET_REMOVE

GROUP = "snmpv3-group"
HOST = "snmpv3-host"
TABLES = (GROUP, HOST, vacm.VIEW)
NAME = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")
GROUP_LINE = re.compile(r"snmp-server group \S+ v3 priv read (" + NAME.pattern + r")")
IOS_HOST = re.compile(r"snmp-server host \S+ (?:traps )?version 3 priv (" + NAME.pattern + r")")
NX_HOST = re.compile(r"snmp-server host \S+ traps version 3 priv (" + NAME.pattern + r")")
NX_HOST_VRF = re.compile(r"snmp-server host \S+ use-vrf (" + NAME.pattern + r")")


def refuse(message):
    return Rejected([message], reason_codes=["action_unsupported"])


def prefix(table, key):
    return "snmp-server " + {GROUP: "group ", HOST: "host ", vacm.VIEW: "view "}[table] + key


def owns(table, key, line):
    name = prefix(table, key)
    body = line.removeprefix("no ")
    return body == name or body.startswith(name + " ")


def parse(platform, table, key, lines):
    if vacm.manages(platform, table):
        return vacm.parse(table, key, lines)
    matches = [line for line in lines if owns(table, key, line)]
    if not matches:
        return None
    pattern = GROUP_LINE if table == GROUP else NX_HOST if platform == "nxos" else IOS_HOST
    bindings = [match[1] for line in matches if (match := pattern.fullmatch(line))]
    vrfs = [match[1] for line in matches if platform == "nxos" and table == HOST
            and (match := NX_HOST_VRF.fullmatch(line))]
    if len(bindings) != 1 or len(vrfs) > 1 or len(matches) != len(bindings) + len(vrfs):
        raise refuse("the selected SNMP object has an ambiguous or unsupported configuration")
    state = {"read-view" if table == GROUP else "user": bindings[0]}
    if vrfs:
        state["use-vrf"] = vrfs[0]
    return state


def render(platform, table, key, before, after):
    if vacm.manages(platform, table):
        return vacm.render(table, key, before, after)
    name = prefix(table, key)
    vrf = (after or before).get("use-vrf")
    if after is None:
        if table == GROUP:
            line = "no " + name + " v3 priv"
        elif platform == "nxos":
            line = "no " + name + " traps version 3 priv " + before["user"]
        else:
            line = "no " + name + " traps version 3 priv " + before["user"]
    elif table == GROUP:
        line = name + " v3 priv read " + after["read-view"]
    else:
        line = name + (" traps" if platform == "nxos" else "") + " version 3 priv " + after["user"]
    lines = [line]
    if vrf:
        vrf_line = name + " use-vrf " + vrf
        lines = [line, vrf_line] if after else ["no " + vrf_line, line]
    return ["configure terminal", *lines, "end"]


def validate(platform, table, snapshot, key, before, after):
    if vacm.manages(platform, table):
        vacm.validate(table, snapshot, key, before, after)
    elif table == HOST:
        try:
            address = IPv4Address(key)
        except ValueError:
            raise refuse("the trap receiver must be one canonical unicast IPv4 address") from None
        if address.is_multicast or address.is_unspecified or address.is_loopback or address.is_reserved:
            raise refuse("the trap receiver must be one canonical unicast IPv4 address")
        for state in (before, after):
            vrf = (state or {}).get("use-vrf")
            if vrf and vrf not in ("default", "management") and "vrf context " + vrf not in snapshot.lines:
                raise refuse("the trap receiver requires an existing VRF")
    elif after and not any(line.startswith("snmp-server view " + after["read-view"] + " ")
                           for line in snapshot.lines):
        raise refuse("the SNMP group requires an existing explicit read view")


def _ios_user_rows(text):
    """Read user blocks through their final group field before accepting an absence."""
    if not text.strip():
        return []
    prefix, *blocks = re.split(r"^[ \t]*User name:[ \t]+", text.strip(), flags=re.M | re.I)
    if prefix.strip() or not blocks:
        raise Rejected(["the show snmp user inventory is unreadable"], reason_codes=["secret_readback_unverified"])
    rows = []
    seen = set()
    for block in blocks:
        name, _, fields = block.partition("\n")
        name = name.strip()
        groups = re.findall(r"^[ \t]*Group[- ]name:[ \t]*(\S+)[ \t]*\r?$", fields, re.M | re.I)
        if not re.fullmatch(r"\S+", name) or name.casefold() in seen or len(groups) != 1:
            raise Rejected(["the show snmp user inventory is incomplete"], reason_codes=["secret_readback_unverified"])
        seen.add(name.casefold())
        rows.append((name, groups[0], fields))
    return rows


def _user_exists(platform, key, text):
    if platform != "nxos":
        name = re.findall(r"^\s*User name:\s*(\S+)\s*$", text, re.M | re.I)
        auth = re.findall(r"^\s*Authentication Protocol:\s*(\S+)\s*$", text, re.M | re.I)
        privacy = re.findall(r"^\s*Privacy Protocol:\s*(\S+)\s*$", text, re.M | re.I)
        return name == [key] and len(auth) == len(privacy) == 1 and all(
            value.lower() != "none" for value in (auth[0], privacy[0]))
    rows = [line.split() for line in text.splitlines()]
    return any(len(row) >= 3 and row[0] == key and row[1].lower().startswith(("sha", "md5"))
               and row[2].lower().startswith("aes") for row in rows)


def live_prechecks(access, device, plan, snapshot_text):
    from netops_admin.cisco_port_settings import _check_query

    platform, table, key = plan["platform"], plan["table"], plan["key"]
    before, after = plan["predicted"]["before"], plan["predicted"]["after"]
    if vacm.manages(platform, table):
        return _vacm_prechecks(access, device, plan, snapshot_text, before, after)
    # Verify both directions before changing a configuration whose inverse could otherwise lose a binding.
    if table == HOST:
        if platform != "nxos":
            user = (before or after)["user"]
            # The first/last recipient of an IOS user can create/remove a notify view
            # used by the group. Keep that boundary outside a one-address operation.
            peers = [line for line in snapshot_text.splitlines()
                     if (matched := IOS_HOST.fullmatch(line)) and matched[1] == user and not owns(HOST, key, line)]
            if not peers:
                raise refuse("configure the first IOS trap recipient for this user before managing additional receivers")
        for user in sorted({state["user"] for state in (before, after) if state}):
            command = "show snmp user" if platform == "nxos" else "show snmp user " + user
            if not _user_exists(platform, user, _check_query(access, platform, command)):
                raise refuse("the trap receiver requires a verified authPriv user")
    elif after is None:
        users = _ios_user_rows(_read_users(access, platform, "show snmp user", check=True))
        if any(group == key for _, group, _ in users):
            raise Rejected(["the SNMP group is in use"], reason_codes=["snmp_group_in_use"])
    return []


def _vacm_prechecks(access, device, plan, snapshot_text, before, after):
    from netops_admin import cisco_identity

    table, key = plan["table"], plan["key"]
    vacm.operational(access, table, key, vacm.with_notify(before, plan.get(vacm.OPERATIONAL_NOTIFY)), check=False)
    if cisco_identity.observe(access, plan) != before:
        raise vacm.refuse("the two SSH accounts disagree on the selected SNMP configuration")
    if table == vacm.VIEW:
        group_rows = [vacm.groups(vacm.read(access, "show snmp group", check=check)) for check in (False, True)]
        references = [{row[0] for row in rows if key in row[-1]}
                      for rows in group_rows]
        configured = vacm.configured_groups(snapshot_text, key)
        if references[0] != references[1] or not configured <= references[0]:
            raise vacm.refuse("the two SSH accounts disagree on SNMP view references")
        relevant = references[0]
    else:
        relevant = {key}
    if not relevant:
        plan["prechecks"].append("both SSH accounts verified the selected SNMP state")
        return []

    inventories = []
    for check in (False, True):
        text = vacm.read(access, "show snmp user", check=check)
        inventories.append({(name, group) for name, group, _ in _ios_user_rows(text) if group in relevant})
    if inventories[0] != inventories[1]:
        raise vacm.refuse("the two SSH accounts disagree on SNMP group membership")

    accounts = set(device.accounts) | set((device.protected or {}).get(USER, ()))
    for credential in (access.credential, access.check_credential):
        if credential:
            accounts.add(credential.login)
    managed = {name.casefold() for name in accounts}
    admin_users = any(name.casefold() in managed for name, _ in inventories[0])
    if table == vacm.VIEW and admin_users and plan.get("endpoint_impact") != key:
        raise vacm.refuse("endpoint_impact must name an SNMP view used by an administrator account",
                          "endpoint_impact_required")
    if table == GROUP and (admin_users or inventories[0] and (
            before is None or after is None or before.get(vacm.LEVEL) != after.get(vacm.LEVEL))):
        raise vacm.refuse("the SNMP group is in use", "snmp_group_in_use")
    if table == GROUP and inventories[0] and plan.get("endpoint_impact") != key:
        raise vacm.refuse("endpoint_impact must name the SNMP group used by existing SNMP users",
                          "endpoint_impact_required")
    plan["prechecks"].append("both SSH accounts verified the selected SNMP state and its administrators")
    return []


# IOS stores these users outside running-config. NX-OS can expose localized keys in it,
# but show snmp user gives both platforms an operational read that carries no keys.
USER = "snmpv3-user"
USER_SLOTS = ("auth-pwd", "priv-pwd")
NX_USER_ROLE = "network-operator"
NX_SYNC_OFF = "snmp-server disable snmp-aaa sync"


def reject_user_update(platform, request):
    if platform != "iosxe" or getattr(request, "table", None) != USER or request.op != "update":
        return
    changes = getattr(request, "changes", {}) or {}
    if set(changes) & {*USER_SLOTS, *(slot + "-ref" for slot in USER_SLOTS)}:
        raise vacm.refuse("SNMP user keys cannot be verified; use approved delete and create requests",
                          "snmp_user_keys_unverifiable")
    if "group" in changes:
        raise vacm.refuse("an IOS XE SNMP group move replaces the user's authentication and privacy settings",
                          "snmp_user_group_move_unsupported")
    raise refuse("an SNMP user update requires a supported operation")


def user_plan(platform, snapshot_text, device, access, request, tag_key):
    from netops_admin import engine, ios, nxos
    fortios_secrets = plugin_host.exports("fortios_secrets")
    from netops_admin.profiles import find_profile, firmware_support

    model = nxos if platform == "nxos" else ios
    snapshot = model.load(snapshot_text, device.firmware)
    profile = find_profile(platform, USER, snapshot.firmware)
    key = request.key
    protected = set(device.accounts) | set(device.protected.get(USER, ()))
    if request.op not in ("create", "delete") or request.endpoint_impact is not None or not NAME.fullmatch(key):
        raise refuse("an SNMP user operation takes one authPriv user name")
    if key.casefold() in {name.casefold() for name in protected}:
        raise refuse("the SNMP user name is reserved by the administrator inventory")
    if platform == "nxos" and NX_SYNC_OFF not in snapshot.lines:
        raise refuse("NX-OS requires SNMP and AAA synchronization disabled")
    for line in snapshot.lines:
        words = line.split()
        if words[:2] == ["snmp-server", "host"] and key.casefold() in {word.casefold() for word in words[3:]}:
            raise refuse("the user name is already present in an SNMP binding")
    before, corroborated = (user_state(access, platform, key, check=check) for check in (False, True))
    if before != corroborated:
        raise refuse("the two SSH accounts disagree on the selected SNMP user")
    if request.op == "create":
        if before is not None or any(line.casefold().startswith("snmp-server user " + key.casefold() + " ")
                                     for line in snapshot.lines):
            raise refuse("the SNMP user already exists")
        changes = engine.canonical_changes(profile, request.changes)
        group = changes.get("group")
        refs = {name: changes.get(name + "-ref") for name in USER_SLOTS}
        if not group or not all(refs.values()) or len(set(refs.values())) != len(USER_SLOTS):
            raise refuse("an SNMP user requires a group and two distinct secret slots")
        if platform == "nxos" and group != NX_USER_ROLE:
            raise refuse("the SNMP user requires the network-operator role")
        if platform != "nxos":
            if platform == "iosxe":
                vacm.check_name(GROUP, group, snapshot.lines)
                group_state = vacm.parse(GROUP, group, snapshot.lines, user_group=True)
            else:
                group_state = parse(platform, GROUP, group, snapshot.lines)
            if not group_state or group_state.get(vacm.LEVEL, vacm.DEFAULT_LEVEL) != vacm.DEFAULT_LEVEL:
                raise refuse("the user requires an existing authPriv group with an explicit read view")
        bundle = plugin_host.plugin_call(
            "secret_bundle.load", "fortios", dict(access=plugin_host.as_api(access),
            refs={name: (ref, profile.attributes[name + "-ref"]) for name, ref in refs.items()}))
        command = user_command(platform, key, group, refs)
        try:
            bundle.check_public_values((key, group, *refs.values(), command, device.name, request.request_id))
        except fortios_secrets.SecretUnusable:
            raise Rejected(["a public field contains a loaded value"],
                           reason_codes=[fortios_secrets.VALUE_UNSUPPORTED]) from None
        access.secret_bundle = bundle
        after = {"group": group}
        fields = {"secret_operation": SECRET_CREATE, "secret_refs": refs, "secret_tags": bundle.tags(tag_key)}
        prechecks = ["the two vault slots are resolved only at the SSH write boundary"]
    else:
        if request.changes or before is None:
            raise refuse("deleting an SNMP user requires a verified existing authPriv user and empty changes")
        after = None
        command = user_remove_command(platform, key, before["group"])
        fields = {"secret_operation": SECRET_REMOVE}
        prechecks = ["no configured notification host references the selected SNMP user"]
    rest = user_config_digest(snapshot_text, platform, key, device.firmware)
    plan = {
        "format": engine.PLAN_FORMAT, "admin_version": netops_admin.__version__, "platform": platform,
        "firmware": snapshot.firmware, "firmware_support": firmware_support(profile, snapshot.firmware),
        "table": USER, "op": request.op, "key": key, "device": device.name, "request_id": request.request_id,
        "request_sha256": request.fingerprint(), "reason_characters": len(request.reason),
        "user_request_characters": len(request.user_request), "rest_sha256": rest,
        "snapshot_sha256": user_config_digest(snapshot_text, platform, None, device.firmware),
        "prechecks": ["both accounts corroborate the selected SNMP user state", *prechecks],
        "commands": ["configure terminal", command, "end"], "inverse": [],
        "predicted": {"before": before, "after": after}, "ignored_attributes": [],
        "inverse_identity_changes": [], "rollback_evidence": profile.rollback_evidence, "safeguard_id": None,
        **fields,
    }
    plan["plan_sha256"] = engine.plan_digest(plan)
    return plan


def user_command(platform, key, group, refs):
    placeholder = plugin_host.exports("fortios_secrets").placeholder

    auth, priv = (placeholder(refs[name]) for name in USER_SLOTS)
    if platform == "nxos":
        return f"snmp-server user {key} {group} auth sha {auth} priv aes-128 {priv}"
    return f"snmp-server user {key} {group} v3 auth sha {auth} priv aes 128 {priv}"


def user_remove_command(platform, key, group):
    command = f"no snmp-server user {key}"
    return command if platform == "nxos" else f"{command} {group} v3"


def user_config_digest(text, platform, key, firmware):
    import hashlib
    from netops_admin import cisco_port_settings as ports, ios, nxos

    model = nxos if platform == "nxos" else ios
    lines = ports.digest_lines(model.load(text, firmware).lines, model.VOLATILE_HEADER)
    excluded = model.VOLATILE_HEADER + (("snmp-server user " + key + " ",) if key else ())
    rest = (line for line in lines if line.strip() and not line.startswith(excluded))
    return hashlib.sha256("\n".join(rest).encode("utf-8")).hexdigest()


def _read_users(access, platform, command, *, check):
    from netops_admin import cisco_port_settings as ports, ios, nxos
    from netops_admin.access import AccessError

    query = access.check_query_status if check else access.query_status
    try:
        rc, text = query(command)
    except (AccessError, TimeoutError) as exc:
        raise ports._read_error(platform, exc) from None
    refused = nxos.cli_error("\n" + text) if platform == "nxos" else ios.refused(text)
    if rc or refused or ports.INCOMPLETE.search(text):
        raise Rejected([vacm.unread(text, command, check=check)], reason_codes=["secret_readback_unverified"])
    if platform != "nxos" and text.strip() == vacm.AGENT_DISABLED:
        raise Rejected(["the IOS SNMP agent is disabled and the user inventory is unavailable"],
                       reason_codes=["snmp_agent_disabled"])
    return text


def user_state(access, platform, key, *, check):
    text = _read_users(access, platform, "show snmp user", check=check)
    if platform == "nxos":
        if not re.search(r"^\s*SNMP USERS\s*$", text, re.M) or "NOTIFICATION TARGET USERS" not in text:
            raise refuse("the SNMP user inventory is incomplete")
        local, remote = text.split("NOTIFICATION TARGET USERS", 1)
        if not re.search(r"^\s*User\s+Auth\s+Priv\(enforce\)\s+Groups", local, re.M):
            raise refuse("the SNMP user inventory is incomplete")
        if any(row.split() and row.split()[0].casefold() == key.casefold() for row in remote.splitlines()):
            raise refuse("the selected name also belongs to an SNMP notification target user")
        rows = [row.split() for row in local.splitlines() if row.split() and row.split()[0].casefold() == key.casefold()]
        if not rows:
            return None
        if (len(rows) != 1 or len(rows[0]) != 4 or rows[0][:2] != [key, "sha"]
                or not re.fullmatch(r"aes-128(?:\((?:yes|no)\))?", rows[0][2], re.I)
                or not NAME.fullmatch(rows[0][3])):
            raise refuse("the selected SNMP user is ambiguous or has another security profile")
        return {"group": rows[0][3]}
    selected = next((row for row in _ios_user_rows(text) if row[0].casefold() == key.casefold()), None)
    if selected is None:
        return None
    name, group, fields = selected
    if name != key or not re.search(r"^\s*storage-type:.*\bactive\s*$", fields, re.M):
        raise refuse("the selected SNMP user is ambiguous or inactive")
    auth = re.findall(r"^\s*Authentication Protocol:\s*(\S+)\s*$", fields, re.M | re.I)
    priv = re.findall(r"^\s*Privacy Protocol:\s*(\S+)\s*$", fields, re.M | re.I)
    if (not NAME.fullmatch(group) or len(auth) != 1 or auth[0].upper() != "SHA"
            or len(priv) != 1 or priv[0].upper() != "AES128"):
        raise refuse("the selected SNMP user has another security profile")
    return {"group": group}


class UserSpec:
    """Resolve the approved slots only while typing the single sensitive command."""

    sensitive_answers = True

    def __init__(self, base, plan, bundle):
        self.base = base
        self.plan = plan
        self.bundle = bundle

    def __getattr__(self, name):
        return getattr(self.base, name)

    def value(self, attribute, ref):
        placeholder = plugin_host.exports("fortios_secrets").placeholder

        return self.bundle.resolve('set %s "%s"' % (attribute, placeholder(ref))).split('"', 2)[1]

    def resolve(self, line, _access):
        placeholder = plugin_host.exports("fortios_secrets").placeholder

        if line != self.plan["commands"][1]:
            return line
        for attribute, ref in self.plan["secret_refs"].items():
            slot = placeholder(ref)
            line = line.replace(slot, self.value(attribute, ref), 1)
        return line



def verify_user(access, plan, text, *, side):
    platform, key = plan["platform"], plan["key"]
    expected = plan["predicted"][side]
    if user_config_digest(text, platform, key, plan["firmware"]) != plan["rest_sha256"]:
        return False
    if side == "before" and plan["op"] == "delete" and (
            user_config_digest(text, platform, None, plan["firmware"]) != plan["snapshot_sha256"]):
        return False
    if expected is None and any(line.casefold().startswith("snmp-server user " + key.casefold() + " ")
                                for line in text.splitlines()):
        return False
    return all(user_state(access, platform, key, check=check) == expected for check in (False, True))


def execute_user(runtime, adapter, access, record, plan, device):
    from netops_admin import admin_accounts, execute

    try:
        text = access.snapshot()
        accounts = admin_accounts.observe(runtime, adapter, access, device, text)
        if not admin_accounts.match(record, accounts) or not verify_user(access, plan, text, side="before"):
            return execute._finish(runtime, record, "rejected", "the SNMP user scope changed before the write",
                                   reason_code="plan_changed")
    except Exception:
        return execute._finish(runtime, record, "rejected", "the SNMP user scope could not be verified",
                               reason_code="secret_readback_unverified")
    spec = adapter.prompt_spec(record["hostname"])
    if plan["op"] == "create":
        spec = UserSpec(spec, plan, access.secret_bundle)
    execute._step(runtime, record, "change_start")
    verified = False
    try:
        if access.apply(plan["commands"], spec) != len(plan["commands"]):
            raise refuse("the device did not acknowledge the SNMP operation")
        text = access.snapshot()
        accounts = admin_accounts.observe(runtime, adapter, access, device, text)
        verified = admin_accounts.match(record, accounts) and verify_user(access, plan, text, side="after")
    except Exception:
        pass
    if not verified:
        return execute._finish(runtime, record, "unknown", "SNMP user operation could not be verified",
                               reason_code="secret_readback_unverified")
    execute._step(runtime, record, "postcheck_passed")
    return _save_user(runtime, adapter, access, record, plan)


def _save_user(runtime, adapter, access, record, plan, reason=None):
    """Save the verified state like any other Cisco change; every failure ends with a reason that blocks the device."""
    from netops_admin import execute

    if not execute._persist(runtime, adapter, access, record):
        return execute._finish(runtime, record, "confirmed", "not persisted")
    try:
        saved = verify_user(access, plan, access.snapshot(), side="after")
    except Exception as exc:
        execute._step(runtime, record, "saved_check_failed", type(exc).__name__)
        return execute._finish(runtime, record, "confirmed", "saved configuration unverified")
    if not saved:
        execute._step(runtime, record, "saved_check_failed")
        return execute._finish(runtime, record, "confirmed", "foreign change during save")
    return execute._finish(runtime, record, "confirmed", reason)


def recover_user(runtime, device, record):
    from netops_admin import admin_accounts, execute
    from netops_admin.access import operation

    adapter = execute._adapter(device.platform, table=USER)
    plan = execute._stored_plan(runtime, record)
    steps = {step["step"] for step in record["steps"]}
    execute._step(runtime, record, "recovery_start")
    try:
        with operation(runtime.access_factory(device)) as access:
            text = access.snapshot()
            accounts = admin_accounts.observe(runtime, adapter, access, device, text)
            if admin_accounts.match(record, accounts):
                if "postcheck_passed" in steps and verify_user(access, plan, text, side="after"):
                    return _save_user(runtime, adapter, access, record, plan, "confirmed before the interruption")
                if verify_user(access, plan, text, side="before"):
                    return execute._finish(runtime, record, "rejected", "the SNMP user starting state remains",
                                           reason_code="interrupted_before_mutation")
    except Exception:
        pass
    return execute._finish(runtime, record, "unknown", "interrupted SNMP user operation could not be verified",
                           reason_code="secret_readback_unverified")
