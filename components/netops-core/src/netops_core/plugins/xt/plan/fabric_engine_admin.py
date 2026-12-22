"""Plan and independently verify Fabric Engine profiles behind the G5 guard."""

from __future__ import annotations

import ipaddress
from collections import Counter
from dataclasses import asdict, replace
from os import environ

from netops_core.domain import Role
from netops_core.host import current_host
from netops_core.session import SessionError

from ..adapter import exec_fabric_engine, fabric_engine_save as persistence
from ..identity import fabric_engine_config
from . import fabric_engine_accounts as accounts, fabric_engine_fabric as fabric
from . import fabric_engine_l2 as l2, fabric_engine_l3 as l3
from . import fabric_engine_services as services

ACCOUNT_TYPES = {"local-account": accounts.AccountPlan, "snmpv3-user": accounts.SnmpUserPlan}
CREDENTIAL_ENV = {
    "password": "NETOPS_FABRIC_ENGINE_ACCOUNT_PASSWORD",
    "authentication": "NETOPS_FABRIC_ENGINE_SNMP_AUTH_PASSWORD",
    "privacy": "NETOPS_FABRIC_ENGINE_SNMP_PRIV_PASSWORD",
}


def credentials(plan, reverse):
    if isinstance(plan, l2.Plan) or reverse:
        return None
    slots = (plan.credential_slot,) if isinstance(plan, accounts.AccountPlan) else plan.credential_slots
    values = {slot: environ.get(CREDENTIAL_ENV[slot], "") for slot in slots}
    if any(not 8 <= len(value) <= 64 or not value.isascii() or not value.isprintable()
           for value in values.values()) or len(set(values.values())) != len(values):
        raise l2.Refused("fabric_engine_credentials_unavailable")
    return values


def account_removal_password():
    return environ.get(CREDENTIAL_ENV["password"])


def _protection(device, config, writer, checker):
    protected = {(table, key) for table, keys in device.protected.items() for key in keys}
    protected.update(("local-account", name) for name in (writer.login, checker.login, *device.accounts))
    for address in (device.address, device.check_address):
        if address is not None:
            try:
                protected.add(("management-address", str(ipaddress.IPv4Address(address))))
            except ipaddress.AddressValueError:
                pass
    management_vlans, _ = l2.management_vlan_ids(config)
    for vlan in management_vlans:
        protected.update({("vlan", vlan), ("interface", "vlan " + vlan)})
    for row in config.entries:
        if row.verb == "ip address" and row.path and row.path[0].kind.startswith("management"):
            address = row.arguments[0].split("/")[0]
            protected.add(("management-address", address))
    return l2.Protection(frozenset(device.fabric_engine_isolated), frozenset(protected), writer.login != checker.login)


def _reads(shell, table, key):
    if table in ("interface", "lacp", "vlan-membership", "mlt-member"):
        return {"operational": shell.run(l2.port_query(key.rsplit(":", 1)[-1]))}
    if table == "bgp-neighbor":
        return {"operational": shell.run(l3.BGP_QUERY)}
    if table == "isis":
        return {"operational": shell.run(fabric.ISIS_ADJACENCY_QUERY)}
    if table == "spbm":
        return {"operational": shell.run(fabric.SPBM_QUERY), "adjacency": shell.run(fabric.ISIS_ADJACENCY_QUERY)}
    if table == "virtual-ist":
        return {"operational": shell.run(fabric.VIST_QUERY), "spbm_operational": shell.run(fabric.SPBM_QUERY)}
    if table == "smlt":
        return {"operational": shell.run(fabric.smlt_query(key)), "vist_operational": shell.run(fabric.VIST_QUERY)}
    if table == "system-name":
        return {"operational": shell.run(services.SYSNAME_QUERY)}
    if table == "snmp-host":
        return {"operational": shell.run(services.SNMP_HOST_QUERY)}
    return {}


def _plan(device, profile, request, config, writer, checker, system_id=None):
    domain = current_host(Role.ADMIN).profiles.fabric_engine_domain(request.table)
    if request.changes.keys() - profile.attributes.keys():
        raise l2.Refused("unsupported_attributes")
    canonical_value = current_host(Role.ADMIN).request.canonical_value
    values = {key: None if value is None else canonical_value(profile.attributes[key], value, profile.platform)
              for key, value in request.changes.items()}
    for key, value in values.items():
        attr = profile.attributes[key]
        if request.op == "update" and (not attr.update or value is None and not attr.unset):
            raise l2.Refused("unsupported_attributes")
    if request.op == "create" and any(attr.required_on_create and values.get(key) is None
                                      for key, attr in profile.attributes.items()):
        raise l2.Refused("unsupported_attributes")
    protection = _protection(device, config, writer, checker)
    protection.require((request.table, request.key))
    if request.table in ACCOUNT_TYPES:
        if request.table == "local-account":
            return accounts.plan(writer, request.key, request.op, values, protection=protection)
        return accounts.plan_snmp_user(checker, request.key, request.op, values, protection=protection)
    reads = _reads(checker, request.table, request.key)
    if request.table == "virtual-ist":
        reads["system_id"] = system_id
    if request.table in ("virtual-ist", "isis", "spbm"):
        reads["read_management"] = checker.run
        reads["management_addresses"] = (device.address, device.check_address or device.address)
    if request.table == "snmp-host":
        reads["principal"] = checker.run(accounts.SNMP_USER_QUERY)
    return domain.plan(config, request.table, request.key, request.op, values,
                       protection=protection, endpoint_impact=request.endpoint_impact == request.key, **reads)


def _rows(table, key, values):
    """Return canonical ACLI display lines for the target state."""
    if table == "virtual-ist":
        if values is None:
            return (), ()
        root = (f"virtual-ist peer-ip {values['peer-ip']} vlan {values['vlan']}",)
        return root, (("router isis", (
            f"spbm 1 smlt-peer-system-id {values['peer-system-id']}",
            f"spbm 1 smlt-virtual-bmac {values['virtual-bmac']}",
        )),)
    if table == "smlt":
        return (), ((f"interface mlt {key}", ("smlt",) if values["configured"] == "yes" else ()),)
    if values is None:
        return (), ()
    if table == "vlan":
        return (l2.vlan_create(key, values["name"]),), ()
    if table == "vlan-membership":
        vlan, port = key.split(":")
        return (f"vlan members {vlan} {port} portmember",), ()
    if table == "mlt":
        return (f"mlt {key} enable",), ((f"interface mlt {key}", ()),)
    if table == "mlt-member":
        bundle, port = key.split(":")
        return (f"mlt {bundle} member {port}",), ()
    if table == "interface":
        # The context itself is preserved. Its non-profile lines are preserved below.
        rows = []
        if "description" in values:
            rows.append("name " + l2.quoted_label(values["description"]))
        if values["admin-state"] == "up":
            rows.append("no shutdown")
        return (), ((f"interface GigabitEthernet {key}", tuple(rows)),)
    if table == "lacp":
        rows = (("lacp key " + values["key"], "lacp enable") if values["enabled"] == "yes" else ())
        return (), ((f"interface GigabitEthernet {key}", rows),)
    if table == "vrf":
        return (f"ip vrf {key} vrfid {values['id']}",), ()
    if table == "ip-interface":
        address = l3.ip_interface(values["address"])
        return (), ((f"interface Vlan {key}", (f"ip address {address.ip} {address.netmask} {values['mac-offset']}",)),)
    if table == "static-route":
        route = l3.network_key(key)
        return (f"ip route {route.network_address} {route.netmask} {values['next-hop']} weight {values['weight']}",), ()
    if table == "ospf-interface":
        rows = (l3.OSPF_ENABLE,) if values["enabled"] == "yes" else ()
        return (), ((f"interface Vlan {key}", rows),)
    if table == "bgp-neighbor":
        return (), (("router bgp", l3.bgp_commands(key, values)[1:-1]),)
    if table == "vlan-i-sid":
        return (f"vlan i-sid {key} {values['i-sid']}",), ()
    if table == "isis":
        return ((fabric.ISIS_ENABLE,) if values["configured"] == "yes" else ()), ()
    if table == "spbm":
        rows = ("spbm 1 lsdb-trap enable",) if values["lsdb-trap"] == "yes" else ()
        return (), (("router isis", rows),)
    if table == "snmp-host":
        return (f"snmp-server host {key} v3 authPriv {values['security-name']}",), ()
    if table == "system-name":
        name = values["name"]
        return ((f'prompt "{name}"',) if values["explicit"] == "yes" else ()), ()
    if table == "ntp-server":
        return services.ntp_create(key, values["enabled"]), ()
    if table == "syslog-host":
        return (f"syslog host {key}", f"syslog host {key} address {values['address']}"), ()
    raise l2.Refused("fabric_engine_profile_unverified")


def _projection(config):
    key = config.comparison_key()
    if key is None:
        raise l2.Refused("configuration_incomplete")
    # ACLI may quote an explicit system name depending on the output source.
    return tuple((path, kind, verb, tuple(word.strip('"') for word in args)
                  if not path and (verb == "prompt" or verb == "snmp-server" and args[:1] == ("name",))
                  else args) for path, kind, verb, args in key)


def _without(rows, removable):
    remaining = removable.copy()
    kept = []
    for row in rows:
        if remaining[row]:
            remaining[row] -= 1
        else:
            kept.append(row)
    return tuple(kept), not any(remaining.values())


def _render(configs, plan, selected, reverse):
    config = configs.running
    expected = plan.before if reverse else plan.after
    values = None if expected.values is None else dict(expected.values)
    root, groups = _rows(plan.table, plan.key, values)
    selected = list(selected)
    lines = configs.running_text.splitlines()
    additions = {}
    blocks = {row.text.casefold(): index for index, row in enumerate(config.entries) if row.kind == "context"}
    for mode, commands in groups:
        index = blocks.get(mode.casefold())
        if index is None:
            root += (mode, *commands, "exit")
        else:
            selected[index] = False
            if commands:
                additions[config.entries[index].line] = commands
    end = max(index for index, line in enumerate(lines) if line.strip().lower() == "end")
    additions[end] = root
    removed = {row.line - 1 for row, owned in zip(config.entries, selected, strict=True) if owned}
    for index, row in enumerate(config.entries):
        if not selected[index] or row.kind != "context":
            continue
        next_context = next((entry.line - 1 for entry in config.entries[index + 1:] if entry.kind == "context"), end)
        for line in range(row.line, next_context):
            if lines[line].strip().lower() == "exit":
                removed.add(line)
                break
        else:
            raise l2.Refused("fabric_engine_prediction_unverified")
    rendered = []
    for index, line in enumerate(lines):
        rendered.extend(additions.get(index, ()))
        if index not in removed:
            rendered.append(line)
    predicted_text = "\n".join(rendered) + "\n"
    predicted = fabric_engine_config.parse_config(predicted_text, origin="running")
    fixed = tuple(row for row, owned in zip(_projection(config), selected, strict=True) if not owned)
    expected_rows = _projection(predicted)
    movable = Counter(expected_rows) - Counter(fixed)
    if _without(expected_rows, movable) != (fixed, True):
        raise l2.Refused("fabric_engine_prediction_unverified")

    def matches(actual):
        return _without(_projection(actual), movable) == (fixed, True)

    return predicted_text, matches


def _plan_data(plan):
    data = asdict(plan)
    if isinstance(plan, l2.Plan):
        data["before"].pop("owned")
        data["after"].pop("owned")
    return data


def stored_plan(table, data):
    fields = dict(data)
    for name in ("commands", "inverse", "prompt_transition", "credential_slots", "credential_prompts"):
        if fields.get(name) is not None:
            fields[name] = tuple(fields[name])
    if fields.get("confirmation"):
        fields["confirmation"] = l2.Confirmation(**fields["confirmation"])
    if table == "local-account":
        fields["after"] = accounts.Account(**fields["after"])
    if table in ACCOUNT_TYPES:
        return ACCOUNT_TYPES[table](**fields)
    for side in ("before", "after"):
        info = fields[side]
        fields[side] = l2.Observation(None if info["values"] is None else tuple(map(tuple, info["values"])),
                                        info["other_sha256"], None if info["adjacencies"] is None
                                        else tuple(map(tuple, info["adjacencies"])))
    return l2.Plan(**fields)


def _observe(shell, config, plan):
    domain = current_host(Role.ADMIN).profiles.fabric_engine_domain(plan.table)
    return domain.snapshot(config, plan.table, plan.key, **_reads(shell, plan.table, plan.key))


def pair_observe(shell, plan, *, undo, allow_peer_pending=False, protected=None):
    config, fingerprint = persistence._parsed(persistence.read(shell, plan.readback_command), "running")
    operational = shell.run(plan.operational_readback)
    vist = shell.run(plan.vist_readback) if plan.vist_readback is not None else None
    if plan.peer_precondition is not None:
        if plan.peer_precondition != fabric.SMLT_PEER_PRECONDITION or vist is None or protected is None:
            raise l2.Refused("peer_precondition_unverified")
        _, ports = fabric.smlt_config(config, plan.key)
        vlan = fabric.require_vist_up(config, vist)
        fabric.check_smlt_dependencies(config, plan.key, ports, vlan, protected(config))
    result = fabric.verify_pair(config, plan, operational=operational, vist_operational=vist, undo=undo,
                                allow_peer_pending=allow_peer_pending)
    return result, fingerprint


def admin_plan(device, request, proof, configs, writer, checker, *, original=None, paired=False, system_id=None):
    """Build the G5 plan with a full projected configuration and a scoped inverse."""
    profile = current_host(Role.ADMIN).profiles.find_profile(device.platform, request.table, proof.identity.version)
    try:
        if request.table in fabric.PAIR_PROFILES and not paired:
            raise l2.Refused("fabric_engine_pair_required")
        domain = current_host(Role.ADMIN).profiles.fabric_engine_domain(request.table)
        enabled = getattr(domain, "ADMIN_LIVE_OPERATIONS", {}).get(request.table, ())
        # Undo is qualified by its original operation, including account removal as an undo of create.
        source_op = request.op if original is None else original["plan"]["op"]
        if source_op not in profile.ops or source_op not in enabled:
            raise l2.Refused("fabric_engine_profile_unverified")
        if not profile.key_pattern.fullmatch(request.key):
            raise l2.Refused("invalid_key")
        if request.key in profile.protected_keys:
            raise l2.Refused("protected_object")
        if original is None:
            plan = _plan(device, profile, request, configs.running, writer, checker, system_id)
            selected = plan.before.owned if isinstance(plan, l2.Plan) else ()
        else:
            plan = stored_plan(request.table, original["fabric_engine_inverse"])
            protection = _protection(device, configs.running, writer, checker)
            protection.require((request.table, request.key))
            if request.table in ("virtual-ist", "isis", "spbm") and fabric.ISIS_DISABLE in plan.inverse:
                fabric.require_isis_isolation(configs.running, protection, checker.run,
                                              (device.address, device.check_address or device.address))
            previous = original["fabric_engine_transaction"]
            if configs.running_sha256 != previous["predicted"] or proof.binding != previous["binding"]:
                raise l2.Refused("plan_changed")
            if isinstance(plan, l2.Plan):
                if paired:
                    result, fingerprint = pair_observe(checker, plan, undo=False,
                        protected=lambda config: _protection(device, config, writer, checker))
                    if fingerprint != configs.running_sha256:
                        raise l2.Refused("plan_changed")
                    current = result.observation
                else:
                    current = _observe(checker, configs.running, plan)
                if not _matches_observation(plan, current, reverse=False):
                    raise l2.Refused("plan_changed")
                selected = current.owned
            else:
                selected = ()
                if not _verify_account_state(account_reader(writer, checker, plan), plan, False):
                    raise l2.Refused("plan_changed")
        reverse = original is not None
        if isinstance(plan, l2.Plan):
            text, matches = _render(configs, plan, selected, reverse)
        else:
            text, matches = configs.running_text, None
        change = exec_fabric_engine.plan_change(
            proof, configs, text, plan.inverse if reverse else plan.commands, timer_minutes=device.safeguard_seconds // 60,
            domain_plan=plan, reverse=reverse, comparison=matches)
    except l2.Refused as exc:
        raise persistence.reject(exc.code, "Fabric Engine profile prerequisites could not be verified") from None
    return change


def _matches_observation(plan, observed, reverse):
    expected = plan.before if reverse else plan.after
    if expected.adjacencies is None and plan.before.adjacencies is not None and observed.adjacencies is not None:
        expected = replace(expected, adjacencies=observed.adjacencies)
    return observed == expected


def _verify_account_state(shell, plan, reverse):
    if isinstance(plan, accounts.SnmpUserPlan):
        return accounts.verify_snmp_user(shell, plan, undo=reverse)
    return accounts.verify_state(shell, plan, undo=reverse)


def account_reader(writer, checker, plan):
    # Classic ro cannot read the targeted username table. The USM table is readable.
    return writer if isinstance(plan, accounts.AccountPlan) else checker


def admin_verify(shell, running, change, *, access, secrets, writer=None):
    plan = change.domain_plan
    try:
        if isinstance(plan, l2.Plan):
            config = fabric_engine_config.parse_config(running, origin="running")
            return _matches_observation(plan, _observe(shell, config, plan), change.reverse)
        reader = account_reader(writer if writer is not None else shell, shell, plan)
        if isinstance(plan, accounts.AccountPlan) and not change.reverse:
            logged_in = access.fabric_engine_account_login(plan.key, secrets["password"])
            return accounts.verify(reader, plan, independent_login=logged_in)
        return _verify_account_state(reader, plan, change.reverse)
    except (l2.Refused, SessionError):
        return False


def inverse_data(change):
    return _plan_data(change.domain_plan)


def verify_account_recovery(shell, table, inverse, reverse):
    plan = stored_plan(table, inverse)
    try:
        return _verify_account_state(shell, plan, not reverse)
    except (l2.Refused, SessionError):
        return False
