"""Fortinet plan checks, in the order used by the Admin plan reader.

The caller interleaves these checks with common validation and family dispatch.
Checks for optional Fortinet fields also reject them on unrelated platforms.
"""
from __future__ import annotations

import re

from netops_core.api import Rejected, STATE_UNREADABLE, StateUnreadable
from netops_core.config import PIN
from netops_core.host import AdminErrors, HelperConfiguration
from netops_core.profile_request import SECRET_CREATE, SECRET_REMOVE

from ..adapter import fortiadc_snmp
from ..disclosure import fortios_redact
from . import fortiadc_counter_actions as adc_counters
from . import fortiadc_ha_action as adc_ha
from . import (fortiadc_plan, fortios, fortios_ap, fortios_lease, fortios_scoped_actions,
               fortios_secrets, fortios_tab_admin, fortios_tab_wifi, fortios_tables, fortios_write_scope)

_HEX64 = re.compile(r"[0-9a-f]{64}")


def _secret_references(profile) -> tuple:
    """The vault references a FortiOS profile declares: the only *-ref names rule 7
    lets through."""
    return tuple(name for name, attribute in profile.attributes.items() if attribute.type == "secret-ref")


def _fortios_change_secrets(profile, changes, before=None, after=None, *, configuration: HelperConfiguration):
    section, *levels = profile.table.split("/")
    return fortios_redact.plan_refusal(before, after, changes, section, _secret_references(profile),
                                      fortios_redact.secret_section(section, levels), levels=levels,
                                      configuration=configuration)


def _fortios_target_secrets(profile, target, *, existing, configuration: HelperConfiguration):
    section, *levels = profile.table.split("/")
    names = fortios_redact.node_redacted(target, section, fortios_redact.secret_section(section, levels), levels,
                                         configuration=configuration)
    if existing and profile.table == fortios_tab_admin.TABLE:
        # Trusthost plans manage only the declared slots. The other attributes remain in the rest and secret digests.
        names = fortios_tables.managed_names(fortios_tables.hooks(profile.table), names)
    if existing:
        names = set(names) - set(fortios_tables.secret_attrs(profile.table))
    return sorted(names)


def _fortios_rule_7(profile, snapshot, request, *, configuration: HelperConfiguration) -> None:
    """Rule 7 before the profile validates or renders anything: a secret attribute of the requested changes (rules
    2-4 in the section of the profile table, an ENC value, an undeclared *-ref) and the target named by the request
    key with everything nested in it are refused with fortios_redacted_in_plan, before any other refusal.
    A nested key names its objects through fortios.nested_targets, which validates no change; build_plan
    resolves the key and checks the planned states once more. A secret of the
    target that a registered table excludes from its scope is refused here, still before any validation or render,
    with the more specific fortios_service_scope (names only)."""
    changes = request.changes if isinstance(request.changes, dict) else {}
    found = _fortios_change_secrets(profile, changes, configuration=configuration)
    entries = snapshot.entries(profile.table) or {}
    keys = [request.key]
    if profile.table in fortios.NESTED and "@" in request.key:
        # A DHCP create also collides on the reservation identified by interface and MAC. A DNS create by host name
        # allocates a new entry ID. The nested lookup is independent of the requested changes.
        if request.op != "create" or profile.table == fortios.DHCP_TABLE:
            keys = fortios.nested_targets(snapshot, profile.table, request.key)
    elif request.op == "create":
        keys = [key for key in entries if key.casefold() == request.key.casefold()]
    target_found = [name for key in keys
                    for name in _fortios_target_secrets(profile, entries.get(key),
                                                        existing=request.op != "create", configuration=configuration)]
    if request.op != "create" and not found and target_found:
        registered = fortios_tables.hooks(profile.table)
        excluded = fortios_tables.excluded_names(registered, target_found) if registered is not None else []
        if excluded:
            raise fortios_tables.scope_refusal(registered, excluded)
    found = sorted(set(found + target_found))
    if found:
        fortios_redact.refuse_in_plan(found)


def _read_snapshot_input(plan, *, errors: AdminErrors) -> None:
    """Check a FortiOS snapshot after the role has dispatched by platform."""
    marked = "snapshot_input" in plan or "secret_digest" in plan
    has_snapshot = (plan.get("platform") == "fortios" and plan.get("op") not in ("clear", "save")
                    and plan.get("table") not in fortios_scoped_actions.TABLES)
    # Any FortiOS plan that names redaction version 1 (1.0.14-1.0.17) needs a new preview, whatever its operation.
    if (plan.get("platform") == "fortios" and plan.get("snapshot_input") == "redacted-v1") or (
            has_snapshot and not marked):
        raise errors.redaction_changed()
    if marked:
        digest = plan.get("secret_digest")
        if (plan.get("platform") != "fortios" or "snapshot_input" not in plan or "secret_digest" not in plan
                or plan["snapshot_input"] != fortios_redact.SNAPSHOT_INPUT
                or not (digest is None or (isinstance(digest, str) and _HEX64.fullmatch(digest)))):
            raise StateUnreadable(["the plan names a snapshot input form this Admin does not read"])


def _predicted_subnet_change(plan) -> bool:
    """The prediction of a FortiOS address update covers subnet changes requiring ``endpoint_impact``."""
    predicted = plan.get("predicted")
    if not isinstance(predicted, dict):
        return False
    before, after = predicted.get("before"), predicted.get("after")
    return isinstance(before, dict) and isinstance(after, dict) and before.get("subnet") != after.get("subnet")


def check_admin_scope(plan) -> None:
    if "vdom" in plan and (
        plan["platform"] != "fortios" or not isinstance(plan["table"], str)
        or not fortios_write_scope.allows(plan["table"])
        or not fortios_write_scope.valid_name(plan["vdom"])
    ):
        raise fortios_write_scope.refuse("the plan has an invalid FortiOS VDOM scope")
    trust_fields = {"accounts_fp", "trust_before", "trust_after"}
    if is_admin_plan(plan):
        if not trust_fields <= plan.keys() or any(
            not isinstance(plan[name], str) or not _HEX64.fullmatch(plan[name])
            for name in trust_fields
        ):
            raise Rejected(["plan holds no live administrator and trusthost fingerprints"],
                           reason_codes=[STATE_UNREADABLE])
    elif trust_fields & plan.keys():
        raise Rejected(["plan holds unexpected administrator and trusthost fingerprints"],
                       reason_codes=[STATE_UNREADABLE])
    api_checksums = {"api_checksum", "api_return_checksum"} & plan.keys()
    if api_checksums and (
        (plan["platform"], plan["table"]) != ("fortios", fortios_tab_admin.API_TABLE)
        or "api_checksum" not in api_checksums
        or any(not isinstance(plan[name], str) or not _HEX64.fullmatch(plan[name])
               for name in api_checksums)
    ):
        raise Rejected(["plan holds invalid API administrator checksums"], reason_codes=[STATE_UNREADABLE])


def is_admin_plan(plan) -> bool:
    return (plan["platform"], plan["table"]) == ("fortios", fortios_tab_admin.TABLE)


def check_measurement_pin(plan) -> None:
    if "lab_measurement_pin" in plan and (
            plan["platform"] != "fortios" or not isinstance(plan["lab_measurement_pin"], str)
            or not PIN.fullmatch(plan["lab_measurement_pin"])):
        raise Rejected(["plan holds an invalid lab measurement SSH host key fingerprint"],
                       reason_codes=[STATE_UNREADABLE])


def check_batch_volatile(plan, *, texts) -> None:
    if "batch_volatile" in plan and (
            plan.get("platform") != "fortios" or not isinstance(plan["batch_volatile"], list)
            or any(not isinstance(item, list) or len(item) != 2 or not texts(item) for item in plan["batch_volatile"])):
        raise Rejected(["plan holds invalid objects of a FortiOS batch whose identity the rest ignores"],
                       reason_codes=[STATE_UNREADABLE])


def check_adc_scope(plan, *, texts) -> None:
    if "service_outage" in plan and (plan.get("platform") != "fortiadc" or not texts(plan["service_outage"])):
        raise Rejected(["plan holds an invalid service outage"], reason_codes=[STATE_UNREADABLE])
    audit_rest = plan.get("fortiadc_audit_rest_sha256")
    if "fortiadc_audit_rest_sha256" in plan and (
            plan["platform"] != "fortiadc" or plan["op"] not in ("create", "update", "delete")
            or not isinstance(audit_rest, str) or not _HEX64.fullmatch(audit_rest)):
        raise Rejected(["plan holds an invalid FortiADC configuration scope digest"], reason_codes=[STATE_UNREADABLE])
    if "fortiadc_ha_role" in plan and (plan["platform"], plan["fortiadc_ha_role"]) != ("fortiadc", "primary"):
        raise Rejected(["plan holds an invalid FortiADC HA role"], reason_codes=[STATE_UNREADABLE])


def check_endpoint_impact(plan, *, texts, maintenance_tables) -> bool:
    """Validate policy and clear fields and return eligibility for endpoint impact."""
    policy = (plan["platform"], plan["table"]) == ("fortios", fortios.POLICY_TABLE)
    if "policy_order" in plan:
        order = plan["policy_order"]
        if (not policy or not isinstance(order, dict) or set(order) != {"before", "after"}
                or any(not texts(ids) or not all(fortios.valid_policy_id(item) for item in ids)
                       or len(set(ids)) != len(ids) for ids in order.values())):
            raise Rejected(["plan holds an invalid firewall policy order"], reason_codes=[STATE_UNREADABLE])
    move_hash = plan.get("policy_move_sha256")
    if (plan["op"] == "move") != ("policy_move_sha256" in plan) or (
            plan["op"] == "move" and (not policy or "policy_order" not in plan
                                    or not isinstance(move_hash, str) or not _HEX64.fullmatch(move_hash))):
        raise Rejected(["plan holds an invalid move operation"], reason_codes=[STATE_UNREADABLE])
    if "policy_uuid_generated" in plan and (
            "policy_order" not in plan or plan["op"] not in ("create", "delete")
            or not fortios.valid_policy_uuid(plan["policy_uuid_generated"])):
        raise Rejected(["plan holds an invalid original UUID for firewall policy recreation"],
                       reason_codes=[STATE_UNREADABLE])
    fortios_clear = (plan["platform"], plan["table"], plan["op"]) == ("fortios", fortios.SESSION_TABLE, "clear")
    if (plan["platform"], plan["table"]) == ("fortios", fortios_ap.CLIENT) and (
            plan["op"] != "clear" or plan.get("endpoint_impact") != plan["key"]):
        raise Rejected(["plan holds no approved FortiOS wireless station scope"], reason_codes=[STATE_UNREADABLE])
    scoped_clear = plan["platform"] == "fortios" and plan["table"] in fortios_scoped_actions.CLEAR_TABLES
    if (fortios_clear or scoped_clear) and "endpoint_impact" not in plan:
        raise Rejected(["plan holds no endpoint impact confirmation for the FortiOS clear"],
                       reason_codes=[STATE_UNREADABLE])
    fortios_impact = plan["platform"] == "fortios" and plan["table"] in (
        fortios.DHCP_TABLE, fortios.PHASE2_TABLE, fortios.GROUP_TABLE, fortios.IPSEC_TUNNEL, fortios_lease.TABLE,
        *fortios.NAT_TABLES, *fortios.SWITCH_PORT_TABLES, fortios_ap.CLIENT, *fortios_tables.impact_tables(),
        *fortios_scoped_actions.TABLES) or (
        # The subnet change of an address that policies use (build_plan accepts the impact only for a subnet
        # change of a referenced address; the plan shows the subnet change in its prediction)
        plan["platform"] == "fortios" and plan["table"] == fortios.ADDRESS_TABLE and plan["op"] == "update"
        and _predicted_subnet_change(plan))
    adc_impact = plan["platform"] == "fortiadc" and plan["table"] in (
        fortiadc_plan.PROJECTED_FIELDS.keys() | adc_counters.TABLES | adc_ha.TABLES | maintenance_tables)
    return policy or fortios_clear or fortios_impact or adc_impact


def check_vdom_commands(plan) -> None:
    if "vdom" in plan:
        table = fortios_write_scope.NESTED_TABLES.get(plan["table"], plan["table"])
        if any(plan[field] and not fortios_write_scope.is_scoped_block(plan[field], plan["vdom"], {table})
               for field in ("commands", "inverse")):
            raise fortios_write_scope.refuse("the FortiOS plan commands differ from the approved VDOM or table")


def check_wireless_impact(plan) -> None:
    predicted = plan["predicted"]
    wtp_radio = (plan["platform"], plan["table"], plan["op"]) == ("fortios", fortios_tab_wifi.WTP_PROFILE, "update")
    if wtp_radio:
        if "wireless_impact" not in plan:
            raise Rejected(["plan lacks FortiAP radio impact"], reason_codes=[STATE_UNREADABLE])
        impact = plan["wireless_impact"]
        fields = {"radio", "vap", "enabled", "access_points", "online"}
        if (not all(isinstance(value, dict) for value in predicted.values())
                or not isinstance(impact, dict)
                or set(impact) not in (fields | {"client_count"}, fields | {"clients"})
                or type(impact["radio"]) is not int or type(impact["enabled"]) is not bool
                or not isinstance(impact["vap"], str)
                or any(not isinstance(impact[name], list) or not all(isinstance(item, str) for item in impact[name])
                       for name in ("access_points", "online"))
                or ("client_count" in impact and impact["client_count"] is not None
                    and (type(impact["client_count"]) is not int or impact["client_count"] < 0))
                or ("clients" in impact and (not isinstance(impact["clients"], list)
                    or not all(isinstance(mac, str) for mac in impact["clients"])))
                or not set(impact["online"]) <= set(impact["access_points"])):
            raise Rejected(["plan holds invalid FortiAP impact"], reason_codes=[STATE_UNREADABLE])
        if (impact["radio"], impact["vap"], impact["enabled"]) != fortios_tab_wifi.radio_change(
                plan["predicted"]["before"], plan["predicted"]["after"]):
            raise Rejected(["plan holds inconsistent FortiAP impact"], reason_codes=[STATE_UNREADABLE])
    elif "wireless_impact" in plan:
        impact = plan["wireless_impact"]
        if ((plan["platform"], plan["table"], plan["op"]) != ("fortios", fortios_tab_wifi.WTP, "update")
                or not isinstance(impact, dict) or set(impact) != {"before", "after"}
                or not all(isinstance(vaps, dict) and all(isinstance(vap, str) and isinstance(ssid, str)
                                                         for vap, ssid in vaps.items()) for vaps in impact.values())):
            raise Rejected(["plan holds invalid FortiAP profile impact"], reason_codes=[STATE_UNREADABLE])


def check_batch_snapshot(plan, step) -> None:
    if plan["platform"] == "fortios" and (("snapshot_input" in step) != ("snapshot_input" in plan)):
        # one form for the batch and all its steps
        raise StateUnreadable(["the steps of the batch name another snapshot input form than the batch"])


def check_adc_actions(plan, *, maintenance_commands) -> None:
    """Receive the reboot and firmware command lists from the maintenance adapter."""
    predicted = plan["predicted"]
    adc_execute = plan["platform"] == "fortiadc" and plan["table"] in adc_ha.TABLES | maintenance_commands.keys()
    if adc_execute or plan["op"] == "execute":
        commands = {adc_ha.FAILOVER: [adc_ha.SET], adc_ha.RETURN: [adc_ha.UNSET], **maintenance_commands}
        if (not adc_execute or plan["op"] != "execute" or plan["commands"] != commands[plan["table"]]
                or plan["inverse"] or plan["safeguard_id"] is not None or plan.get("endpoint_impact") != plan["key"]
                or plan["key"] != plan["device"] or any(side is None for side in predicted.values())):
            raise Rejected(["plan holds an invalid FortiADC execute operation"], reason_codes=[STATE_UNREADABLE])
    if plan["platform"] == "fortiadc" and plan["table"] in adc_counters.TABLES:
        target = adc_counters.CounterAction(plan["table"], plan["key"])
        if (plan["op"] != "clear" or plan["table"] == adc_counters.DOS or not adc_counters.NAME.fullmatch(plan["key"])
                or not adc_counters.valid_commands(target, predicted["before"], plan["firmware"], plan["commands"])
                or plan.get("endpoint_impact") != plan["key"]):
            raise Rejected(["plan holds an invalid FortiADC counter clear"], reason_codes=[STATE_UNREADABLE])


def check_station_command(plan) -> None:
    if (plan["platform"], plan["table"]) == ("fortios", fortios_ap.CLIENT):
        if plan["commands"] != [fortios_ap.station_target(plan["key"], {}).write]:
            raise Rejected(["plan holds an invalid FortiOS station command"], reason_codes=[STATE_UNREADABLE])


SWITCH_SCHEMA = {("fortios", fortios.SWITCH_PORT): fortios.SWITCH_PORT_STATE_SCHEMA}


def check_rest_scope(plan) -> None:
    if "rest_scope" in plan and (plan["rest_scope"] != fortios.ONESHOT_REST_SCOPE or plan["platform"] != "fortios"
                                 or "oneshot" not in plan
                                 or plan["table"] not in (fortios.SWITCH_BOUNCE, fortios.SWITCH_POE_CYCLE)):
        raise Rejected(["plan holds an invalid rest scope"], reason_codes=[STATE_UNREADABLE])


def switch_cycle_fields(plan) -> set[str] | None:
    if plan["platform"] != "fortios" or plan["table"] not in fortios.SWITCH_PORT_TABLES:
        return None
    state = plan["cycle_state"]
    fields = {"link", "admin"}
    if plan["table"] == fortios.SWITCH_POE_CYCLE:
        fields.add("poe")
        if isinstance(state, dict) and isinstance(state.get("managed_ap"), str) \
                and fortios.WTP_SERIAL.fullmatch(state["managed_ap"]):
            fields.add("managed_ap")
    if (plan.get("oneshot") and isinstance(state, dict) and "managed_ap" not in state
            and isinstance(state.get("downstream_switch"), str) and state["downstream_switch"].strip()):
        fields.add("downstream_switch")
    return fields


def check_adc_credentials(plan) -> bool:
    """Validate SNMP references and identify candidates for the legacy TLS digest."""
    if not fortiadc_snmp.valid_plan(plan):
        raise Rejected(["plan holds invalid FortiADC SNMPv3 credential references"], reason_codes=[STATE_UNREADABLE])
    return plan["platform"] == "fortiadc" and plan["table"] in adc_counters.TLS


def _read_secret_fields(plan, *, present, hex64) -> None:
    """Validate FortiOS secret operations using the role's field list and digest pattern."""
    if not present:
        return
    kind = plan.get("secret_operation")
    names = fortios_tables.secret_attrs(plan.get("table")) if plan.get("platform") == "fortios" else ()
    refs, tags = plan.get("secret_refs"), plan.get("secret_tags")
    if kind == SECRET_CREATE and plan.get("table") == fortios_tab_wifi.VAP and names:
        names = fortios_tab_wifi.secret_names(plan["predicted"]["after"])
    valid = names and plan["inverse"] == [] and plan["safeguard_id"] is None
    if kind == SECRET_CREATE:
        valid = valid and plan["op"] == "create" and set(present) <= {"secret_operation", "secret_refs", "secret_tags"}
        valid = valid and isinstance(refs, dict) and set(refs) == set(names) and all(
            isinstance(value, str) and fortios_secrets.REFERENCE.fullmatch(value) for value in refs.values())
        valid = valid and (tags is None or (isinstance(tags, dict) and set(tags) == set(names) and all(
            isinstance(value, str) and hex64.fullmatch(value) for value in tags.values())))
    elif kind == SECRET_REMOVE:
        valid = valid and plan["op"] == "delete"
        valid = valid and set(present) == {"secret_operation", "secret_identity", "undo_of"}
        valid = valid and isinstance(plan["secret_identity"], str) and hex64.fullmatch(plan["secret_identity"])
        valid = valid and isinstance(plan["undo_of"], str) and re.fullmatch(r"[0-9a-f]{32}", plan["undo_of"])
    else:
        valid = False
    if not valid:
        raise Rejected(["plan holds an invalid operation of an object with a secret"],
                       reason_codes=[STATE_UNREADABLE])


def has_secret_attrs(table) -> bool:
    return bool(fortios_tables.secret_attrs(table))


def secret_plan_check(profile, plan) -> None:
    """A plan of a table with secret attributes never names one in its expectation (predicted states), its
    inverse or, outside the create that writes it from the vault, its commands; nor any <redacted-*> text. Otherwise
    fortios_redacted_in_plan before any write."""
    names = fortios_tables.secret_attrs(profile.table)
    found = set()
    for side in plan["predicted"].values():
        for name, value in (side or {}).items():
            if name in names or fortios_redact.contains_redaction(value):
                found.add(name)
    lines = list(plan["inverse"]) + ([] if plan["op"] == "create" else list(plan["commands"]))
    for line in lines + (list(plan["commands"]) if plan["op"] == "create" else []):
        if "<redacted-" in line:
            found.add("<redacted>")
    for line in lines:
        tokens = line.split()
        if len(tokens) >= 2 and tokens[0] in ("set", "unset") and tokens[1] in names:
            found.add(tokens[1])
    if found:
        fortios_redact.refuse_in_plan(sorted(found))
    # A placeholder stands only in the create line of a secret-ref attribute of the table
    writes = {attribute.writes for attribute in profile.attributes.values() if attribute.type == "secret-ref"}
    misplaced = []
    for line in list(plan["inverse"]) + list(plan["commands"]):
        if not fortios_secrets.names_placeholder(line):
            continue
        match = fortios_secrets.SECRET_LINE.fullmatch(line)
        if plan["op"] != "create" or match is None or match["name"] not in writes or line in plan["inverse"]:
            tokens = line.split()
            misplaced.append(tokens[1] if tokens[0] in ("set", "unset") and len(tokens) > 1 else tokens[0])
    if misplaced:
        raise Rejected(["a vault placeholder stands outside the line of a secret-ref attribute: %s"
                        % ", ".join(sorted(set(misplaced)))], reason_codes=[fortios_secrets.REF_UNUSABLE])
