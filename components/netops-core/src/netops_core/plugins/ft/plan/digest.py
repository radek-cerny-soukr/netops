"""Approval digest for FortiOS and FortiADC plans."""
from __future__ import annotations

from netops_core import tested
from netops_core.plan_state import SECURITY_MODES, _digest
from netops_core.profile_request import SECRET_REMOVE

from . import fortios, fortios_scoped_actions, fortios_tab_admin, fortios_tab_wifi

ADC_TLS = frozenset(("tls-handshake-counters", "tls-session-counters"))
ADC_ACTIONS = ADC_TLS | {"arp-flush", "dos-counters", "ha-failover", "ha-return", "reboot", "firmware-upgrade"}

# the scope of the rest digest of a FortiSwitch one-shot action (fortios.ONESHOT_REST_SCOPE, since 1.0.20), bound in
# plan_sha256; a plan without it (1.0.19 and earlier) hashes the whole configuration outside the port
REST_SCOPE = "rest_scope"


# For firmware outside the tested versions, the digest binds the firmware_support status (without a message).
# Plans for tested firmware retain the digest format used in 1.0.10 and 1.0.11.
def plan_digest(plan, *, legacy_adc_tls=False) -> str:
    """Bind the plan to the device alias, platform and firmware as well as the change and predicted states."""
    if "batch_steps" in plan:
        return _digest({
            "device": plan["device"], "platform": plan["platform"], "firmware": plan["firmware"],
            "request": plan["request_sha256"],
            **({"snapshots": plan["batch_snapshots"]} if "batch_snapshots" in plan else {}),
            # a FortiOS batch binds the input form and the tags of the secrets as its steps do
            **({"snapshot_input": plan["snapshot_input"], "secret_digest": plan.get("secret_digest")}
               if "snapshot_input" in plan else {}),
            "steps": [(step["table"], step["op"], step["key"], step["plan_sha256"], step["rest_sha256"])
                      for step in plan["batch_steps"]],
            # Effective security modes and the gate basis, when present in the stored plan.
            **({SECURITY_MODES: plan[SECURITY_MODES]} if SECURITY_MODES in plan else {}),
        })
    bound = {"device": plan["device"], "platform": plan["platform"], "firmware": plan["firmware"],
             "commands": plan["commands"], "inverse": plan["inverse"],
             "before": plan["predicted"]["before"], "after": plan["predicted"]["after"]}
    if "target_model" in plan:
        bound["target_model"] = plan["target_model"]
    if "vdom" in plan:
        bound.update(vdom=plan["vdom"], table=plan["table"], key=plan["key"], rest_sha256=plan["rest_sha256"])
    if plan["platform"] == "fortios" and plan["table"] == fortios_tab_admin.TABLE:
        bound.update(table=plan["table"], key=plan["key"], rest_sha256=plan["rest_sha256"])
        bound.update({name: plan[name] for name in ("accounts_fp", "trust_before", "trust_after", "host_key_fingerprint")
                      if name in plan})
    if "api_checksum" in plan:
        bound.update(table=plan["table"], key=plan["key"], rest_sha256=plan["rest_sha256"],
                     api_checksum=plan["api_checksum"])
        if "api_return_checksum" in plan:
            bound["api_return_checksum"] = plan["api_return_checksum"]
    if "batch_volatile" in plan:
        bound["batch_volatile"] = plan["batch_volatile"]
    if plan["platform"] == "fortios" and plan["table"] in (*fortios.SWITCH_PORT_TABLES, fortios.PHASE2_TABLE):
        bound.update(table=plan["table"], key=plan["key"], rest_sha256=plan["rest_sha256"])
    if (plan["platform"], plan["table"]) == ("fortios", fortios_scoped_actions.QUARANTINE):
        bound.update(table=plan["table"], op=plan["op"], key=plan["key"], snapshot_sha256=plan["snapshot_sha256"],
                     request_sha256=plan["request_sha256"])
    if plan["op"] in ("clear", "save", "failover", "reboot", "execute"):
        bound.update(table=plan["table"], op=plan["op"], snapshot_sha256=plan["snapshot_sha256"])
        if plan["op"] == "reboot":
            bound.update(key=plan["key"], request_sha256=plan["request_sha256"])
            if "host_key_fingerprint" in plan:
                bound["host_key_fingerprint"] = plan["host_key_fingerprint"]
        elif plan["table"] == "port-counters":
            bound["before"] = {key: value for key, value in bound["before"].items() if key != "counters"}
        if plan["op"] == "clear" and plan["platform"] == "fortios":
            bound.update(key=plan["key"], request_sha256=plan["request_sha256"])
    if plan["platform"] == "fortiadc" and plan["table"] in ADC_ACTIONS:
        bound.update(key=plan["key"], request_sha256=plan["request_sha256"])
        if plan["table"] in ADC_TLS and not legacy_adc_tls:
            # The approved virtual server, reset command and configuration bind. Live counts do not.
            bound.update(before={}, after={}, endpoint_impact=plan["endpoint_impact"])
    if plan["op"] == "save":
        bound["request_sha256"] = plan["request_sha256"]
    if "cycle_state" in plan:
        bound["cycle_state"] = plan["cycle_state"]
    if "oneshot" in plan:
        bound.update(oneshot=plan["oneshot"], table=plan["table"], key=plan["key"], op=plan["op"])
    if REST_SCOPE in plan:
        bound[REST_SCOPE] = plan[REST_SCOPE]
    if "fortiadc_audit_rest_sha256" in plan:
        bound["fortiadc_audit_rest_sha256"] = plan["fortiadc_audit_rest_sha256"]
    if "fortiadc_snmp" in plan:
        bound.update(table=plan["table"], op=plan["op"], key=plan["key"], rest_sha256=plan["rest_sha256"],
                     endpoint_impact=plan["endpoint_impact"], fortiadc_snmp=plan["fortiadc_snmp"])
    if "fortiadc_ha_role" in plan:
        bound["fortiadc_ha_role"] = plan["fortiadc_ha_role"]
    if "state_schema" in plan:
        bound["state_schema"] = plan["state_schema"]
    if "endpoint_impact" in plan:
        bound["endpoint_impact"] = plan["endpoint_impact"]
    if plan["platform"] == "fortios" and plan["table"] in (fortios_tab_wifi.WTP, fortios_tab_wifi.WTP_PROFILE):
        bound.update(table=plan["table"], key=plan["key"], rest_sha256=plan["rest_sha256"])
    if "wireless_impact" in plan:
        bound["wireless_impact"] = {name: value for name, value in plan["wireless_impact"].items()
                                    if name != "client_count"}
    if "policy_order" in plan:
        bound.update(table=plan["table"], key=plan["key"], op=plan["op"],
                     policy_order=plan["policy_order"], rest_sha256=plan["rest_sha256"],
                     inverse_identity_changes=plan["inverse_identity_changes"])
        if "policy_move_sha256" in plan:
            bound["policy_move_sha256"] = plan["policy_move_sha256"]
        if "policy_uuid_generated" in plan:
            bound["policy_uuid_generated"] = plan["policy_uuid_generated"]
    if "port_impact" in plan:
        bound["port_impact"] = plan["port_impact"]
    if "lab_measurement_pin" in plan:
        bound["lab_measurement_pin"] = plan["lab_measurement_pin"]
    if "secret_operation" in plan:
        # the kind, the vault references and the tags of their values (a vault entry changed between
        # the preview and the apply changes the plan_sha256), the identity of a removal and its attempt (request_id)
        bound.update(table=plan["table"], key=plan["key"], op=plan["op"], rest_sha256=plan["rest_sha256"],
                     secret_operation=plan["secret_operation"])
        for name in ("secret_refs", "secret_tags", "secret_identity", "undo_of"):
            if name in plan:
                bound[name] = plan[name]
        if plan["secret_operation"] == SECRET_REMOVE:
            bound["request_id"] = plan["request_id"]
    if "snapshot_input" in plan:
        bound["snapshot_input"] = plan["snapshot_input"]
        bound["secret_digest"] = plan.get("secret_digest")
    status = (plan.get("firmware_support") or {}).get("status", tested.TESTED)
    if status != tested.TESTED:
        bound["firmware_support"] = status
    if SECURITY_MODES in plan:
        # A change in the effective modes between preview and apply changes the digest.
        bound[SECURITY_MODES] = plan[SECURITY_MODES]
    return _digest(bound)
