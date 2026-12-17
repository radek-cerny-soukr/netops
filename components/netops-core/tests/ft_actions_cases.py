"""Inputs of the Fortinet apply/preview branch checks (plugins/ft/adapter/actions.py).

The cases are plain data. The expected outcomes in ft_actions_expected.py are compared as they are; where they come from is
stated there (recorded from the Admin execute module, or the plugin answer "not mine" checked against it)."""

HEADER = "#config-version=%s-7.6.8-FW-build3744-250101:opmode=0:vdom=0:user=admin"
MAC = "00:00:5e:00:53:02"


def request(table, op="update", key="k", changes=None, impact=None):
    return {"device": None, "table": table, "op": op, "key": key, "changes": changes or {}, "reason": "r",
            "user_request": "u", "request_id": "req-1", "endpoint_impact": impact}


def transaction(*paths):
    return {"operations": [{"path": path, "scope": None, "owners": [], "op": "update", "changes": {}}
                           for path in paths]}


PLAN = "a" * 64
MEASUREMENT = [
    ("measure-fgt", HEADER % "FGT60F"), ("measure-fwf", HEADER % "FWF61F"), ("measure-fgr", HEADER % "FGR60F"),
    ("measure-fgvm", HEADER % "FGVM02"), ("measure-fg2k", HEADER % "FG2K5E"), ("measure-other", HEADER % "XYZ"),
    ("measure-bom", "﻿" + HEADER % "FGT60F" + "\nconfig system global"),
    ("measure-no-header", "config system global"), ("measure-long", HEADER % ("FGT" + "A" * 70)),
]
CASES = [
    *[{"id": name, "fn": "measurement", "text": text, "operation": "apply"} for name, text in MEASUREMENT],
    {"id": "measure-undo", "fn": "measurement", "text": HEADER % "FGT60F", "operation": "undo"},
    # apply preflight: the DoS clear target and the preview requirements
    {"id": "apply-dos-clear", "fn": "apply", "platform": "fortiadc", "request": request("dos-counters", "clear", "vs1"),
     "plan": None},
    {"id": "apply-dos-clear-plan", "fn": "apply", "platform": "fortiadc",
     "request": request("dos-counters", "clear", "vs1"), "plan": PLAN},
    {"id": "apply-cert-no-plan", "fn": "apply", "platform": "fortiadc",
     "request": request("system certificate local_cert_group/group_member"), "plan": None},
    {"id": "apply-cert-plan", "fn": "apply", "platform": "fortiadc",
     "request": request("system certificate local_cert_group/group_member"), "plan": PLAN},
    {"id": "apply-policy-no-plan", "fn": "apply", "platform": "fortios", "request": request("firewall policy"),
     "plan": None},
    {"id": "apply-policy-plan", "fn": "apply", "platform": "fortios", "request": request("firewall policy"),
     "plan": PLAN},
    {"id": "apply-vip-no-plan", "fn": "apply", "platform": "fortios", "request": request("firewall vip"), "plan": None},
    {"id": "apply-ippool-no-plan", "fn": "apply", "platform": "fortios", "request": request("firewall ippool"),
     "plan": None},
    {"id": "apply-ippool-plan", "fn": "apply", "platform": "fortios", "request": request("firewall ippool"),
     "plan": PLAN},
    {"id": "apply-address-no-plan", "fn": "apply", "platform": "fortios", "request": request("firewall address"),
     "plan": None},
    # opt-in
    {"id": "optin-tx-admin", "fn": "opt_in_transaction", "request": transaction("system admin local")},
    {"id": "optin-tx-slash", "fn": "opt_in_transaction", "request": transaction("firewall address", "system/dns")},
    {"id": "optin-tx-ntp-child", "fn": "opt_in_transaction", "request": transaction("system  ntp   ntpserver")},
    {"id": "optin-tx-other", "fn": "opt_in_transaction", "request": transaction("firewall address", "system adminx")},
    {"id": "optin-cert-no-pin", "fn": "opt_in_certificate", "platform": "fortiadc", "pin": None,
     "request": request("system certificate local_cert_group/group_member")},
    {"id": "optin-cert-pin", "fn": "opt_in_certificate", "platform": "fortiadc", "pin": "ab" * 32,
     "request": request("system certificate local_cert_group/group_member")},
    {"id": "optin-cert-fortios", "fn": "opt_in_certificate", "platform": "fortios", "pin": None,
     "request": request("system certificate local_cert_group/group_member")},
    # action: schema transaction, batch change, runtime tables
    {"id": "action-tx-ok", "fn": "action_transaction", "platform": "fortios", "action": None,
     "request": transaction("firewall address")},
    {"id": "action-tx-with-action", "fn": "action_transaction", "platform": "fortios", "action": "poe-cycle",
     "request": transaction("firewall address")},
    {"id": "action-tx-banned-ip", "fn": "action_transaction", "platform": "fortios", "action": None,
     "request": transaction("firewall address", "banned-ip x")},
    {"id": "action-tx-banned-slash", "fn": "action_transaction", "platform": "fortios", "action": None,
     "request": transaction("arp/entry")},
    {"id": "action-tx-bad-path", "fn": "action_transaction", "platform": "fortios", "action": None,
     "request": {"operations": [{"path": ""}]}},
    {"id": "action-tx-no-path", "fn": "action_transaction", "platform": "fortios", "action": None,
     "request": {"operations": [{}]}},
    {"id": "action-batch-runtime", "fn": "action_batch", "platform": "fortios", "table": "banned-ip"},
    {"id": "action-batch-update", "fn": "action_batch", "platform": "fortios", "table": "fortiguard-update"},
    {"id": "action-batch-address", "fn": "action_batch", "platform": "fortios", "table": "firewall address"},
    {"id": "action-batch-other-platform", "fn": "action_batch", "platform": "junos", "table": "banned-ip"},
    {"id": "action-wireless-clear", "fn": "action_wireless", "request": request("wireless-client", "clear", MAC, None, MAC)},
    {"id": "action-wireless-update", "fn": "action_wireless", "request": request("wireless-client", "update", MAC)},
    {"id": "action-wireless-changes", "fn": "action_wireless",
     "request": request("wireless-client", "clear", MAC, {"x": 1}, MAC)},
    {"id": "action-wireless-multicast", "fn": "action_wireless",
     "request": request("wireless-client", "clear", "01:00:5e:90:10:01", None, "01:00:5e:90:10:01")},
    {"id": "action-wireless-impact", "fn": "action_wireless", "request": request("wireless-client", "clear", MAC)},
    {"id": "action-scoped-ban", "fn": "action_scoped", "platform": "fortios", "action": None,
     "request": request("banned-ip", "create", "192.0.2.7", {"expiry-seconds": 300}, "192.0.2.7")},
    {"id": "action-scoped-bad", "fn": "action_scoped", "platform": "fortios", "action": None,
     "request": request("banned-ip", "create", "not-an-ip", {}, None)},
    {"id": "action-scoped-with-action", "fn": "action_scoped", "platform": "fortios", "action": "x",
     "request": request("banned-ip", "create", "192.0.2.7")},
    {"id": "action-scoped-other-platform", "fn": "action_scoped", "platform": "junos", "action": None,
     "request": request("banned-ip", "create", "192.0.2.7")},
    {"id": "action-adc-counters", "fn": "action_adc_counters", "platform": "fortiadc",
     "request": request("arp-flush", "clear", "port1", None, "port1")},
    {"id": "action-adc-counters-bad", "fn": "action_adc_counters", "platform": "fortiadc",
     "request": request("arp-flush", "clear", "port1", None, None)},
    {"id": "action-adc-counters-dos", "fn": "action_adc_counters", "platform": "fortiadc",
     "request": request("dos-counters", "clear", "port1", None, "port1")},
    {"id": "action-adc-counters-other", "fn": "action_adc_counters", "platform": "fortiadc",
     "request": request("waf-block-ip", "clear", "vs1", {"source-ip": "192.0.2.1"})},
    {"id": "action-ha-failover", "fn": "action_ha", "platform": "fortiadc",
     "request": request("ha-failover", "execute", "dev", {"peer": "dev2", "maintenance-window": "approved"}, "dev")},
    {"id": "action-ha-return", "fn": "action_ha", "platform": "fortiadc",
     "request": request("ha-return", "execute", "dev", {"peer": "dev2", "maintenance-window": "approved"}, "dev")},
    {"id": "action-ha-peer-is-self", "fn": "action_ha", "platform": "fortiadc",
     "request": request("ha-failover", "execute", "dev", {"peer": "dev", "maintenance-window": "approved"}, "dev")},
    {"id": "action-ha-no-window", "fn": "action_ha", "platform": "fortiadc",
     "request": request("ha-failover", "execute", "dev", {"peer": "dev2"}, "dev")},
    {"id": "action-ha-window-not-approved", "fn": "action_ha", "platform": "fortiadc",
     "request": request("ha-return", "execute", "dev", {"peer": "dev2", "maintenance-window": "later"}, "dev")},
    {"id": "action-ha-other-key", "fn": "action_ha", "platform": "fortiadc",
     "request": request("ha-failover", "execute", "other", {"peer": "dev2", "maintenance-window": "approved"}, "other")},
    {"id": "action-ha-no-impact", "fn": "action_ha", "platform": "fortiadc",
     "request": request("ha-failover", "execute", "dev", {"peer": "dev2", "maintenance-window": "approved"})},
    {"id": "action-ha-protected", "fn": "action_ha", "platform": "fortiadc", "protected": True,
     "request": request("ha-failover", "execute", "dev", {"peer": "dev2", "maintenance-window": "approved"}, "dev")},
    {"id": "action-lease-ok", "fn": "action_fortios_clear", "platform": "fortios",
     "request": request("dhcp-lease", "clear", "192.0.2.9", None, "192.0.2.9")},
    {"id": "action-lease-no-impact", "fn": "action_fortios_clear", "platform": "fortios",
     "request": request("dhcp-lease", "clear", "192.0.2.9")},
    {"id": "action-session-ok", "fn": "action_fortios_clear", "platform": "fortios",
     "request": request("sessions", "clear", "src:192.0.2.9", None, "src:192.0.2.9")},
    {"id": "action-session-other-impact", "fn": "action_fortios_clear", "platform": "fortios",
     "request": request("sessions", "clear", "src:192.0.2.9", None, "dst:192.0.2.9")},
    {"id": "action-session-no-impact", "fn": "action_fortios_clear", "platform": "fortios",
     "request": request("sessions", "clear", "src:192.0.2.9")},
    {"id": "action-clear-other-table", "fn": "action_fortios_clear", "platform": "fortios",
     "request": request("ipsec-tunnel", "clear", "p2")},
    {"id": "action-clear-other-platform", "fn": "action_fortios_clear", "platform": "junos",
     "request": request("sessions", "clear", "src:192.0.2.9", None, "src:192.0.2.9")},
    {"id": "action-switch-bounce", "fn": "action_switch", "platform": "fortios", "action": "port-bounce",
     "request": request("port-bounce", "update", "S1:port1", {"status": "down"})},
    {"id": "action-switch-bounce-bad", "fn": "action_switch", "platform": "fortios", "action": "port-bounce",
     "request": request("port-bounce", "update", "S1:port1", {"status": "up"})},
    {"id": "action-switch-poe-bad-op", "fn": "action_switch", "platform": "fortios", "action": "poe-cycle",
     "request": request("poe-cycle", "create", "S1:port1", {"poe-status": "disable"})},
    {"id": "action-switch-poe", "fn": "action_switch", "platform": "fortios", "action": "poe-cycle",
     "request": request("poe-cycle", "update", "S1:port1", {"poe-status": "disable"})},
    {"id": "action-switch-other-action", "fn": "action_switch", "platform": "fortios", "action": "restart",
     "request": request("system port", "update", "S1:port1", {"x": 1})},
    # clear targets
    {"id": "target-adc-arp", "fn": "target_adc_counters", "platform": "fortiadc",
     "request": request("arp-flush", "clear", "port1", None, "port1")},
    {"id": "target-adc-tls", "fn": "target_adc_counters", "platform": "fortiadc",
     "request": request("tls-handshake-counters", "clear", "vs1", None, "vs1")},
    {"id": "target-adc-bad-key", "fn": "target_adc_counters", "platform": "fortiadc",
     "request": request("arp-flush", "clear", "-bad key", None, "-bad key")},
    {"id": "target-adc-dos", "fn": "target_adc_counters", "platform": "fortiadc",
     "request": request("dos-counters", "clear", "vs1", None, "vs1")},
    {"id": "target-adc-other-table", "fn": "target_adc_counters", "platform": "fortiadc",
     "request": request("waf-block-ip", "clear", "vs1", {"source-ip": "192.0.2.1"})},
    {"id": "target-fortios-session", "fn": "target_fortios", "request": request(
        "sessions", "clear", "src:192.0.2.9", {"dport": 443, "proto": 6}, "src:192.0.2.9")},
    {"id": "target-fortios-session-bad", "fn": "target_fortios", "request": request(
        "sessions", "clear", "src:0.0.0.0", {}, "src:0.0.0.0")},
    {"id": "target-fortios-lease", "fn": "target_fortios", "request": request("dhcp-lease", "clear", "192.0.2.9")},
    {"id": "target-fortios-lease-bad", "fn": "target_fortios", "request": request("dhcp-lease", "clear", "all")},
    {"id": "target-fortios-client", "fn": "target_fortios", "request": request("wireless-client", "clear", MAC)},
    {"id": "target-fortios-client-bad", "fn": "target_fortios", "request": request("wireless-client", "clear", "x")},
    {"id": "target-fortios-ipsec", "fn": "target_fortios", "request": request(
        "ipsec-tunnel", "clear", "p2-a", {"phase1name": "p1-a"}, "p2-a")},
    {"id": "target-fortios-ipsec-bad", "fn": "target_fortios", "request": request(
        "ipsec-tunnel", "clear", "p2-a", {"phase1name": "p1-a"}, None)},
    {"id": "target-fortios-ipsec-fields", "fn": "target_fortios", "request": request(
        "ipsec-tunnel", "clear", "p2-a", {}, "p2-a")},
    {"id": "target-fortiadc-vs", "fn": "target_fortiadc", "request": request(
        "slb-session", "clear", "vs1", {"source-ip": "192.0.2.1"})},
    {"id": "target-fortiadc-bad", "fn": "target_fortiadc", "request": request("slb-session", "clear", "vs 1")},
    {"id": "target-fortiadc-waf-no-source", "fn": "target_fortiadc", "request": request("waf-block-ip", "clear", "vs1")},
    {"id": "target-fortiadc-waf-with-source", "fn": "target_fortiadc", "request": request(
        "waf-block-ip", "clear", "vs1", {"source-ip": "192.0.2.1"})},
    {"id": "target-fortiadc-bad-table", "fn": "target_fortiadc", "request": request("arp", "clear", "vs1")},
]
