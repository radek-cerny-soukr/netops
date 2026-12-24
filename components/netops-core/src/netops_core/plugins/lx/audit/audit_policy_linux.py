"""The Linux fields of audit_intent and their validation; netops_core.config.audit_policy takes them through the registry
(layer "audit.audit_policy_linux")."""
from __future__ import annotations

import ipaddress
import re

from netops_core.config.policy import _intent_list, _require

LINUX_FLAGS = frozenset({"ssh_root_key_login_allowed", "ssh_password_auth_allowed"})
LINUX_INTENT = LINUX_FLAGS | {"account_baseline", "sudo_nopasswd_accounts", "ntp_servers", "allowed_listeners",
                              "host_roles"}
LINUX_HOST_ROLES = ("router", "hypervisor", "container-host")
LINUX_ACCOUNT = re.compile(r"%?[A-Za-z_][A-Za-z0-9_.-]{0,63}\$?")
LINUX_LISTENER = re.compile(r"(?:tcp|udp)/[1-9][0-9]{0,4}(?::[A-Za-z0-9_.@-]{1,64})?")


def _linux_server(value):
    """An IP address literal (also ::1) or a DNS name."""
    if not isinstance(value, str):
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}", value) is not None


def _validate_linux(intent):
    for field in LINUX_FLAGS & intent.keys():
        _require(type(intent[field]) is bool, "audit_intent " + field + " must be boolean")
    if "account_baseline" in intent:
        baseline = intent["account_baseline"]
        _require(isinstance(baseline, dict) and baseline and set(baseline) <= {"login_accounts", "sudo_accounts"},
                 "invalid audit_intent account_baseline")
        for field, value in baseline.items():
            _intent_list(value, lambda name: isinstance(name, str) and LINUX_ACCOUNT.fullmatch(name) is not None,
                         "account_baseline " + field)
    if "sudo_nopasswd_accounts" in intent:
        _intent_list(intent["sudo_nopasswd_accounts"],
                     lambda name: isinstance(name, str) and LINUX_ACCOUNT.fullmatch(name) is not None,
                     "sudo_nopasswd_accounts")
    if "ntp_servers" in intent:
        _intent_list(intent["ntp_servers"], _linux_server, "ntp_servers")
        _require(intent["ntp_servers"], "audit_intent ntp_servers must not be empty")
    if "allowed_listeners" in intent:
        _intent_list(intent["allowed_listeners"],
                     lambda item: isinstance(item, str) and LINUX_LISTENER.fullmatch(item) is not None
                     and int(item.split("/")[1].split(":")[0]) <= 65535, "allowed_listeners")
    if "host_roles" in intent:
        _intent_list(intent["host_roles"], lambda role: role in LINUX_HOST_ROLES, "host_roles")
