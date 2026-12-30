"""The Switch Engine (EXOS) part of the plan state of Admin: the view of the check account, requested values, linked
ports and the digest.

The role asks at a fixed point; what a function needs of the role is a parameter."""

from ..identity.exos_config import EXOS_AAA_REST, EXOS_SAVE_MODE, EXOS_SAVE_MODES, legacy_rest_options
from . import exos, exos_aaa, exos_acl, exos_g44, exos_g46, membership


def check_view(plan, state):
    if (plan.get("platform"), plan["table"]) == ("exos", exos_g44.ELRP):
        return {"action": "L", **state}
    if plan.get("platform") == "exos" and plan["table"] in exos_aaa.TABLES:
        return exos_aaa.check_view(plan["table"], state)
    return state


def observed_whole(plan):
    # The independent parser supplies the port list, interval and action.
    return (plan["platform"], plan["table"]) == ("exos", exos_g44.ELRP)


def is_policy_content(profile, name):
    return (profile.platform, profile.table, name) == ("exos", exos_acl.POLICY, exos_acl.CONTENT)


def policy_content(value):
    return exos_acl.content(value)


def requested_value(profile, name, value):
    if (profile.platform, profile.table, name) == ("exos", "port-flood-limit", "qosprofile") and isinstance(value, str):
        # the switch lists its profiles as QP1-QP8 and saves them as qp1-qp8: either spelling names the profile,
        # compared in lower case; the command writes the upper-case name (exos_port_controls.render)
        value = value.lower()
    return value


def linked(snapshot, profile, key) -> set:
    """The ports that a change of a port, a VLAN or a VRRP instance reaches; empty for any other object."""
    if profile.platform != "exos" or profile.table not in ("ports", "vlan", "vrrp"):
        return set()
    _vlans, members, _descriptions = membership.model(snapshot)
    if profile.table == "ports":
        modes = members.get(key, {})
        return set(modes.get("tagged", ())) | set(modes.get("untagged", ()))
    # a VRRP instance changes its VLAN, so the member ports of the VLAN are its links
    folded = (key.split(":", 1)[0] if profile.table == "vrrp" else key).casefold()
    return {port for port, modes in members.items()
            if any(name.casefold() == folded for names in modes.values() for name in names)}


def binds_object(plan):
    """Whether the digest binds the table, the key and the rest of the configuration."""
    return plan["platform"] == "exos" and plan["table"] in (
        *exos_g44.TABLES, *exos.DHCP_TABLES, *exos.SCOPED_TABLES, *exos_g46.TABLES, *exos_acl.TABLES)


def bind_save(plan, bound):
    if plan["platform"] == "exos":
        bound.update(key=plan["key"], rest_sha256=plan["rest_sha256"])


def bind_secrets(plan, bound):
    if "exos_secret" in plan:
        # the vault references, the tags of their values and of the encrypted device values (exos_secrets)
        bound["exos_secret"] = plan["exos_secret"]
    if EXOS_AAA_REST in plan:
        bound[EXOS_AAA_REST] = plan[EXOS_AAA_REST]


def bind_policy_file(plan, bound):
    if "exos_acl_file_sha256" in plan:
        bound["exos_acl_file_sha256"] = plan["exos_acl_file_sha256"]


def bind_save_mode(plan, bound):
    if EXOS_SAVE_MODE in plan:
        # whether the confirmed ExtremeXOS change is saved or stays in the running configuration (execute._persist)
        bound[EXOS_SAVE_MODE] = plan[EXOS_SAVE_MODE]
