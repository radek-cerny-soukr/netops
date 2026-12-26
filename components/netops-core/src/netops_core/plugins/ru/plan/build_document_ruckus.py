"""The Ruckus steps of the plan document of Admin.

The role calls a step at a fixed point and hands over the state `p` of the plan."""

from netops_core.api import ANSWER_UNREADABLE, Rejected

# The platforms whose prechecks take the undo flag.
UNDO_PRECHECKS = ("ruckus",)


def precheck_options(p):
    return {"before": p.before, "changes": p.changes} if p.platform == "ruckus" else {}


def check_impact(p):
    if p.platform == "ruckus" and p.profile.table in (p.ruckus.TABLE, *p.ruckus.radio.TABLES) and p.op == "update":
        impact = getattr(p.request, "endpoint_impact", None)
        active = (p.ruckus.active_impact(p.before, p.after, p.changes) if p.profile.table == p.ruckus.TABLE
                  else p.snapshot.wlans[p.key]["values"].get("Service", "").casefold() != "disabled")
        if active and impact is None:
            raise Rejected(["the WLAN broadcasts: changing its settings can cut clients"
                            " off, name the WLAN in endpoint_impact to accept it"],
                           reason_codes=["endpoint_impact_required"])


def add_fields(p, document):
    if p.platform == "ruckus" and p.profile.table == p.ruckus.management.SNMP_TABLE:
        if p.snapshot.management is None or p.snapshot.management.community_tag is None:
            raise Rejected(["the SNMPv2 communities cannot be bound to the plan (no community tag)"],
                           reason_codes=[ANSWER_UNREADABLE])
        document["ruckus_community_tag"] = p.snapshot.management.community_tag
    if (p.platform == "ruckus" and p.profile.table == p.ruckus.management.TRAP_TABLE and p.op == "delete"
            and p.snapshot.management.trap_community_tag is not None):
        document["ruckus_community_tag"] = p.snapshot.management.trap_community_tag
    if p.platform == "ruckus" and p.profile.table == p.ruckus.radio.ROAMING_TABLE and "smart-roam" in p.changes:
        document["ruckus_smart_roam_bound"] = True


def takes_impact(p):
    return (p.platform == "ruckus" and p.profile.table in (p.ruckus.TABLE, *p.ruckus.radio.TABLES)
            and p.op == "update")


def impact_note(p):
    if takes_impact(p):
        return ("Explicit endpoint impact accepted for WLAN %s: connected clients may lose"
                " access" % p.key)
    return None


def finish_document(p, document):
    if p.platform == "ruckus":
        document["ruckus_rest_bound"] = True
        document["snapshot_input"] = p.ruckus.SNAPSHOT_INPUT
