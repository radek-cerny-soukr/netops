"""The Switch Engine (EXOS) steps of the plan input of Admin.

The role calls a step at a fixed point and hands over the state `p` of the plan; what a step needs of the role is a
parameter. A field that another step of the plan reads is set for every platform."""

from netops_core.api import ATTRIBUTE_UNSUPPORTED, Rejected

from . import exos_acl, exos_g44

# The platforms that take a port list and whose model the operation reads live.
PLATFORMS = ("exos",)
STP_BINDING = exos_g44.STP_BINDING


def bind_modules(p, *, layer, exos):
    """The modules that every step of the plan reads from the state, as the role sees them."""
    p.aaa = layer("exos", "plan.exos_aaa")
    p.exos = exos
    p.exos_g44 = layer("exos", "plan.exos_g44")
    p.exos_g46 = layer("exos", "plan.exos_g46")
    p.exos_services = layer("exos", "plan.exos_services")
    p.membership = layer("exos", "plan.membership")


def mark_snapshot(p, *, observed_model):
    """Attach the port inventory and select the model used for profile evidence."""
    if p.ports is not None:
        if p.platform not in PLATFORMS:
            raise Rejected(["a port list applies only to Extreme Switch Engine (EXOS)"],
                           reason_codes=[ATTRIBUTE_UNSUPPORTED])
        p.snapshot.inventory = frozenset(p.ports)
    if p.platform in PLATFORMS:
        # System Type of show switch read by this operation (a platform without MLAG, exos_g44.without_mlag; the
        # create option of a virtual router, exos_vlan_vr.vr_type)
        p.snapshot.model = p.exos_model
        if p.request.table == p.exos.exos_vlan_vr.VR:
            p.snapshot.vr_type = p.exos.exos_vlan_vr.vr_type(p.exos_model)
        # Universal hardware builds depend on the System Type seen by this operation.
        return p.exos_model or observed_model(p.device)
    return getattr(p.snapshot, "model", None)


def table_state(p):
    """The kinds of the table that the later steps ask for."""
    p.port_key = p.profile.table in (*p.PORT_TABLES, STP_BINDING)
    if p.action:
        p.action_guard_tables = tuple(dict.fromkeys((p.profile.table, "interface", "ports", "inline-power")))
    p.exos_routing = p.platform == "exos" and p.profile.table in p.exos_g46.TABLES
    p.exos_bgp_peer = p.exos_routing and p.profile.table == p.exos_g46.PEER
    p.exos_acl_binding = p.platform == "exos" and p.profile.table == exos_acl.BINDING
    p.exos_service = p.platform == "exos" and p.profile.table in p.exos.SCOPED_TABLES


def scoped(p):
    return p.exos_service or p.exos_routing


def check_key(p):
    if (p.platform, p.profile.table) == ("exos", p.exos_g44.STP_BINDING):
        p.exos_g44.binding_scope(p.snapshot, p.key)


def port_table(p):
    """Whether the key names a port, so that the protected ports guard it."""
    return p.profile.table == "inline-power" or (
        p.platform == "exos" and p.profile.table in (p.exos.BOUNCE_TABLE, p.exos.POE_CYCLE_TABLE))


def guarded(p):
    """The protected names of another table that guard the key as well."""
    if p.platform == "exos" and p.profile.table == p.exos.POE_CYCLE_TABLE:
        return {name.casefold() for name in (p.protected or {}).get("inline-power", ())}
    return set()


def check_object(p):
    if p.platform == "exos" and p.profile.table == "vlan" and p.op == "create":
        p.exos.validate_vlan_name(p.key)
    if p.exos_routing:
        p.exos_g46.require_module(p.snapshot, p.profile.table, p.key)


def convert(p):
    p.exos_secret_table = p.platform == "exos" and p.profile.table in p.aaa.SECRET_TABLES
    p.exos_refs = {}
    if p.exos_secret_table:
        # the vault references name entries, never secrets; they are written by the commands only (exos_secrets)
        p.exos_refs = {p.profile.attributes[name].writes: p.changes.pop(name) for name in list(p.changes)
                       if p.profile.attributes[name].type == "secret-ref" and p.changes[name] is not None}
        p.aaa.check_refs(p.profile.table, p.op, p.exos_refs)
    if p.platform == "exos" and p.profile.table == p.exos_services.SYSLOG:
        p.changes = p.exos_services.canonical_changes(p.profile.table, p.changes)
    p.exos_dhcp = p.platform == "exos" and p.profile.table in p.exos.DHCP_TABLES
    if p.exos_dhcp and p.changes.get("ports") == "":
        p.changes["ports"] = None
    # an ExtremeXOS VLAN rename or a VLAN plan with its ports ("rename", "ports" or None)
    p.vlan_change = p.exos.vlan_change(p.profile, p.op, p.changes) if p.platform == "exos" else None


def port_tables(adapter):
    """Use the same planning adapter as the current Admin registry."""
    return adapter("exos").PORT_TABLES
