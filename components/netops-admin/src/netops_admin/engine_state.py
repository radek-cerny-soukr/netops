"""Object state, normalization and references of a plan."""

from __future__ import annotations

import netops_admin
from netops_admin import plugin_host
from netops_admin.engine_values import REFERENCE_TEXT_ATTRIBUTES
from netops_admin.errors import ANSWER_UNREADABLE, ATTRIBUTE_UNSUPPORTED, Rejected, VALUE_INVALID
from netops_core import plan_state
from netops_core.plan_state import is_isolated_plan


decode_snapshot = plugin_host.converting()(plan_state.decode_snapshot)
_find_entry = plugin_host.converting()(plan_state._find_entry)
_check_value_requirements = plugin_host.converting()(plan_state._check_value_requirements)
_check_create_values = plugin_host.converting()(plan_state._check_create_values)


def find_profile(platform, table, firmware):
    from netops_admin import profiles

    return profiles.find_profile(platform, table, firmware)


def firmware_support(profile, firmware, **options):
    from netops_admin import profiles

    return profiles.firmware_support(profile, firmware, **options)


def _normalizer(platform="fortios"):
    return plugin_host.capability("plan.normalize", platform)


def _preserve_configured_default(profile, name):
    family_junos_state = plugin_host.family_layer("junos", "adapter.family_junos_state")
    return family_junos_state.preserves_default(profile, name)


def normalize(profile, attributes: dict):
    fortinet = plugin_host.family_layer("fortios", "plan.state_fortinet")
    ruckus = plugin_host.ru_layer("plan.state_ruckus")

    if profile.platform in fortinet.PLATFORMS:
        return fortinet.normalize(profile, attributes)
    read_only = plugin_host.converting()(plugin_host.cisco_layer("plan.aread").engine_state__normalize(profile, attributes))
    family_junos_state = plugin_host.family_layer("junos", "adapter.family_junos_state")
    state, unsupported = {}, []
    for name, value in attributes.items():
        if name in profile.volatile:
            continue
        if name in profile.fixed:
            if value != profile.fixed[name]:
                unsupported.append("%s %s" % (name, value))
            continue
        attribute = profile.attributes.get(name)
        if attribute is None:
            if (read_only(name) or family_junos_state.read_only_state(profile, name)
                    or ruckus.read_only_state(profile, name)):
                # Read-only state is compared without making it a writable profile attribute.
                state[name] = value
            else:
                unsupported.append(name)
            continue
        if attribute.default is not None and value == attribute.default and not _preserve_configured_default(profile, name):
            continue
        if attribute.type == "name-list":
            value = " ".join(sorted(value.split()))
        if attribute.type in ("mac-address", "mac-address-list"):
            value = value.lower()
        state[name] = value
    return state, unsupported


def full_state(profile, attributes: dict, *, opaque=False) -> dict:
    return plan_state.full_state(profile, attributes, normalize=normalize, opaque=opaque)


def check_view(plan, state):
    """The part of an object state that the check account can read; the comparison of the check account takes it from
    both the observed and the predicted state (EOS hides a phone VLAN outside trunk phone mode and 802.1X that
    is not enforced; every other platform reads the whole state)."""
    extreme = plugin_host.xt_layer("plan.state_extreme")
    fortinet = plugin_host.family_layer("fortios", "plan.state_fortinet")

    if state is None or fortinet.is_schema_plan(plan):
        return state
    # The platforms of the families differ, so at most one of them changes the state.
    with plugin_host.converting():
        state = plugin_host.cisco_layer("plan.aread").engine_state__check_view(plan, state)
    family_eos_state = plugin_host.family_layer("eos", "adapter.family_eos_state")
    family_junos_state = plugin_host.family_layer("junos", "adapter.family_junos_state")
    state = family_eos_state.check_view(plan, state)
    state = family_junos_state.check_view(plan, state)
    state = fortinet.check_view(plan, state)
    return extreme.check_view(plan, state)


@plugin_host.converting()
def observed_state(plan, attributes):
    extreme = plugin_host.xt_layer("plan.state_extreme")
    fortinet = plugin_host.family_layer("fortios", "plan.state_fortinet")
    tables = plugin_host.exports("fortios_tables")

    if fortinet.is_schema_plan(plan):
        return attributes
    if attributes is None:
        return None
    if extreme.observed_whole(plan):
        return attributes
    attributes = check_view(plan, attributes)
    profile = netops_admin.engine.find_profile(plan["platform"], plan["table"], plan["firmware"])
    registered = fortinet.registered_table(plan, tables=tables)
    attributes = fortinet.observed_scope(registered, profile, attributes, tables=tables)
    if fortinet.is_move(plan):
        return normalize(profile, fortinet.moved_attributes(profile, attributes))[0]
    if is_isolated_plan(profile, plan):
        return full_state(profile, attributes, opaque=fortinet.opaque_state(plan))
    state, unknown = normalize(profile, attributes)
    fortinet.observe_uuid(plan, attributes, state)
    if unknown:
        raise Rejected(["the check account sees configuration outside the profile: %s" % ", ".join(sorted(unknown))],
                       reason_codes=fortinet.readback_codes(registered))
    return state


@plugin_host.converting()
def observed_side(plan, snapshot_raw: bytes):
    return plan_state.observed_side(plan, snapshot_raw, engine=plugin_host.host().engine)


def _difference(name, wanted, actual) -> str:
    # Only public state reaches this comparison. FortiOS drops secret attributes from both
    # sides and FortiADC projects SNMP users to manager alone. Never forward unrelated fields.
    fortinet = plugin_host.family_layer("fortios", "plan.state_fortinet")

    return plan_state._difference(name, {name: wanted.get(name)}, {name: actual.get(name)}, mask=fortinet.SECRET)


def without_secret_attrs(profile, attributes):
    return plugin_host.family_layer("fortios", "plan.state_fortinet").without_secret_attrs(profile, attributes)


def _entry_state(snapshot, profile, entry):
    from netops_admin.profiles import LIST_TYPES
    fortinet = plugin_host.family_layer("fortios", "plan.state_fortinet")

    if profile.platform in fortinet.PLATFORMS:
        return fortinet._entry_state(snapshot, profile, entry)
    lists = [name for name, attribute in profile.attributes.items() if attribute.type in LIST_TYPES]
    attributes, unsupported = snapshot.entry_state(entry, lists)
    state, unknown = normalize(profile, attributes)
    return state, unsupported + unknown


def default_restorations(profile, changes, *, op, undo):
    return plugin_host.family_layer("fortios", "plan.state_fortinet").default_restorations(
        profile, changes, op=op, undo=undo)


def canonical_changes(profile, changes, defaults=frozenset(), *, undo=False):
    from netops_admin.request import canonical_value
    extreme = plugin_host.xt_layer("plan.state_extreme")
    fortinet = plugin_host.family_layer("fortios", "plan.state_fortinet")

    if profile.platform in fortinet.PLATFORMS:
        return fortinet.canonical_changes(profile, changes, defaults, undo=undo)
    checks = plugin_host.cisco_layer("plan.aread").engine_state__canonical_changes(
        profile, changes, defaults, undo=undo)
    restores_timeout, is_view_mode, view_oids = map(plugin_host.converting(), checks)
    canonical, reasons, reason_codes, unsupported = {}, [], [], 0
    for name, value in sorted(changes.items()):
        attribute = profile.attributes.get(name)
        if attribute is None:
            reasons.append("attribute %s is not in the profile" % name)
            unsupported += 1
            continue
        if value is None:
            if attribute.unset or name in defaults:
                canonical[name] = None
            else:
                reasons.append("attribute %s cannot be removed" % name if attribute.default is None else
                               "attribute %s cannot be removed; set its default %s explicitly" % (name, attribute.default))
                unsupported += 1
            continue
        if extreme.is_policy_content(profile, name):
            canonical[name] = extreme.policy_content(value)
            continue
        if attribute.type == "secret-ref":
            try:
                canonical[name] = fortinet.secret_reference(value, name)
            except Rejected as exc:
                reasons.extend(exc.reasons)
                reason_codes.extend(code for code in exc.reason_codes if code not in reason_codes)
            continue
        if restores_timeout(name, value):
            canonical[name] = value
            continue
        value = extreme.requested_value(profile, name, value)
        if is_view_mode(name):
            with plugin_host.converting():
                canonical[name] = view_oids(value)
            continue
        try:
            canonical[name] = canonical_value(attribute, value, profile.platform)
        except Rejected as exc:
            reasons.extend(exc.reasons)
            continue
        if canonical[name] in profile.reserved_values.get(name, ()):
            reasons.append("attribute %s: value %s is reserved on this platform" % (name, canonical[name]))
    if reasons:
        shared = [ATTRIBUTE_UNSUPPORTED] * bool(unsupported) + [VALUE_INVALID] * (len(reasons) > unsupported)
        raise Rejected(reasons, reason_codes=reason_codes or shared)
    return canonical


def _referenced(profile, state) -> set:
    from netops_admin.request import list_items

    names = set()
    for name, value in (state or {}).items():
        attribute = profile.attributes.get(name)
        if attribute is not None and (attribute.type == "name-list"
                                      or name in REFERENCE_TEXT_ATTRIBUTES.get(profile.table, ())):
            names.update(list_items(attribute, str(value), profile.platform))
    return names


def _linked(snapshot, profile, key, before, after, guarded) -> set:
    extreme = plugin_host.xt_layer("plan.state_extreme")

    family_junos_state = plugin_host.family_layer("junos", "adapter.family_junos_state")
    if family_junos_state.renames_vlan(profile, before, after):
        return family_junos_state.renamed_ports(snapshot, before, guarded)
    return extreme.linked(snapshot, profile, key)


def _protected_references(snapshot, profile, protected, key, before, after) -> list:
    fortinet = plugin_host.family_layer("fortios", "plan.state_fortinet")

    if profile.platform in fortinet.PLATFORMS:
        return fortinet._protected_references(snapshot, profile, protected, key, before, after)
    guarded = {name.casefold() for names in (protected or {}).values() for name in names}
    family_junos_state = plugin_host.family_layer("junos", "adapter.family_junos_state")
    if not guarded and not family_junos_state.always_linked(profile):
        return []
    try:
        names = _referenced(profile, before) | _referenced(profile, after) | _linked(
            snapshot, profile, key, before, after, guarded)
    except Rejected as exc:
        raise Rejected(["the references of the object to protected names cannot be evaluated: %s"
                        % "; ".join(exc.reasons)], reason_codes=[ANSWER_UNREADABLE]) from None
    return sorted(name for name in names if name.casefold() in guarded)


def _checks(platform="fortios"):
    fortinet = plugin_host.family_layer("fortios", "plan.state_fortinet")
    return plugin_host.capability("plan.secrets", fortinet.secrets_platform(platform))


def _secret_references(profile):
    return _checks()._secret_references(profile)
