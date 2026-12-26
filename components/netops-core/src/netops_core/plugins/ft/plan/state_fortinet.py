"""The FortiOS and FortiADC part of the plan state of Admin: normalization, the view of the check account and
references.

The role asks at a fixed point; a function without a platform check runs only for a platform of PLATFORMS. What a
function needs of the role is a parameter or comes from the host of the call."""

from netops_core.api import OUTSIDE_PROFILE
from netops_core.domain import Role
from netops_core.host import current_host
from netops_core.plan_state import tracks_policy_uuid

from ..disclosure import fortios_redact
from . import fortios, fortios_secrets, schema_runtime
from .digest import REST_SCOPE

PLATFORMS = ("fortios", "fortiadc")
BATCH_SYSTEM = "FortiOS"
SECRET = fortios_redact.SECRET


def _normalizer(platform="fortios"):
    return current_host(Role.ADMIN).engine.normalizer(platform)


def is_schema_plan(plan):
    return schema_runtime.is_plan(plan)


def normalize(profile, attributes):
    return _normalizer(profile.platform).normalize(profile, attributes)


def check_view(plan, state):
    if plan.get("platform") == "fortios" and (plan["table"] == fortios.SWITCH_BOUNCE or (
            plan["table"] == fortios.SWITCH_PORT and "state_schema" not in plan)):
        return {name: value for name, value in state.items() if name in fortios.SWITCH_BASE_FIELDS}
    if plan.get("platform") == "fortios" and plan["table"] == fortios.SWITCH_POE_CYCLE:
        return {name: value for name, value in state.items() if name in fortios.SWITCH_CYCLE_FIELDS}
    return state


def registered_table(plan, *, tables):
    """The hooks of a registered FortiOS table, None for any other table; `tables` is the registry as the role sees it."""
    return tables.hooks(plan["table"]) if plan["platform"] == "fortios" else None


def observed_scope(registered, profile, attributes, *, tables):
    if registered is not None:
        # an excluded attribute seen after the write is a mismatch, named only
        tables.observed_scope(registered, attributes)
        attributes = without_secret_attrs(profile, attributes)
    return attributes


def is_move(plan):
    return "policy_move_sha256" in plan


def moved_attributes(profile, attributes):
    return {name: value for name, value in attributes.items() if name in profile.attributes}


def opaque_state(plan):
    return "policy_order" in plan


def observe_uuid(plan, attributes, state):
    """Add the UUID that both accounts compare to the observed state."""
    if plan["platform"] == "fortios" and fortios.rename_plan(plan):
        # the rename keeps the identity of the address: both accounts compare its uuid
        state["uuid"] = fortios.object_uuid(attributes.get("uuid"))
    if tracks_policy_uuid(plan):
        value = attributes.get("uuid")
        if fortios.valid_policy_uuid(value):
            state["uuid"] = value.lower()


def readback_codes(registered):
    """The reason codes when the check account sees configuration outside the profile."""
    return [registered.readback_code] if registered is not None and registered.readback_code else [OUTSIDE_PROFILE]


def tracks_registered_fortios_uuid(plan):
    if plan["platform"] != "fortios":
        return False
    return _normalizer().tracks_registered_fortios_uuid(plan, profiles=current_host(Role.ADMIN).profiles)


def without_secret_attrs(profile, attributes):
    if profile.platform == "fortios":
        return _normalizer().without_secret_attrs(profile, attributes)
    return attributes


def _entry_state(snapshot, profile, entry):
    return _normalizer(profile.platform)._entry_state(snapshot, profile, entry)


def default_restorations(profile, changes, *, op, undo):
    if profile.platform != "fortios":
        return frozenset()
    return _normalizer().default_restorations(profile, changes, op=op, undo=undo)


def canonical_changes(profile, changes, defaults, *, undo):
    return _normalizer(profile.platform).canonical_changes(
        profile, changes, defaults, requests=current_host(Role.ADMIN).request, undo=undo)


def secret_reference(value, name):
    # the request names a vault entry, never the secret (fortios_secrets)
    return fortios_secrets.reference(value, name)


def _protected_references(snapshot, profile, protected, key, before, after):
    return _normalizer(profile.platform)._protected_references(
        snapshot, profile, protected, key, before, after, requests=current_host(Role.ADMIN).request)


def secrets_platform(platform):
    """The platform whose plan checks serve `platform`: FortiADC has its own, FortiOS serves every other one."""
    return "fortiadc" if platform == "fortiadc" else "fortios"


def _fortios_change_secrets(profile, changes, before=None, after=None):
    host = current_host(Role.ADMIN)
    return host.engine.checks()._fortios_change_secrets(profile, changes, before, after,
                                                        configuration=host.configuration)


def _fortios_target_secrets(profile, target, *, existing):
    host = current_host(Role.ADMIN)
    return host.engine.checks()._fortios_target_secrets(profile, target, existing=existing,
                                                        configuration=host.configuration)


def _fortios_rule_7(profile, snapshot, request):
    host = current_host(Role.ADMIN)
    host.engine.checks()._fortios_rule_7(profile, snapshot, request, configuration=host.configuration)
