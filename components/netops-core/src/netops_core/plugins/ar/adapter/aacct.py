"""EOS account and enrollment decisions. NotImplemented defers to the shared Cisco path."""

from . import family_eos_device_access
from ..plan import eos_identity


def access__DeviceAccess_reading_session(platform):
    return platform not in family_eos_device_access.OWN_READER_PLATFORMS


def admin_accounts__observe(device):
    return device.platform == "eos"


def admin_accounts__check_baseline(device):
    return device.platform == "eos"


cisco_accounts__TABLES = (eos_identity.KEY,)


def cisco_accounts__supports(platform, table):
    return platform == "eos" and table in eos_identity.TABLES


def cisco_accounts__secret_slot(platform, table):
    if platform == "eos" and table == eos_identity.KEY:
        return eos_identity.PUBLIC_SLOT
    return None


def cisco_accounts__load(platform, text, firmware):
    if platform == "eos":
        from ..plan import eos

        return eos.load(text, firmware)
    return NotImplemented


def cisco_accounts__scope(snapshot, table, key):
    if getattr(snapshot, "platform", None) == "eos":
        return eos_identity.scope(snapshot, table, key)
    return NotImplemented


def cisco_accounts__read(platform, table, key, lines):
    if platform == "eos":
        return eos_identity.read(table, key, lines)
    return NotImplemented


def cisco_accounts__render(platform, table, key, before, after, *, ref=None):
    if platform == "eos":
        return eos_identity.render(table, key, before, after, ref=ref)
    return NotImplemented


def cisco_accounts__validate(access, device, snapshot, table, key, before, after):
    if device.platform == "eos":
        return eos_identity.validate(access, device, snapshot, table, key, before, after)
    return NotImplemented


def unexpected_impact(platform, request):
    return platform != "eos" and request.endpoint_impact is not None


def cisco_accounts__plan_change(platform, before, request, key):
    if platform == "eos" and before is not None and request.endpoint_impact != key:
        raise eos_identity.refuse("acknowledge the login or account impact", "endpoint_impact_required")


def normalize_local(platform):
    return platform == "eos"


def require_key_ref(table, ref):
    if table == eos_identity.KEY and ref is None:
        raise eos_identity.refuse("set the primary SSH public key from a vault slot")


def cisco_accounts__check_plan(table):
    return table == eos_identity.KEY


def cisco_accounts__predicted_lines(platform, plan):
    if platform == "eos":
        return eos_identity.predicted_lines(plan)
    return NotImplemented


def cisco_accounts__omit_scope(platform, lines, table, key):
    if platform == "eos":
        return list(eos_identity.omit(lines, table, key))
    return NotImplemented


def cisco_accounts__observe(platform, access, plan):
    if platform == "eos":
        return eos_identity.observe(access, plan)
    return NotImplemented


def cisco_accounts__fresh_subject(access, spec, plan, text, binding):
    if plan["platform"] == "eos":
        return eos_identity.fresh_subject(access, spec, plan, text, binding)
    return NotImplemented


enrollment__PROBES = {
    "eos": lambda key, probe: ("interface", "update", {"description": key}),
}
enrollment__INTERFACE_PROBES = tuple(enrollment__PROBES)
EOS_1_0_15_MARKER = "eos_legacy_profiles"


def recovered_document(baseline, *, deepcopy):
    """Clear the migration marker only on a private copy of the verified baseline."""
    document = deepcopy(baseline)
    del document[EOS_1_0_15_MARKER]
    return document


def enrollment__eos_1_0_15_baseline(device, baseline, marker=EOS_1_0_15_MARKER) -> bool:
    """Whether an EOS account baseline still carries the 1.0.16 migration of an enrollment issued by 1.0.15."""
    return device.platform == "eos" and isinstance(baseline, dict) and marker in baseline


def enrollment__recovered_eos_baseline(device, baseline, marker=EOS_1_0_15_MARKER):
    return not enrollment__eos_1_0_15_baseline(device, baseline, marker)


def enrollment__matched(device):
    return device.platform == "eos"


def enrollment__complete(device):
    return device.platform == "eos"
