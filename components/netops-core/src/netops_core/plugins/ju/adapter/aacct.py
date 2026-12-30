"""Junos connection replacement, query limits, public results and enrollment probe."""

from . import family_junos_device_access


def access__DeviceAccess_operation():
    return family_junos_device_access.JUNOS_SSH_REPLACEMENTS


def access__DeviceAccess_ssh_connection(access):
    """None leaves the shared reopen policy in charge."""
    if access.device.platform in family_junos_device_access.REPLACED_SSH_PLATFORMS:
        return family_junos_device_access.replace_ssh_connection(access)
    return None


def access__DeviceAccess_query(step, platform, *args):
    match step, args:
        case "limit", (command, limit):
            return family_junos_device_access.query_seconds(platform, command, limit)
        case "reopen", ():
            return platform not in family_junos_device_access.REPLACED_SSH_PLATFORMS
        case "error", (detail,):
            if platform in family_junos_device_access.REDACTED_PLATFORMS:
                detail = family_junos_device_access.public_error(detail)
            return detail
        case "answer", (command, text, error_text):
            if platform in family_junos_device_access.REDACTED_PLATFORMS:
                text, error_text = family_junos_device_access.public_answer(command, text, error_text)
            return text, error_text
    raise ValueError(step)


enrollment__PROBES = {
    "junos": lambda key, probe: ("interface", "update", {"description": key}),
}
enrollment__INTERFACE_PROBES = tuple(enrollment__PROBES)
