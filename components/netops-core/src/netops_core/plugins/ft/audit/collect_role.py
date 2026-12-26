"""Fortinet in the snapshot collection of the Auditor: the requests of the SSH reads and the checks of a dump.

The Auditor's collector (netops_auditor.collect) asks these functions through the registry and passes what belongs to
the role: `plugin_call` runs a declared operation of this plugin in the Auditor's host. The collector runs the read
itself with the request of `ssh_query`. A refusal is an api.CollectError (the Auditor converts it).
"""
from __future__ import annotations

import types

from netops_core import legacy_ssh as legacy, transport_rest as rest
from netops_core.api import CollectError
from netops_core.completeness import auxiliary_visibility
from netops_core.ssh_collection import described, read_exec

PLATFORM_FORTIOS = "fortios"
PLATFORM_FORTIADC = "fortiadc"
PLATFORM_FORTISWITCH = "fortiswitch"


def fortiadc_failure(error, login, plugin_call):
    return plugin_call("fortiadc_failure", PLATFORM_FORTIADC, dict(error=error, login=login))


def delegated_target(platform, record, section, credential, channel_ssh, plugin_call):
    """Whether a delegated read may use the target; only FortiOS has one."""
    return platform == PLATFORM_FORTIOS and plugin_call(
        "fortios_delegated_target_allowed", platform,
        dict(record=record, section=section, credential=credential, channel_ssh=channel_ssh))


def ssh_query(platform, request, has_collector, module_required) -> dict:
    """The request of the plugin's `collect_ssh` operation built from the arguments of the collector (`request`)."""
    if platform == PLATFORM_FORTIADC:
        if not has_collector(platform):
            raise CollectError(module_required)
        return dict(
            address=request.address, port=request.port, credential=request.credential,
            host_key_fingerprint=request.host_key_fingerprint, host_key=request.host_key,
            legacy_ssh=request.legacy_ssh, timeout=request.timeout, session=request.session,
            max_response_bytes=request.max_response_bytes, now=request.now,
            tls_fingerprint=request.fortiadc_tls_fingerprint,
        )
    if platform == PLATFORM_FORTISWITCH:
        return _fortiswitch_query(request)
    return dict(
        address=request.address, port=request.port, credential=request.credential,
        host_key_fingerprint=request.host_key_fingerprint, legacy_ssh=request.legacy_ssh, timeout=request.timeout,
        now=request.now, read_exec=read_exec, auxiliary_visibility=auxiliary_visibility, described=described,
        host_key=request.host_key, session=request.session, inventory_platform=request.inventory_platform,
        max_response_bytes=request.max_response_bytes, before_open=request.before_open,
    )


def _fortiswitch_query(request) -> dict:
    """The switch is read through its FortiLink controller, a FortiGate."""
    fortilink = request.fortilink
    if fortilink is None:
        raise CollectError("platform fortiswitch is read through its FortiLink controller; name its serial")
    rest.checked_credential(request.credential)
    try:
        profile = legacy.checked(request.legacy_ssh)
    except legacy.LegacySshError as error:
        raise CollectError(str(error)) from None
    target = types.SimpleNamespace(platform=PLATFORM_FORTIOS, address=request.address, port=request.port,
                                   legacy_ssh=profile, host_key_fingerprint=request.host_key_fingerprint,
                                   host_key=request.host_key)
    return dict(
        target=target, credential=request.credential, serial=fortilink.serial,
        known_switches=fortilink.known_switches, timeout=rest.checked_timeout(request.timeout),
        budget=rest.checked_budget(request.max_response_bytes), clock=rest.clock(request.now),
        before_open=request.before_open, session=request.session,
        inventory_platform=request.inventory_platform or PLATFORM_FORTISWITCH, controller=fortilink.controller,
    )


def unterminated_line(platform, text, plugin_call):
    if platform in (PLATFORM_FORTIOS, PLATFORM_FORTIADC):
        return plugin_call("fortios_unterminated_line", platform, dict(text=text))
    return None


def missing_sections(platform, text, required_sections, plugin_call) -> tuple:
    return plugin_call("fortios_missing_sections", platform,
                       dict(text=text, required_sections=required_sections, platform=platform))
