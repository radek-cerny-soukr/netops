"""Fortinet: the steps of the endpoint location that only FortiOS has.

locate.py, locate_wifi.py and engine_locate.py ask for a step or a property by its name at a fixed point; the engine
is handed over, and its names are read at each use. The correlation rules are operations of the Fortinet plugin."""

from __future__ import annotations

from types import SimpleNamespace

from . import plugin_host

PLATFORMS = frozenset({'fortinet'})
# A target with a REST credential and a certificate pin or CA is a wireless controller.
REST_CONTROLLER = True


def _rule(operation, **request):
    return plugin_host.plugin_call('locate.' + operation, 'fortinet', request)


def endpoint_target(target):
    return True


def managed_switch_reader(target):
    """Whether the target reads its managed switches; the rule of the plugin needs no host."""
    return plugin_host.family_layer('fortinet', 'read.locate').managed_switch_reader(target)


def name_reads(auth, name):
    # The proxy also plans reads from an inventory section, before it resolves a target.
    section = SimpleNamespace(ssh_platform='fortinet', device_types=auth.device_types,
                              enabled_queries=auth.enabled_queries,
                              read_inventory={'interfaces': auth.read_inventory.get('interfaces', ())})
    yield from _rule('name_reads', auth=section)


def resolve_name(evidence, leases):
    """The rows, the binding and the reason; None when the rule cannot answer."""
    try:
        return _rule('resolve_name', evidence=evidence, leases=leases)
    except ValueError:
        return None


def verify_lease(evidence, mac):
    return _rule('verify_lease', evidence=evidence, mac=mac)


def connection_reader(engine, auth, connections):
    return plugin_host.capability("exec.FortinetReader", "fortinet")(
        auth, connections, **engine._reader_services(auth))


def firmware(engine, profile, status):
    return engine._planned_ft("locate_firmware", status=status)


def context_read(engine, auth, profile, command, holder):
    """One counted read inside the verified context of the session VDOM; None leaves the read to the common step."""
    if not plugin_host.capability("fortios_vdom.contextual", "fortinet", services=())(holder.get('scope')):
        return None
    rc, output, index, extras = engine._vdom_context_read(auth, profile, holder['scope']['vdom'], (command,),
                                                          extra=holder.get('extra', ()))
    holder.update(index=index, extras=extras)
    return rc, output


def port_vlan(auth, parameters, read):
    return plugin_host.plugin_call("fortiswitch_ports.read_vlan", "fortinet", dict(
        auth=auth, parameters=parameters, read=read))


def read_scope(engine, auth, profile, query, table, status):
    """The scope of one table read: the VDOM it runs in and the reads joined to it."""
    holder = {'scope': None, 'extra': engine._membership_commands(auth, profile, query, table)}
    holder['scope'] = engine._planned_ft("locate_scope", table=table, status=status, inventory=auth.read_inventory)
    return holder


def raw_text(engine, output, command):
    return engine._planned_ft("strip_redrawn_echo", output=output, command=command)


def cleaned_text(engine, profile, query, parameters, cleaned, holder, table):
    return engine._fortiswitch_configuration_output(profile, query, parameters, cleaned, holder, table=table)


def scoped_table(engine, auth, result, holder, profile, table, query, command, cleaned):
    return engine._vdom_scoped_table(auth, result, holder, profile, table, query, command, cleaned)


def refusals():
    return plugin_host.capability("fortios_vdom.VdomRefused", "fortinet", services=())


def refused_table(engine, profile, table, query, refused):
    return engine._vdom_refused_table(profile, table, query, refused)
