"""Bind privilege queries to the write or check account held by Admin."""
from __future__ import annotations

from netops_admin import plugin_host

_ft = plugin_host.family_layer("fortios", "plan.privileges")

OK = _ft.OK
WARNING = _ft.WARNING
UNVERIFIED = _ft.UNVERIFIED
FORTIOS_FIELD = _ft.FORTIOS_FIELD


def _shown(line):
    return _ft._shown(line, configuration=plugin_host.host().configuration)


def _refusal(command, text, entry):
    return plugin_host.family_layer("fortios", "plan.privileges")._refusal(command, text, entry, shown=_shown)


def _read(access, command, check, allowed, areas=False, entry=False):
    text = access.own_query(command, check=check)
    _refusal(command, text, entry)
    return _ft._fields(text, allowed, areas)


def _reader(access, *, check):
    def read(command, allowed, *, areas=False, entry=False):
        return _read(access, command, check, allowed, areas, entry)

    return plugin_host._service(read)


def fortios_write(access, firmware):
    return plugin_host.family_layer("fortios", "plan.privileges").read_fortios_write(
        access.credential.login, firmware, _reader(access, check=False))


def fortios_oneshot_write(access):
    return plugin_host.family_layer("fortios", "plan.privileges").read_fortios_oneshot_write(
        access.credential.login, _reader(access, check=False))


def fortios_check(access):
    return plugin_host.family_layer("fortios", "plan.privileges").read_fortios_check(
        access.check_credential.login, _reader(access, check=True))


def fortiadc_write(access):
    return plugin_host.family_layer("fortiadc", "plan.privileges").read_fortiadc_write(
        access.credential.login, _reader(access, check=False))


def fortiadc_check(access):
    return plugin_host.family_layer("fortiadc", "plan.privileges").read_fortiadc_check(
        access.check_credential.login, _reader(access, check=True))
