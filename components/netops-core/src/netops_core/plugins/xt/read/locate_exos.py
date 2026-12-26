"""The steps of the endpoint location that only Switch Engine (EXOS) has.

The Helper asks for a step by its name at a fixed point and hands over what the step needs of the role: `engine` (its
names are read at each use) or a function."""

from __future__ import annotations

from netops_core import platforms as core_platforms


def firmware(engine, profile, status):
    from netops_core import tested

    try:
        version = engine.normalization.parse_identity(profile, status)['os_version']
    except engine.normalization.IdentityError:
        version = None
    return tested.support(core_platforms.display_name(profile), version, ('33.6.1.14', '33.7.1.6'),
                          function='endpoint location')


def exit_warnings(engine, profile, rc, cleaned, command):
    return ('exit_status_250',) if engine.normalization.exos_exit_250(profile, rc, cleaned, command=command) else ()


def name_reads(auth, name):
    if 'dns_lookup' in auth.enabled_queries and name in auth.read_inventory.get('diagnostic_names', ()):
        yield 'dns', 'dns_lookup', {'name': name}


def lag_ports(auth, detail_capture, physical):
    """The aggregated ports of the switch and whether the listing covers every group."""
    # EXOS shows a LAG in the FDB by its master port number, indistinguishable from a
    # physical port. `show sharing` covers both static and LACP groups; an
    # empty `show lacp` alone cannot establish that a port is not aggregated.
    if 'lag_summary' in auth.enabled_queries:
        lag_rows, lag_complete = detail_capture(auth, 'lag', 'lag_summary')
    else:
        lag_rows, _ = detail_capture(auth, 'aggregate')
        lag_complete = False
    return {physical(r['name']) for r in lag_rows}, lag_complete
