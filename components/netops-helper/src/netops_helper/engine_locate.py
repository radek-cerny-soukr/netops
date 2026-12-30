"""The endpoint location of the Helper engine.

The names of the engine are read through `_engine` at each use. Only engine.py imports this module."""

from __future__ import annotations

from contextlib import ExitStack
from functools import wraps
from typing import Any

from netops_core import registry
from netops_core.api import Family
from netops_core.read import sources as core_sources

from . import engine as _engine
from . import deferred, plugin_host
from . import normalization


# Identity supplements that supply a host name missing from the version output.
__getattr__ = deferred.attributes(__name__, _HOSTNAME_SUPPLEMENTS=deferred.once(
    lambda: {**plugin_host.family_layer("exos", "read.page_exos")._HOSTNAME_SUPPLEMENTS,
             **plugin_host.ar_page()._HOSTNAME_SUPPLEMENTS}))


def _locate_firmware(profile, status):
    from . import locate
    family = locate.family(profile)
    return family.firmware(_engine, profile, status) if hasattr(family, 'firmware') else None


def _locate_endpoint_run(auths, endpoint, progress=lambda result: None, *, deadline=None):
    with ExitStack() as connections:
        return _locate_endpoint_correlate(auths, endpoint, progress, deadline, connections)


def _locate_endpoint_correlate(auths, endpoint, progress, deadline, connections):
    from . import locate, tables, port_vlan
    budget = locate.Budget()
    if deadline is not None:
        budget.deadline = min(budget.deadline, deadline)
    verified = {}
    identified, firmware = {}, {}
    target_reads = dict.fromkeys((a.alias for a in auths), 0)
    import threading
    endpoints = [(a.host, a.port) for a in auths]
    lanes = {address: threading.RLock() for address in endpoints}
    # Distinct aliases of the same socket must not reserve its connection lane concurrently.
    readers = {a.alias: family.connection_reader(_engine, a, connections) for a in auths
               if hasattr(family := locate.family(a.ssh_platform), 'connection_reader')
               and endpoints.count((a.host, a.port)) == 1}

    def serialized(function):
        @wraps(function)
        def wrapped(auth, *args, **kwargs):
            with lanes[(auth.host, auth.port)]:
                token = _engine._LOCATE_BUDGET.set(budget)
                connection = _engine._FORTINET_READER.set(readers.get(auth.alias))
                try:
                    budget.remaining()
                    return function(auth, *args, **kwargs)
                finally:
                    _engine._FORTINET_READER.reset(connection)
                    _engine._LOCATE_BUDGET.reset(token)
        return wrapped

    def charge_read(auth):
        with budget.lock:
            try:
                core_sources.charge_target_read(target_reads, auth.alias, auth.locate_read_limit, budget.take)
            except core_sources.ReadLimit as exc:
                raise locate.LimitReached(str(exc)) from None

    def device(auth, profile, command, holder=None):
        with budget.lanes:
            charge_read(auth)
            if holder is not None:
                answered = locate.family(profile).context_read(_engine, auth, profile, command, holder)
                if answered is not None:
                    return answered
            return _engine.read_from_device(auth, profile, command)

    def read(auth, table, query, parameters, ip):
        profile = auth.ssh_platform
        family = locate.family(profile)
        if table == 'port_vlan' and hasattr(family, 'port_vlan'):
            return family.port_vlan(auth, parameters, lambda q, t, p: locate_endpoint_read(auth, profile, q, t, p))
        if table == 'port_vlan':
            return port_vlan.read(auth, lambda q, t: locate_endpoint_read(auth, profile, q, t, None))
        if query is None:
            query, parameters, _ = tables.request(profile, table, ip=ip, device_types=auth.device_types)
        if query is None:
            return tables.parse(profile, table, None, '', status='unsupported')
        return locate_endpoint_read(auth, profile, query, table, parameters)

    @serialized
    @_engine._audit_device_call
    def locate_endpoint_read(auth, platform, query, table, parameters):
        profile = platform
        # Both target policy and fixed catalogue rendering apply to every read,
        # including managed-switch serials. Learned data is never a command slot.
        try:
            profile, command, _ = _engine._ssh_read_state(auth, profile, query, parameters)
        except _engine.PolicyScopeError:
            return tables.parse(profile, table, query, '', status='permission_denied')
        family = locate.family(profile)
        try:
            if auth.alias not in verified:
                verified[auth.alias] = (profile, _engine._check_identity(auth, profile, device)[2])
                firmware[auth.alias] = _locate_firmware(*verified[auth.alias])
            holder = family.read_scope(_engine, auth, profile, query, table, verified[auth.alias][1]) \
                if hasattr(family, 'read_scope') else None
            rc, output = device(auth, profile, command, holder)
            if hasattr(family, 'raw_text'):
                output = family.raw_text(_engine, output, command)
            cleaned = _engine._redact_output(output, auth)
            if len(cleaned.encode()) > _engine._SSH_CAPTURE_MAX_BYTES:
                return tables.parse(profile, table, query, '', status='truncated')
            if hasattr(family, 'cleaned_text'):
                cleaned = family.cleaned_text(_engine, profile, query, parameters, cleaned, holder, table)
            state = normalization.output_status(cleaned, rc=rc, profile=profile, command=command)
            if table == 'identity':
                # An identity supplement: its text only yields the host name an LLDP neighbour is compared with.
                return {'status': 'ok' if state == 'ok' and not _engine._cli_refused(profile, cleaned) else state, 'text': cleaned}
            refused = _engine._cli_refused(profile, cleaned)
            if refused and state == 'ok':
                state = 'permission_denied'
            if table in locate.NAME_TABLES:
                result = locate.parse_name_read(profile, table, query, cleaned, state, parameters)
            else:
                result = tables.parse(profile, table, query, cleaned, rc=rc, status=state, command=command, refused=refused)
            if state == 'transport_error':
                result.update(_engine._transport_failure('exit_status', auth))
            if hasattr(family, 'exit_warnings'):
                result['warnings'].extend(family.exit_warnings(_engine, profile, rc, cleaned, command))
            support = firmware[auth.alias]
            if support:
                result['firmware_support'] = support
            if hasattr(family, 'scoped_table'):
                return family.scoped_table(_engine, auth, result, holder, profile, table, query, command, cleaned)
            return result
        except (family.refusals() if hasattr(family, 'refusals') else ()) as exc:
            return family.refused_table(_engine, profile, table, query, exc)
        except locate.LimitReached:
            raise
        except _engine._ProductIdentityError as exc:
            result = tables.parse(profile, table, query, '', status='unparsed')
            result['warnings'].append(exc.reason)
            return result
        except Exception as exc:
            return _engine._transport_result(profile, table, query, exc, auth)

    @serialized
    def identify(auth):
        """Host names of a target this run has already verified: from its identity output, else from the
        catalogue supplement that prints it, when enabled (one more counted, audited read)."""
        if auth.alias not in verified:
            return ()
        if auth.alias in identified:
            return identified[auth.alias]
        profile, status = verified[auth.alias]
        query = _engine._HOSTNAME_SUPPLEMENTS.get(profile)
        try:
            hostname = normalization.parse_identity(profile, status)["hostname"] if profile in normalization.IDENTITY_PROFILES else None
            if hostname is None and query in auth.enabled_queries:
                found = locate_endpoint_read(auth, profile, query, 'identity', None)
                record = dict.fromkeys(normalization.IDENTITY_FIELDS)
                if found['status'] == 'ok':
                    normalization.supplement_identity(record, query, found['text'])
                hostname = record['hostname']
        except normalization.IdentityError:
            # An identity that names no single host identifies no LLDP neighbour.
            hostname = None
        identified[auth.alias] = (hostname,) if hostname else ()
        return identified[auth.alias]

    def rest_read(auth, rest_endpoint):
        # Every REST GET actually sent is charged like an SSH read: per-target limit,
        # shared cap and deadline; its own timeout is capped by what remains.
        charge_read(auth)
        return budget.remaining()

    @serialized
    def stations(auth, mac, ip):
        return _engine._wifi_clients_result(auth, mac=mac, ip=ip, before_read=rest_read)

    def wired(target_endpoint, report, **options):
        return locate.run(auths, target_endpoint, read, budget, report, identify, **options)

    # wireless path: the client reads of the controllers, handed to the common wireless course.
    ruckus = locate.family("ruckus_unleashed").client_reader(_engine, serialized, device, locate.LimitReached)
    c9800_client, c9800_port = registry.layer(Family.CISCO, "read.hwifi").engine_locate___locate_endpoint_correlate(
        _engine, serialized, device, verified, auths, locate_endpoint_read,
        host=plugin_host.host(), LimitReached=locate.LimitReached)

    from . import locate_wifi
    kind, value = locate.selector(endpoint)
    if kind != 'hostname':
        return locate_wifi.run(auths, endpoint, budget, wired, stations, progress, ruckus=ruckus,
                               c9800=c9800_client, c9800_port=c9800_port)

    resolved = locate.resolve_name(auths, value, budget, read, progress)
    identity = resolved['resolution']
    if resolved['missing']:
        return resolved

    def with_resolution(result):
        return core_sources.with_resolution(result, resolved, identity)

    return with_resolution(locate_wifi.run(auths, identity['mac'], budget, wired, stations,
                                          lambda result: progress(with_resolution(result)),
                                          ruckus=ruckus, c9800=c9800_client, c9800_port=c9800_port,
                                          expected_ip=identity['ip']))


def locate_endpoint(targets: list[str], endpoint: str, auth_context: str) -> dict[str, Any]:
    """Credentials travel over a private pipe to a separately bounded worker."""
    from . import endpoint_worker, locate
    locate.selector(endpoint)
    # Decode before spawning: an invalid or incomplete injected scope cannot
    # trigger a worker, and the worker repeats this check before device access.
    endpoint_worker.decode(targets, auth_context)
    return endpoint_worker.call(targets, endpoint, auth_context)
