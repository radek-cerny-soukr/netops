"""Fortinet session steps with per-target reader and catalogue bindings."""

from contextlib import contextmanager
from functools import partial

from netops_core import api
from netops_core.host import SessionServices


def call(invoke, current, unsupported):
    """Attach only the active target's session and preserve the caller's error types."""
    reader = current()
    try:
        return invoke(session=reader.cli if reader is not None else None)
    except api.Unparsed as exc:
        raise ValueError(*exc.args) from exc
    except api.UnsupportedPlatform as exc:
        raise unsupported(*exc.args) from exc


@contextmanager
def operation(auth, finish, *, services_for, bind, start):
    """Keep the caller's context bound through nested audited reads, including failures."""
    from ..identity.scope import IDENTITY_PLATFORMS

    platform = getattr(auth, "ssh_platform", None)
    if platform not in IDENTITY_PLATFORMS and platform != "fortios":
        yield None
        return
    services = services_for(platform)
    with start(platform, auth=auth, current=services.current(), finish=finish, resolve=services.resolve,
               open_session=services.open_session, shell=services.shell) as reader:
        reset = bind(reader)
        try:
            yield reader
        finally:
            reset()


def diagnose_refused(command, output, *, diagnose):
    return command is not None and diagnose(dict(command=command, answer=output))


def context_read(services: SessionServices, holder, found, commands, sequence, *, read):
    return read(holder=holder, vdom_read=services.vdom_read, found=found, commands=commands, sequence=sequence)


@contextmanager
def context_shell(services: SessionServices, platform):
    with services.operation() as reader:
        yield services.shell(reader.session(platform), platform, answer_refusal_raises=False)


def vdom_context_read(services: SessionServices, platform, vdom, commands, sequence, extra, *,
                      standard_verified, require_sequence, admin_refused, read):
    return read(platform=platform, vdom=vdom, commands=commands, shell_session=partial(context_shell, services, platform),
                refused=partial(services.cli_refused, "fortinet"), standard_verified=standard_verified,
                require_sequence=require_sequence, mark_attempt=services.mark_attempt,
                admin_refused=admin_refused(), sequence=sequence, extra=extra)


def global_context_read(services: SessionServices, platform, command, vdom, *, standard_verified, read):
    return read(platform=platform, command=command, vdom=vdom, shell_session=partial(context_shell, services, platform),
                refused=partial(services.cli_refused, "fortinet"), standard_verified=standard_verified,
                mark_attempt=services.mark_attempt)


def sequence_read(services: SessionServices, platform, commands, *, require_sequence, read):
    return read(platform=platform, commands=commands, shell_session=partial(context_shell, services, platform),
                require_sequence=require_sequence)


def verified_sequence(services: SessionServices, platform, commands, *, verify, plain_read):
    from ..identity.scope import IDENTITY_PLATFORMS

    profile = platform if platform in IDENTITY_PLATFORMS else "fortinet"
    return verify(profile, platform=platform, commands=commands, operation=services.operation,
                  check_identity=services.check_identity, scope_of=services.scope_of,
                  vdom_read=partial(services.context_read, sequence=True), plain_read=plain_read)


def probe_recorded(ssh_platform, recipe, *, family):
    # The audit also asks about unrelated platforms. Do not initialize diagnostics for those.
    return ssh_platform == "fortinet" and family().slots.probe_recorded(ssh_platform, recipe)


def interface_samples(services: SessionServices, *, sample, read, transport_cause):
    def closed():
        reader = services.current()
        return reader is not None and getattr(reader.cli, "_closed", False)

    return sample(read=read, clock=services.clock, transport_cause=transport_cause,
                  closed=closed, output_status=services.output_status)


def page_parsers(*, bindings, leases, sensors, crash_log, routes, neighbors):
    from . import dhcp_fortinet, health_parsers, routing_parsers, triage_health

    return {
        dhcp_fortinet.DHCP_BINDINGS_QUERY: bindings,
        dhcp_fortinet.FORTIOS_LEASES_QUERY: leases,
        health_parsers.SENSORS_QUERY: sensors,
        triage_health.CRASH_LOG_QUERY: crash_log,
        **dict.fromkeys(routing_parsers.ROUTE_DATABASE_QUERIES, routes),
        **dict.fromkeys(routing_parsers.BGP_NEIGHBOR_QUERIES, neighbors),
    }
