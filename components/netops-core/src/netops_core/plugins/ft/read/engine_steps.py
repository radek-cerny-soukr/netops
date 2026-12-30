"""Fortinet diagnostic and REST steps. Callers bind services separately for each target."""

from netops_core.host import RestServices


def vpn(auth, tunnel, *, plan, services, read):
    return plan(**services, platform=auth.ssh_platform, tunnel=tunnel, enabled_queries=auth.enabled_queries,
                inventory=auth.read_inventory, device_read=lambda query, parameters: read("fortinet", query, parameters))


def flow_session_text(auth, flow, interface, *, run, diagnostics, record, **services):
    """Only a successful, bounded session capture contributes to derived visibility."""
    return run(dict(flow=flow, interface=interface, auth=auth, diagnostics=diagnostics,
                    **services, record_visibility=lambda text: record("fortinet", "sessions", text)))


def overview_rest_document(services: RestServices, monitor, budget, *, fetch, transport):
    return fetch(dict(monitor=monitor, budget=budget, redact=services.redact), services=transport)


def clients_result(services: RestServices, auth, ssid, ap, mac, ip, name, before_read, *, join):
    """Keep the caller's deadline for both the station/AP pair and the identity join.

    The join also needs to distinguish an unscoped read from one with a budget
    when several APs match a station. The bound reader alone charges each GET.
    """
    return join(dict(auth=auth, ssid=ssid, ap=ap, mac=mac, ip=ip, name=name, before_read=before_read,
                     rest_result=lambda checked, reads, before=None: services.rest_result(reads),
                     sanitize_object=services.sanitize_object))


def operation(prefix, name, request, *, invoke):
    """Select a named operation of one of the engine's read groups."""
    return invoke(prefix + "." + name, request=request)


def _refund(reservation, reached):
    """Report only the stages that did not happen. The role owns both counters."""
    if reservation is not None:
        unsent, unopened = reservation
        if "sent" not in reached:
            unsent()
        if "open" not in reached:
            unopened()


def monitor_get(endpoint, budget_seconds, *, planned, cancellation, reservation, transport, digest, get):
    """A planned GET and its session were charged before audit preflight."""
    reached = []
    try:
        return get(dict(endpoint=endpoint, budget_seconds=budget_seconds, planned=planned,
                        cancelled=cancellation(), digest_text=digest,
                        reached=None if reservation is None else reached.append), services=transport())
    except BaseException:
        _refund(reservation, reached)
        raise


def rest_result(services: RestServices, auth, reads, before_read, *, assemble, audited_get, preflight_error,
                reservation, egress_denied):
    def read(endpoint, **options):
        try:
            return audited_get(endpoint, **options)
        except preflight_error:
            # The GET body never ran, so neither stage can have been reached.
            _refund(reservation(), ())
            raise

    return assemble(dict(auth=auth, reads=reads, before_read=before_read, read=read,
                         now=services.now, sanitize_object=services.sanitize_object, egress_denied=egress_denied))
