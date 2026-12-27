"""Junos decisions for plan documents and ordered batches."""


def engine_build_document__write_document(p, own_prechecks):
    """Leave the impact predicates unevaluated until the host requests them."""
    from ..adapter import family_junos_build_document as junos

    def port_table():
        return p.profile.table in ("interface", "vlan-membership") and not junos.membership(p)

    def default_route():
        return junos.default_route(p)

    adapter_prechecks = not (own_prechecks or p.junos_link_change or p.cisco_routing_state or p.cisco_port_change or p.cisco_identity_change)
    return adapter_prechecks, port_table, default_route


def engine_operations__build_batch(platform, fallback):
    from ..adapter import family_junos_operations as junos

    return list(junos.BATCH_PRECHECKS) if platform in junos.PLATFORMS else fallback


def engine_operations__batch_commands(platform, steps, field):
    from ..adapter import family_junos_operations as junos

    if platform in junos.PLATFORMS:
        return junos.batch_commands(steps, field)


def engine_operations__batch_step_restored(platform, result):
    from ..adapter import family_junos_operations as junos

    return result["object_matches"] if platform in junos.PLATFORMS else result["result"] == "match"
