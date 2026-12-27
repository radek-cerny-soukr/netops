"""Junos contributions to the Admin platform lists and stored plan checks."""


def engine__impact_platforms():
    return "junos"


def engine__batch_platforms():
    return "junos"


def engine__batch_rollback():
    return {"junos": "Junos commit confirmed and complete configuration readback"}


def engine_read__read_plan(plan):
    """Run each check only at its position in the shared reader."""
    from ..adapter import family_junos_stored

    def invalid_host_key(binds_host_key, invalid_fingerprint):
        return "host_key_fingerprint" in plan and (
            not (binds_host_key(plan) or family_junos_stored.binds_host_key(plan))
            or invalid_fingerprint())

    def invalid_link_before():
        return "link_before" in plan and not family_junos_stored.valid_link_before(plan)

    return invalid_host_key, invalid_link_before
