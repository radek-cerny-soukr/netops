"""EOS decisions used at separate points in the shared plan."""


def engine_build_document__write_document(p):
    """Defer each decision until the corresponding check in the document."""
    from ..adapter import family_eos_build_document as eos

    def undo_flag(fortinet_prechecks, ruckus_prechecks):
        return p.undo and p.platform in (*eos.UNDO_PRECHECKS, *fortinet_prechecks, *ruckus_prechecks)

    def append_impact(document):
        if p.eos_bgp_state or p.exos_bgp_peer:
            document["prechecks"].append("Explicit impact accepted for the BGP neighbor %s and its routes" % p.key)
        elif p.eos_service_state or p.nxos_service or p.ios_service_state or p.phase2:
            document["prechecks"].append("Explicit service impact accepted for %s" % p.key)
        else:
            return False
        return True

    return undo_flag, append_impact


def engine_operations__build_batch(platform, fortinet_platforms, cisco_one_step):
    from ..adapter import family_eos_operations as eos

    return platform in (*eos.BATCH_ONE_STEP, *fortinet_platforms, *cisco_one_step)
