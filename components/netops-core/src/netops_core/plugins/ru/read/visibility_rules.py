"""Page evidence for flags stated in words by a ZoneFlex AP."""

from .enrolment_zoneflex import PROFILE


def stated_flags(profile, query):
    if profile != PROFILE:
        return None
    from .query_catalog.catalog_ruckus_zoneflex import STATED_FLAGS

    return STATED_FLAGS.get(query)
