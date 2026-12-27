"""Ruckus connection evidence in release order, also read as plain data by release tooling."""

# ZoneFlex (model, build) pairs with live evidence in release/support-evidence.json.
RUCKUS_ZONEFLEX_CORE_BUILDS = (("7055", "104.0.0.0.1347"),)

CONNECTION = {
    "ruckus_unleashed": ("200.15.6.212 build 27",),
    "ruckus_zoneflex": RUCKUS_ZONEFLEX_CORE_BUILDS,
}
