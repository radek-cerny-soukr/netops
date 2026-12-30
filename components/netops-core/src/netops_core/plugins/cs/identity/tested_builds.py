"""Cisco connection identities in release order, also read as data outside the package."""

CONNECTION = {
    "cisco_ios": ((None, "15.9(3)M12"), (None, "15.2(20200924:215240)")),
    "cisco_xe": ((None, "17.18.2"),),
    "cisco_nxos": ((None, "9.3(12)"),),
}

# Keep the original pairs for identities() and expose the common release data shape.
RELEASE_CONNECTION = {
    os: tuple(build if model is None else (model, build) for model, build in entries)
    for os, entries in CONNECTION.items()
}
