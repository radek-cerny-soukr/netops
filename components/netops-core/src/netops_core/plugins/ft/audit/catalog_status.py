"""FortiOS catalog selection and availability for Auditor inputs."""

DEFAULT_CATALOG = "fortios"


def unavailable(platform, rules):
    return platform == "fortios" and not rules["fortios"]
