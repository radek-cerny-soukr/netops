"""Describe the optional FortiADC reader without importing it or building a registry."""


def missing_reader(error: ImportError) -> bool:
    """Match both a missing submodule and a failed import from its package."""
    module = (error.name or "").split(".")
    return module[-2:] == ["audit", "fortiadc_audit"] or (
        module[-1] == "audit" and "fortiadc_audit" in str(error)
    )


def missing_collector(platform, has_collector) -> bool:
    return platform == "fortiadc" and not has_collector(platform)
