from netops import __version__


def __getattr__(name):
    # Compatibility for Admin (access and schema_runtime). Auditor code uses plugin_host directly.
    platform = {"checks_fortiadc": "fortiadc", "checks_fortios": "fortios", "fortiadc_audit": "fortiadc"}.get(name)
    if platform is None:
        raise AttributeError(name)
    from .plugin_host import capability

    return capability(name, platform)
