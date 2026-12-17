"""FortiOS overview operations and exports, loaded on first use."""


def plan(scope):
    from .. import plugin_host

    return plugin_host.plugin_call("overview.plan", "fortinet", {"scope": scope})


def assemble(scope, reads):
    from .. import plugin_host

    return plugin_host.plugin_call("overview.assemble", "fortinet", {"scope": scope, "reads": reads},
                                   services=plugin_host.fortios_overview_services())


def __getattr__(name):
    from .. import plugin_host

    return plugin_host.shim(globals(), "overview", "fortinet")(name)
