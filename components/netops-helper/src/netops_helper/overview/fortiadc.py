"""FortiADC overview operations and exports, loaded on first use."""


def plan(scope):
    from .. import plugin_host

    return plugin_host.plugin_call("overview.plan", "fortiadc", {"scope": scope})


def assemble(scope, reads):
    from .. import plugin_host

    return plugin_host.plugin_call("overview.assemble", "fortiadc", {"scope": scope, "reads": reads})


def __getattr__(name):
    from .. import plugin_host

    return plugin_host.shim(globals(), "overview", "fortiadc")(name)
