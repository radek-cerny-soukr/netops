"""Replace the Fortinet CLI shell for one test.

The engine builds the shell through `engine._FortiosDiagnosticShell` (a factory over the plugin's class), and the
plugin's diagnostics (`fortios_diagnostics` of the engine) build the plugin's class themselves, so a replay shell has
to stand in for both.
"""


def patch_shell(monkeypatch, engine, factory):
    from netops_core.plugins.ft.read import diagnostic_reads

    monkeypatch.setattr(engine, "_FortiosDiagnosticShell", factory)
    monkeypatch.setattr(diagnostic_reads, "_FortiosDiagnosticShell",
                        lambda *args, services=None, **options: factory(*args, **options))


class _Recipes:
    """The plugin's FortiOS recipes as the module of the role was used: module-level names of the plugin, and the
    methods of `Diagnostics` (validate, authorize, run, adc_*) bound to the Helper host."""

    def __getattr__(self, name):
        from inspect import isfunction
        from netops_core.plugins.ft.read import fortios_diagnostics as module
        from netops_helper import plugin_host

        if isfunction(getattr(module.Diagnostics, name, None)):
            host = plugin_host.host()
            return getattr(plugin_host.capability("proxy.family", "fortinet").diagnostics(host), name)
        return getattr(module, name)


recipes = _Recipes()


def patch_recipe(monkeypatch, name, function):
    """Replace one recipe of the plugin (a method of `Diagnostics` or a function of its module) for one test."""
    from inspect import isfunction
    from netops_core.plugins.ft.read import fortios_diagnostics as module

    if isfunction(getattr(module.Diagnostics, name, None)):
        monkeypatch.setattr(module.Diagnostics, name, lambda self, *args, **options: function(*args, **options))
    else:
        monkeypatch.setattr(module, name, function)
