"""Override clocks and retention limits at the shared history store and its callers."""


def patch_clock(monkeypatch, clock):
    """Replace the wall clock (`time`) of the configuration module and of the units that took over its use."""
    from netops_core import config_baseline
    from netops_core.disclosure import config_history
    from netops_helper import configuration

    for module in (configuration, config_baseline, config_history):
        monkeypatch.setattr(module, "time", clock)


def patch_utc_now(monkeypatch, function):
    from netops_core import config_baseline
    from netops_helper import configuration

    monkeypatch.setattr(configuration, "utc_now", function)
    monkeypatch.setattr(config_baseline, "utc_now", function)


def patch_history_count(monkeypatch, count):
    from netops_core.disclosure import config_history
    from netops_helper import configuration

    monkeypatch.setattr(configuration, "_HISTORY_COUNT", count)
    monkeypatch.setattr(config_history, "HISTORY_COUNT", count)
