"""Lazy session adapters for the role's bound read and snapshot services."""


def _exos_warning_model(services, auth, read):
    from . import page_exos
    return page_exos._exos_warning_model(services, auth, read)


def _exos_log_evidence(services, auth, command, parse):
    from . import page_exos
    return page_exos._exos_log_evidence(services, auth, command, parse)


def _fabric_engine_capture(services, auth, query, command, parameters):
    from . import page_fabric_engine
    return page_fabric_engine._fabric_engine_capture(
        services, auth, query, command, parameters)


def _fabric_engine_ssh_read(services, auth, query, parameters, offset, max_bytes, content_sha256):
    from . import page_fabric_engine
    return page_fabric_engine._fabric_engine_ssh_read(
        services, auth, query, parameters, offset, max_bytes, content_sha256)


def _fabric_engine_table(services, auth, table, query, command, parameters):
    from . import page_fabric_engine
    return page_fabric_engine._fabric_engine_table(
        services, auth, table, query, command, parameters)


def _exos_config_read(services, configuration, auth, section, include_all, snapshot_id, offset, limit, redaction, include_defaults,
                      view, *, persist=False):
    from . import config_read_exos
    return config_read_exos._exos_config_read(
        services, configuration, auth, section, include_all, snapshot_id, offset, limit, redaction,
        include_defaults, view, persist=persist)


def _exos_identity(services, auth, *, include_switch=False):
    from . import config_read_exos
    return config_read_exos._exos_identity(
        services, auth, include_switch=include_switch)


def _exos_dirty(services, auth, hostname):
    from . import config_read_exos
    return config_read_exos._exos_dirty(
        services, auth, hostname)


def _exos_live_diff(services, auth, base, offset, secret_offset):
    from . import config_read_exos
    return config_read_exos._exos_live_diff(
        services, auth, base, offset, secret_offset)


def _exos_capture(services, configuration, auth, section, include_all, snapshot_id, offset, limit, redaction, include_defaults,
                  view, *, persist=False):
    from . import config_read_exos
    return config_read_exos._exos_capture(
        services, configuration, auth, section, include_all, snapshot_id, offset, limit, redaction,
        include_defaults, view, persist=persist)
