"""The one-shot enrollment (enrollment.verify_oneshot) loads its FortiOS snapshot with fortios.load of the plugin.

Until the compatibility module netops_admin.fortios was removed, verify_oneshot built `fortios.Snapshot(text)`: the
plugin Snapshot with firmware None, vdom None and the requests of the Admin host, constructed inside converting().
`plugin_host.exports("fortios").load(text, None, requests=...)` makes the same constructor call, and the
ConvertingObject of the exports converts a plugin refusal into the Admin error at the call.
"""
from __future__ import annotations

import pytest

from netops_admin import enrollment, errors, plugin_host


def _former_shim(text):
    """The constructor call of the removed Admin shim netops_admin.fortios.Snapshot(text)."""
    with plugin_host.converting():
        return plugin_host.exports("fortios").Snapshot(text, None, requests=plugin_host.host().request, vdom=None)


def _loaded(text):
    """The call verify_oneshot makes."""
    return plugin_host.exports("fortios").load(text, None, requests=plugin_host.host().request)


def _state(snapshot):
    return {name: value for name, value in vars(snapshot).items()
            if isinstance(value, (str, int, bool, type(None), tuple, list, dict, frozenset))}


def test_verify_oneshot_uses_the_load_of_the_plugin():
    import inspect

    fortinet = plugin_host.family_layer("fortios", "adapter.readiness_fortinet")
    assert "_fortinet.verify_oneshot(" in inspect.getsource(enrollment.verify_oneshot)
    source = inspect.getsource(fortinet.verify_oneshot)
    assert "host = current_host(Role.ADMIN)" in source
    assert "snapshot = fortios.load(text, None, requests=host.request)" in source


def test_load_builds_the_snapshot_the_former_shim_built(fortios_snapshot):
    text = fortios_snapshot.decode("utf-8")
    loaded, former = _loaded(text), _former_shim(text)
    assert type(loaded) is type(former) is plugin_host.exports("fortios").Snapshot
    assert (loaded.firmware, loaded.model, loaded.vdom) == (former.firmware, former.model, former.vdom)
    assert loaded.firmware and loaded.vdom is None
    assert _state(loaded) == _state(former)
    assert loaded.requests is former.requests is plugin_host.host().request


@pytest.mark.parametrize("text", [
    "config system global\n    set hostname \"lab\"\nend\n",
    "",
])
def test_load_refuses_with_the_admin_error_the_former_shim_raised(fortios_snapshot, text):
    with pytest.raises(errors.SnapshotRejected) as former:
        _former_shim(text)
    with pytest.raises(errors.SnapshotRejected) as loaded:
        _loaded(text)
    assert type(loaded.value) is type(former.value)
    assert (loaded.value.reasons, loaded.value.category, loaded.value.reason_codes) == (
        former.value.reasons, former.value.category, former.value.reason_codes)
