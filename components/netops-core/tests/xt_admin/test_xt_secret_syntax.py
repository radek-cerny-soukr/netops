"""Extreme grammars returned through the Admin host keep their layer identity and error conversion."""

import pytest

from netops.bootstrap import provide_admin_configuration
from netops_admin import errors, operation_host, plugin_host
from netops_core import api, registry
from netops_core.host import ConvertingObject


@pytest.fixture(scope="module", autouse=True)
def admin_configuration():
    provide_admin_configuration()


@pytest.mark.parametrize(("platform", "layer", "adapter", "member"), (
    ("exos", "disclosure.secret_syntax_exos", "adapter.exos_save", "exos_syntax"),
    ("fabric_engine", "disclosure.voss", "adapter.fabric_engine_save", "voss"),
))
def test_admin_grammar_is_the_stable_layer(platform, layer, adapter, member):
    grammar = plugin_host.plugin_call("secret_syntax", platform, operation_host.Grammar())
    assert grammar is plugin_host.xt_layer(layer)
    assert grammar is plugin_host.plugin_call("secret_syntax", platform, operation_host.Grammar())
    assert isinstance(grammar, ConvertingObject)
    assert grammar is getattr(plugin_host.xt_layer(adapter), member)
    raw_adapter = registry.layer(api.Family.EXTREME, adapter)
    raw_grammar = registry.layer(api.Family.EXTREME, layer)
    assert getattr(raw_adapter, member) is raw_grammar
    assert raw_grammar is not grammar


@pytest.mark.parametrize(("platform", "member"), (("exos", "mask_values"), ("fabric_engine", "mask_line")))
def test_admin_converts_errors_when_the_grammar_reads_known_values(platform, member):
    failure = api.StateUnreadable(["values unavailable"], reason_codes=["missing_values"])

    class UnavailableValues:
        def __iter__(self):
            raise failure

    grammar = plugin_host.plugin_call("secret_syntax", platform, operation_host.Grammar())
    with pytest.raises(errors.StateUnreadable) as caught:
        getattr(grammar, member)("description edge", UnavailableValues())
    assert caught.value.__cause__ is failure
    assert caught.value.reasons == failure.reasons
    assert caught.value.reason_codes == failure.reason_codes
