"""The stream redactor and the field policy of FortiOS and FortiADC are in the plugin; the role gives them its services."""

import ast
from pathlib import Path

import pytest

from netops_core import registry
from netops_core.api import Family
from netops_helper import configuration, plugin_host

SOURCE = Path(configuration.__file__).resolve()
MOVED = (
    "_FORTIADC_REFUSAL", "_HEADER", "FullConfigPolicy", "_snmp_credential", "_HTTP_TOKEN", "_HTTP_HEADER",
    "_HTTP_AUTH_SCHEME", "_HTTP_CREDENTIAL_HEADERS", "_HEADER_NAME_FIELDS", "_HEADER_VALUE_FIELDS",
    "_credential_header", "_quote_open", "_closing_quote", "credential_headers", "header_value_continues",
    "mask_credential_headers", "_VALUE_RULES", "_PEM_BLOCK", "_HASH_TOKEN", "_HEADER_LINE", "_URL_QUERY",
    "_CLI_LINE_END", "_CLI_WORD", "_cli_secret_positions", "_ENC_VALUE", "_PUBLISHED_MARKER", "_published_userinfo",
    "_SHELL_ARGUMENT", "_public_value", "_masked_value", "_mask_json_secrets", "_quoted_value", "StreamRedactor")
CONFIG = ('config system interface\nedit "port1"\nset alias "wan"\nset unlisted-password "example"\nnext\nend\n'
          'config system auto-script\nedit "one"\nset script "config system interface\nedit port2\nset alias lan\n'
          'next\nend\n"\nnext\nend\n')


def layer():
    return registry.layer(Family.FORTINET, "disclosure.stream_redactor")


def published(text=CONFIG):
    content, _, count = configuration.redact(text, (), "all")
    return content.page(0, content.total)[0], count


@pytest.mark.parametrize("name", MOVED)
def test_the_plugin_has_the_definition(name):
    found = getattr(layer(), name)
    if name in ("FullConfigPolicy", "StreamRedactor", "mask_credential_headers", "_credential_header"):
        assert found.__module__ == layer().__name__


def test_the_role_only_binds_the_names():
    own = {node.name: node for node in ast.parse(SOURCE.read_text(encoding="utf-8")).body
           if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
    assert set(MOVED) & own.keys() == {"StreamRedactor"}
    assert [node.name for node in own["StreamRedactor"].body if isinstance(node, ast.FunctionDef)] == ["__init__"]
    assert issubclass(configuration.StreamRedactor, layer().StreamRedactor)
    for name in set(MOVED) - {"StreamRedactor"}:
        assert getattr(configuration, name, getattr(layer(), name)) is getattr(layer(), name)


def test_the_plugin_imports_no_role():
    tree = ast.parse(Path(layer().__file__).read_text(encoding="utf-8"))
    imported = {node.module or "" for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    imported |= {item.name for node in ast.walk(tree) if isinstance(node, ast.Import) for item in node.names}
    assert "netops_core.formats" in imported
    assert not [name for name in imported if name.startswith(("netops_helper", "netops_admin", "netops_auditor"))]


def test_the_host_offers_the_names_of_the_plugin():
    group = plugin_host.host().configuration
    assert group.StreamRedactor is configuration.StreamRedactor
    assert group.FullConfigPolicy is layer().FullConfigPolicy
    assert group.CLI_LINE_END is layer()._CLI_LINE_END
    assert group.mask_credential_headers is layer().mask_credential_headers


def test_the_budget_of_the_role_reaches_the_stream_and_its_embedded_script(monkeypatch):
    expected = published()
    original, depths = configuration._budget, []

    class Watched(layer().StreamRedactor):
        def _finished(self):
            depths.append(self._embedded_depth)
            return super()._finished()

    charged = []
    monkeypatch.setattr(configuration, "_budget", lambda staged=0: (charged.append(staged), original(staged))[1])
    monkeypatch.setattr(layer(), "StreamRedactor", Watched)
    assert published() == expected
    assert depths == [1] and len(charged) >= 4


def test_the_refusal_of_the_budget_of_the_role_ends_the_capture(monkeypatch):
    def refuse(staged=0):
        raise configuration.ConfigurationBudgetError("configuration memory budget exhausted; output withheld")
    monkeypatch.setattr(configuration, "_budget", refuse)
    with pytest.raises(configuration.ConfigurationBudgetError):
        published()


def test_the_free_memory_of_the_role_is_checked(monkeypatch):
    monkeypatch.setattr(configuration, "_available_memory", lambda: 0)
    with pytest.raises(configuration.ConfigurationRedactionError):
        published()


def test_the_attribute_rule_of_the_role_decides(monkeypatch):
    assert 'set alias wan' in published()[0].replace('"', "")
    monkeypatch.setattr(configuration, "_credential_attribute", lambda field, values: field == "alias")
    text, _ = published()
    assert "wan" not in text and "lan" not in text


def test_a_replaced_redactor_is_the_one_that_reads(monkeypatch):
    seen = []

    class Replaced(configuration.StreamRedactor):
        def feed(self, data):
            seen.append(len(data))
            return super().feed(data)

    monkeypatch.setattr(configuration, "StreamRedactor", Replaced)
    published()
    assert seen


def test_the_default_policy_is_the_one_of_the_host():
    default = plugin_host.plugin_call("config.default_policy", "fortios", {})
    assert configuration.StreamRedactor((), "all").policy is default
