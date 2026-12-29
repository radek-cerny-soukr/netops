"""Cisco masking, strict grammars and identity services through the registry."""

from importlib import import_module
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch


SYNTAX = "disclosure.secret_syntax_cisco"
STRICT = "disclosure.disclosure_strict."
GRAMMARS = STRICT + "grammars."
NAMES = {
    SYNTAX: ("Masker", "REDACTED", "__getattr__", "_dialect_rules", "_rules", "command_spans",
             "mask_command", "mask_text"),
    "identity.c9800": ("CLIENT_SUMMARY", "CONTROLLER_IMAGE", "DOCUMENTED_RELEASES", "MAC", "PAGER",
                       "client_summary", "colon_mac"),
    "identity.cisco_identity": ("is_ios_xe", "release"),
    "identity.nxos_config": ("IDENTITY_MAX_BYTES", "firmware_record", "line_count", "version_identity"),
    STRICT + "tables.cisco_ios": ("TABLES",),
    GRAMMARS + "cisco_ios": ("CiscoIosGrammar", "GRAMMAR", "TABLES", "interface_line"),
    GRAMMARS + "cisco_nxos": ("GRAMMAR", "NxosGrammar", "PATTERNS", "TABLES"),
    GRAMMARS + "log_cisco_ios": ("BODIES", "GRAMMAR", "HEADER", "PLATFORMS"),
    GRAMMARS + "log_cisco_nxos": ("GRAMMAR",),
}


def _syntax(module):
    from netops_core import disclosure
    from netops_core.disclosure import secret_syntax_indented as shared

    assert shared.DIALECTS == ("ios", "nxos", "eos")
    assert module._dialect_rules is shared._dialect_rules is disclosure._dialect_rules
    assert not hasattr(shared, "mask_text")
    for name in vars(shared):
        if not name.startswith("__"):
            assert getattr(module, name) is getattr(shared, name), name

    # Supply the two dialect extensions without loading another plugin.
    def rules(compile_rule, storage_type, value):
        assert (compile_rule, storage_type, value) == (shared._r, shared._T, shared._V)
        return tuple((label, compile_rule(r"^never " + value), "token") for label in ("macsec-key", "isis-key"))

    for target in (module, shared):
        shared._rules.cache_clear()
        with patch.object(target, "_dialect_rules", rules):
            assert module._dialect_rules is shared._dialect_rules is rules
            assert module.__getattr__("_RULES") is shared._rules() is module._RULES
            labels = [row[0] for row in module._rules()]
            for before, label, after in (("config-key", "macsec-key", "key"),
                                         ("key-octet-string", "isis-key", "ikev2-psk")):
                index = labels.index(label)
                assert labels[index - 1:index + 2] == [before, label, after]
            for dialect in shared.DIALECTS:
                line = "enable secret sample"
                assert module.command_spans(line, dialect) == [(14, len(line))]
                assert module.mask_command(line, dialect) == ("enable secret " + module.REDACTED, 1)
            assert module.mask_text("sample", ("sample",), marker="*") == ("*", 1)
        assert module._dialect_rules is shared._dialect_rules is disclosure._dialect_rules
    with patch.object(module, "_rules", lambda: ()):
        assert shared._rules() == ()
    assert module._rules is shared._rules
    shared._rules.cache_clear()


def _services(modules):
    controller = modules["identity.c9800"]
    assert controller.colon_mac("0000.5E00.530A") == "00:00:5e:00:53:0a"
    assert controller.client_summary("Number of Clients: 0") == (0, [], True)
    ios = modules["identity.cisco_identity"]
    banner = "Cisco IOS XE Software, Version 17.9.2"
    assert ios.is_ios_xe(banner) and ios.release(banner, xe=True) == "17.9.2"
    nxos = modules["identity.nxos_config"]
    header = "Cisco Nexus Operating System (NX-OS) Software\nNXOS: version 9.3(12)"
    assert nxos.line_count(" 42\n") == 42
    assert nxos.version_identity(header, require_model=False) == (None, "9.3(12)")
    assert nxos.firmware_record(nxos.version_identity(header + "\ncisco Nexus 9000 Chassis"))

    ios = modules[GRAMMARS + "cisco_ios"]
    assert ios.interface_line(" shutdown")
    assert ios._GENERATED is modules[STRICT + "tables.cisco_ios"].TABLES
    for name, line in (("cisco_ios", "end"), ("cisco_nxos", "!Command: show running-config")):
        grammar = modules[GRAMMARS + name].GRAMMAR
        assert grammar.decide([line], "config", {})[0].action == "keep"
        log = modules[GRAMMARS + "log_" + name].GRAMMAR
        assert log.decide(["unknown"], "log", {})[0].action == "hide"


def _probe(order):
    from netops_core import plugins, registry
    from netops_core.api import Family

    modules = {}
    for layer, names in NAMES.items():
        path = "netops_core.plugins.cs." + layer
        if order == "registry":
            module = registry.layer(Family.CISCO, layer)
            assert module is import_module(path)
        else:
            module = import_module(path)
            assert module is registry.layer(Family.CISCO, layer)
        assert module.__name__ == path
        for name in names:
            assert hasattr(module, name), (layer, name)
        modules[layer] = module
    _syntax(modules[SYNTAX])
    _services(modules)
    assert plugins.PACKAGE_NAMES.count("cs") == 1
    assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins) and not plugins._ROLES
    assert not {"netops_helper", "netops_auditor", "netops_admin"}.intersection(sys.modules)
    assert {name.split(".")[2] for name in sys.modules if name.startswith("netops_core.plugins.")} == {"cs"}


def test_registry_layer_first():
    subprocess.run([sys.executable, "-I", "-S", "-B", __file__, "registry"], check=True, timeout=120)


def test_plugin_path_first():
    subprocess.run([sys.executable, "-I", "-S", "-B", __file__, "plugin"], check=True, timeout=120)


if __name__ == "__main__":
    core = Path(__file__).resolve().parents[1]
    sys.path.extend([str(core / "src"), str(core.parents[1] / "src")])
    _probe(sys.argv[1])
