"""Cisco masking contracts in a fresh Core process with no active families."""

from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import call, patch


def _probe():
    from netops_core import plugins, registry
    from netops_core.api import Family
    from netops_core.disclosure import classes
    from netops_core.disclosure_strict import markers, projection

    assert markers.marker_line("arista_eos", " example") == " " + markers.EOS_MARKER
    with patch.object(registry, "layer", wraps=registry.layer) as lookup:
        assert markers.REGISTRY.family_markers["forti"][0] == markers.FORTI_UNCLASSIFIED
        assert markers.REGISTRY.families["fortios"] == "forti"
        assert markers.REGISTRY.v1_lines["forti"]
        assert markers.FORTI_EDIT == markers.REGISTRY.family_markers["forti"][-1]
        lookup.assert_called_once_with(Family.FORTINET, "disclosure.marker_rules")
    assert "netops_core.plugins.cs" not in sys.modules
    layer = registry.layer
    name = "disclosure.kmask"
    cs = layer(Family.CISCO, name)
    assert cs.__name__ == "netops_core.plugins.cs." + name
    assert not any(m.startswith(cs.__package__ + ".disclosure_strict") for m in sys.modules)
    (typed,) = cs.class_rules(classes._rule)
    assert typed[:2] == ("password-hash", "cisco-typed")
    assert typed[2].search("password 7 ") and not typed[2].search("password 5 ")
    assert cs.POSITIONAL_TYPE_RULE_NAMES == (typed[1],)

    with patch.object(registry, "layer", wraps=layer) as lookup:
        assert markers.IOS_MARKER == cs.IOS_MARKER
        assert markers.NXOS_MARKER == cs.NXOS_MARKER
        for key in ("MARKERS_1_0_17", "FAMILIES", "_LINE_MARKERS", "_INDENTED", "_V1_LINES"):
            part = getattr(cs, key)
            assert list(getattr(markers, key).items())[:len(part)] == list(part.items())
        assert markers.REGISTRY.family_markers is markers.MARKERS_1_0_17
        assert markers.REGISTRY.families is markers.FAMILIES
        assert markers.marker_line("cisco_xe", "\tline") == " " + cs.IOS_MARKER
        assert markers.marker_line("cisco_nxos", "\tline") == cs.NXOS_MARKER
        assert markers.is_v1_marker_line("cisco_nxos", " " + cs.NXOS_MARKER)
        # EOS and Fortinet were read above. Only the remaining declarations are missing.
        assert lookup.call_args_list == [
            call(Family.CISCO, name),
            call(Family.JUNIPER, "disclosure.marker_rules"),
            call(Family.RUCKUS, "disclosure.marker_rules"),
        ]

    grammars = cs.grammars()
    paths = ("cisco_ios", "cisco_nxos", "log_cisco_ios", "log_cisco_nxos")
    assert grammars == tuple(layer(Family.CISCO, "disclosure.disclosure_strict.grammars." + path).GRAMMAR
                             for path in paths)

    # Stand in for the other families at the registry boundary, keeping the Cisco layer real.
    calls = []

    def pair(compile_rule):
        assert compile_rule is classes._rule
        return (("sample", "first", compile_rule("first")), ("sample", "second", compile_rule("second")))

    def lookup(family, key):
        calls.append((family, key))
        if family is Family.CISCO:
            return layer(family, key)
        if key == name:
            return SimpleNamespace(snmp_rules=pair, protocol_rules=pair)
        if key == "disclosure.class_rules":
            return SimpleNamespace(ipsec_rules=pair, enc_rule=lambda compile_rule: ("sample", "enc", compile_rule("enc")),
                                   xfrm_rule=lambda compile_rule: pair(compile_rule)[0],
                                   snmp_rules=pair, radius_rules=pair, wifi_rules=pair)
        if key == "disclosure.secret_syntax_exos":
            return SimpleNamespace(community_rules=pair, account_rules=pair)
        return SimpleNamespace(GRAMMAR=key, JUNOS=key)

    with patch.object(registry, "layer", lookup), patch.object(cs, "class_rules", wraps=cs.class_rules) as rules:
        ordered, positional = classes._rules()
        assert calls == [
            (Family.JUNIPER, name), (Family.ARISTA, name), (Family.CISCO, name),
            (Family.FORTINET, "disclosure.class_rules"), (Family.EXTREME, "disclosure.secret_syntax_exos"),
            (Family.LINUX, "disclosure.class_rules"), (Family.RUCKUS, "disclosure.class_rules"),
        ]
        rules.assert_called_once_with(classes._rule)
        labels = [row[1] for row in ordered]
        i = labels.index("cisco-typed")
        assert labels[i - 1:i + 2] == ["enc", "cisco-typed", "password-label"]
        assert labels.count(typed[1]) == 1 and ordered[i] == typed
        assert typed[1] in classes._POSITIONAL_TYPE_RULE_NAMES and typed[2] in positional

    calls.clear()
    with (patch.object(registry, "layer", lookup), patch.object(registry, "strict_grammars", return_value=("tail",)),
          patch.object(cs, "grammars", wraps=cs.grammars) as service):
        result = projection.default_grammars()
        service.assert_called_once_with()
        assert calls[0] == (Family.CISCO, name)
        assert [family for family, _ in calls].count(Family.CISCO) == 1
        assert result == (
            *grammars[:2], "disclosure.disclosure_strict.grammars.arista_eos", "disclosure.grammar_exos",
            "disclosure.disclosure_strict.grammars.junos", "disclosure.grammar_ruckus",
            "disclosure.grammar_fabric_engine", *grammars[2:],
            "disclosure.disclosure_strict.grammars.log_arista_eos",
            "disclosure.disclosure_strict.grammars.log_junos", "disclosure.grammar_log_exos", "tail",
        )

    assert "cs" in plugins.PACKAGE_NAMES
    assert not {"PACKAGES", "PLUGINS"}.intersection(vars(plugins)) and not plugins._ROLES
    assert not {"netops_helper", "netops_auditor", "netops_admin"}.intersection(sys.modules)
    other = {m for m in sys.modules if m.startswith("netops_core.plugins.") and m.split(".")[2] != "cs"}
    assert other == {f"netops_core.plugins.{family}{suffix}" for family in ("ar", "ft", "ju", "ru")
                     for suffix in ("", ".disclosure", ".disclosure.marker_rules")}


def test_inactive_masking_layer():
    subprocess.run([sys.executable, "-I", "-S", "-B", __file__], check=True, timeout=120)


if __name__ == "__main__":
    core = Path(__file__).resolve().parents[1]
    sys.path.extend([str(core / "src"), str(core.parents[1] / "src")])
    _probe()
