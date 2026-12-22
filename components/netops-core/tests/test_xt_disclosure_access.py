"""The Switch Engine (EXOS) and Fabric Engine (VOSS) masking of the Extreme plugin, reached through the registry.

Real configurations of the fixtures get synthetic secret values (``XtKanar<NNN>Qz``) in place of every recognized
secret value; the copy is masked through the access path of the roles (``registry.layer(Family.EXTREME,
"disclosure.<module>")``): the EXOS configuration capture (``config_exos``), the Admin line grammar
(``secret_syntax_exos``), the Fabric Engine projection (``config_fabric_engine_adapter``) and the Fabric Engine text
grammar (``voss``). The results must be the bytes computed before the move (EXPECTED, measured on the tree before
the move through the old module paths, nothing mocked) and no synthetic value may pass. The old module paths of the
moved files no longer import.
"""

from __future__ import annotations

import hashlib
import importlib
from pathlib import Path
import re

import pytest

from netops_core import registry
from netops_core.api import Family

COMPONENTS = Path(__file__).resolve().parents[2]
HELPER = "netops-helper/tests/fixtures"
AUDITOR = "netops-auditor/tests/fixtures"
SOURCES = {
    "exos": (HELPER + "/real/exos/switch-config-20261118/documented-stack-prompt.out",
             HELPER + "/real/exos/switch-config-20261118/vm-dirty.out",
             HELPER + "/real/exos/switch-config-20261118/vm-factory-default-switch.out",
             AUDITOR + "/exos-switch-engine/5320-48T-8XE__show-configuration.conf",
             AUDITOR + "/exos-switch-engine/4220-12P-4X__show-configuration.conf",
             AUDITOR + "/rules/exos.snmp.v1v2c-community/positive.conf",
             AUDITOR + "/rules/exos.snmp.v3-auth-priv/positive.conf"),
    "fabric_engine": (AUDITOR + "/fabric-engine/running-verbose.conf",
                      AUDITOR + "/fabric-engine/running-verbose-5320-fe9330.conf",
                      AUDITOR + "/fabric-engine/running-verbose-4220-fe9330.conf",
                      AUDITOR + "/rules/fabric-engine.snmp.v1v2c-community/positive.conf",
                      AUDITOR + "/rules/fabric-engine.snmp.v3-auth-priv/positive.conf",
                      "netops-core/tests/fixtures/disclosure-strict/fabric_engine/secrets-derived.txt"),
}
# Secret value forms (the value group `v` is replaced in place), as the V3 comparison tool inserts them; two Fabric
# Engine forms are narrowed so that a value lands only in a secret position (`key` of radius/tacacs before `used-by`,
# the password of `username U level L password v`).
SECRET_FORMS = {
    "exos": (
        r'^(?:create account (?:admin|user) \S+\s+(?:encrypted\s+)?|configure account \S+ encrypted\s+)"?(?P<v>[^"\s]+)"?',
        r'^configure snmpv3 add community (?:hex )?\S+ name "?(?P<v>[^"\s]+)"?',
        r'^configure snmpv3 add user (?:hex )?\S+ authentication (?:encrypted )?\S+ "?(?P<v>[^"\s]+)"?',
        r'^configure snmpv3 add user .* privacy (?:encrypted )?\S+ "?(?P<v>[^"\s]+)"?',
        r'^configure (?:radius|tacacs) .*shared-secret (?:encrypted )?"?(?P<v>[^"\s]+)"?',
        r'^configure ospf .*authentication (?:encrypted )?(?:simple-password|md5 \d+) "?(?P<v>[^"\s]+)"?',
    ),
    "fabric_engine": (
        r'^snmp-server community "?(?P<v>[^"\s]+)"?',
        r'^snmp-server user \S+ .*(?:md5|sha\S*) "?(?P<v>[^"\s]+)"?',
        r'^snmp-server user \S+ .*(?:aes|des|3des)\S* "?(?P<v>[^"\s]+)"?$',
        r'^(?:radius|tacacs) server host .*? key "?(?P<v>[^"\s]+)"?',
        r'^\s*isis hello-auth type \S+ key "?(?P<v>[^"\s]+)"?',
        r'^\s*ip ospf message-digest-key \d+ md5 "?(?P<v>[^"\s]+)"?',
        r'^username \S+ (?:level \S+ )?(?:password|secret|\S+) "?(?P<v>[^"\s]+)"?',
    ),
}
# SNMPv3 of Fabric Engine: the rule fixture carries no SNMPv3 key, and the real running configurations carry no
# SNMP row at all. `snmp-server host A v3 authNoPriv U` names a user, not a secret (the plugin's dialect rules mask
# only the v1/v2c community of that row). The keys of the user are set by `snmp-server user U sha K aes K`: that is
# the syntax of the plugin's dialect rules (voss.py), the Admin SNMPv3 profile plans `snmp-server user U sha aes`, and
# a real Fabric Engine VM reports the user as HMAC_SHA, AES PRIVACY (Admin fixture fabric_engine_profiles). That row
# is added for the same user before `end` of the rule fixture, with placeholder keys that the forms above replace.
SNMPV3_SOURCE = AUDITOR + "/rules/fabric-engine.snmp.v3-auth-priv/positive.conf"
SNMPV3_USER = "snmp-server user example-user sha placeholder-auth-key aes placeholder-priv-key"
CANARY = "XtKanar%03dQz"
CANARY_RE = re.compile(r"XtKanar\d{3,}Qz")
ADMIN_MASK = "<redacted-secret>"
# The module paths of the files that moved into the plugin (manifest module_from of 1025-p-xt-d1 and -d2), by package.
MOVED = tuple(package + "." + name for package, names in (
    ("netops_core.disclosure_strict", ("grammars.exos", "tables.exos", "grammars.log_exos", "grammars.fabric_engine",
                                       "tables.fabric_engine")),
    ("netops_helper", ("config_exos", "config_exos_adapter", "config_fabric_engine_adapter", "secret_syntax.exos",
                       "secret_syntax.voss", "sanitize_exos"))) for name in names)


def inject(os_id, text, counter):
    """The text with every recognized secret value replaced by a synthetic one, and the synthetic values."""
    found, lines = [], text.split("\n")
    for index, line in enumerate(lines):
        for pattern in SECRET_FORMS[os_id]:
            match = re.search(pattern, line)
            if match and match.group("v") and not CANARY_RE.fullmatch(match.group("v")):
                counter[0] += 1
                value = CANARY % counter[0]
                line = line[:match.start("v")] + value + line[match.end("v"):]
                found.append(value)
        lines[index] = line
    return "\n".join(lines), found


def digest(text):
    data = text.encode("utf-8") if isinstance(text, str) else text
    return "%d:%s" % (len(data), hashlib.sha256(data).hexdigest()[:24])


def observe(load):
    """{source: {channel: result}} of the masking channels, `load(name)` giving the module of "disclosure.<name>"."""
    counter, result = [0], {}
    for os_id, sources in SOURCES.items():
        for relative in sources:
            source = (COMPONENTS / relative).read_text(encoding="utf-8")
            if relative == SNMPV3_SOURCE:
                assert source.endswith("\nend\n")
                source = source[:-len("end\n")] + SNMPV3_USER + "\nend\n"
            text, found = inject(os_id, source, counter)
            channels = {"synthetic": len(found)}
            if os_id == "exos":
                redactor = load("config_exos").StreamRedactor((), "all")
                try:
                    redactor.feed(text.encode("utf-8"))
                    content, hidden, count = redactor.finish()
                except ValueError as error:
                    channels["capture"] = {"refused": type(error).__name__, "text": str(error)}
                    published = str(error)
                else:
                    published = b"".join(content.chunks).decode("ascii")
                    channels["capture"] = {"text": digest(published), "count": count, "hidden": len(hidden)}
                masker = load("secret_syntax_exos").Masker(ADMIN_MASK)
                public = "\n".join(masker.line(line) for line in text.split("\n"))
                channels["admin"] = {"text": digest(public), "count": masker.count}
            else:
                projected, coverage = load("config_fabric_engine_adapter").project(text, "snapshot",
                                                                                     transport_complete=True)
                channels["capture"] = {"text": digest(projected), "coverage": coverage}
                published = projected
                public = load("voss").mask_text(text)
                channels["admin"] = {"text": digest(public)}
            channels["leaked"] = sorted(set(CANARY_RE.findall(published + "\n" + public)))
            result[relative] = channels
    return result


def layer(name):
    return registry.layer(Family.EXTREME, "disclosure." + name)


# Measured before the move (tree of 1025-p-xt-d1/-d2 BASE) through the old module paths:
# the Helper modules config_exos, the EXOS and VOSS dialect rules and config_fabric_engine_adapter. The SNMPv3 entry
# (with SNMPV3_USER) was measured the same way on the tree before the move with the xt-banner point.
EXPECTED = {
    'netops-auditor/tests/fixtures/exos-switch-engine/4220-12P-4X__show-configuration.conf': {
        'admin': {'count': 5, 'text': '4568:5898dc294f539f50aa1d37cc'},
        'capture': {'count': 5, 'hidden': 0, 'text': '4533:418030f3c30dc6f106b76353'},
        'leaked': [],
        'synthetic': 5,
    },
    'netops-auditor/tests/fixtures/exos-switch-engine/5320-48T-8XE__show-configuration.conf': {
        'admin': {'count': 4, 'text': '7274:129768954517032a05445f4d'},
        'capture': {'count': 4, 'hidden': 0, 'text': '7246:e3f051fab96bf381e02f5ea6'},
        'leaked': [],
        'synthetic': 4,
    },
    'netops-auditor/tests/fixtures/fabric-engine/running-verbose-4220-fe9330.conf': {
        'admin': {'text': '615:efa07c583556333982a8fd53'},
        'capture': {'coverage': {'complete': True, 'framing_issues': [], 'masked_lines': 0, 'origin': 'running', 'parsed_records': 8, 'redaction_version': 2, 'scope': 'full', 'unparsed_lines': 0}, 'text': '1821:fd027fb0550829116c91c920'},
        'leaked': [],
        'synthetic': 0,
    },
    'netops-auditor/tests/fixtures/fabric-engine/running-verbose-5320-fe9330.conf': {
        'admin': {'text': '697:5dc8bccab34fd6f7b89ed6fd'},
        'capture': {'coverage': {'complete': True, 'framing_issues': [], 'masked_lines': 0, 'origin': 'running', 'parsed_records': 13, 'redaction_version': 2, 'scope': 'full', 'unparsed_lines': 0}, 'text': '1958:6620d10dd7bf46c65eb18132'},
        'leaked': [],
        'synthetic': 0,
    },
    'netops-auditor/tests/fixtures/fabric-engine/running-verbose.conf': {
        'admin': {'text': '627:d4e93a1e1ddb8c4827aeea85'},
        'capture': {'coverage': {'complete': True, 'framing_issues': [], 'masked_lines': 0, 'origin': 'running', 'parsed_records': 11, 'redaction_version': 2, 'scope': 'full', 'unparsed_lines': 0}, 'text': '1730:c6f2fd94180d5a9088d0e4c6'},
        'leaked': [],
        'synthetic': 0,
    },
    'netops-auditor/tests/fixtures/rules/exos.snmp.v1v2c-community/positive.conf': {
        'admin': {'count': 3, 'text': '207:427d3e49db724242987e024e'},
        'capture': {'count': 3, 'hidden': 0, 'text': '186:3ba531101245262f0369fc2f'},
        'leaked': [],
        'synthetic': 1,
    },
    'netops-auditor/tests/fixtures/rules/exos.snmp.v3-auth-priv/positive.conf': {
        'admin': {'count': 1, 'text': '297:b6c434efd59973a7383790c0'},
        'capture': {'count': 1, 'hidden': 0, 'text': '290:5c9b8eec6fb0f19704ab0e6f'},
        'leaked': [],
        'synthetic': 1,
    },
    'netops-auditor/tests/fixtures/rules/fabric-engine.snmp.v1v2c-community/positive.conf': {
        'admin': {'text': '53:234d136199d7e032bb37c1ac'},
        'capture': {'coverage': {'complete': True, 'framing_issues': [], 'masked_lines': 1, 'origin': 'running', 'parsed_records': 1, 'redaction_version': 2, 'scope': 'full', 'unparsed_lines': 0}, 'text': '111:07a75a9229341a174dd7ca33'},
        'leaked': [],
        'synthetic': 1,
    },
    'netops-auditor/tests/fixtures/rules/fabric-engine.snmp.v3-auth-priv/positive.conf': {
        'admin': {'text': '134:c84089658934100fcecd6661'},
        'capture': {'coverage': {'complete': True, 'framing_issues': [], 'masked_lines': 1, 'origin': 'running', 'parsed_records': 2, 'redaction_version': 2, 'scope': 'full', 'unparsed_lines': 0}, 'text': '291:1e37995c9fb24a15bfea06c1'},
        'leaked': [],
        'synthetic': 2,
    },
    'netops-core/tests/fixtures/disclosure-strict/fabric_engine/secrets-derived.txt': {
        'admin': {'text': '1048:0b8926b7b44de948865bccee'},
        'capture': {'coverage': {'complete': True, 'framing_issues': [], 'masked_lines': 8, 'origin': 'running', 'parsed_records': 29, 'redaction_version': 2, 'scope': 'full', 'unparsed_lines': 2}, 'text': '4448:35e6c5ef1676cc99cb3c8ab2'},
        'leaked': [],
        'synthetic': 4,
    },
    'netops-helper/tests/fixtures/real/exos/switch-config-20261118/documented-stack-prompt.out': {
        'admin': {'count': 0, 'text': '17:93ae1a912291641150b94866'},
        'capture': {'refused': 'ConfigurationRedactionError', 'text': 'redaction could not be verified; output withheld'},
        'leaked': [],
        'synthetic': 0,
    },
    'netops-helper/tests/fixtures/real/exos/switch-config-20261118/vm-dirty.out': {
        'admin': {'count': 0, 'text': '146:89b031407d6fdfb7051d1ba0'},
        'capture': {'refused': 'ConfigurationRedactionError', 'text': 'redaction could not be verified; output withheld'},
        'leaked': [],
        'synthetic': 0,
    },
    'netops-helper/tests/fixtures/real/exos/switch-config-20261118/vm-factory-default-switch.out': {
        'admin': {'count': 0, 'text': '231:76dbe8d097b28f88f7842ba7'},
        'capture': {'refused': 'ConfigurationRedactionError', 'text': 'redaction could not be verified; output withheld'},
        'leaked': [],
        'synthetic': 0,
    },
}


def test_the_masking_reached_through_the_registry_is_the_masking_before_the_move():
    assert observe(layer) == EXPECTED


def test_no_synthetic_secret_passes_and_every_source_carries_one():
    observed = observe(layer)
    assert all(channels["leaked"] == [] for channels in observed.values())
    assert sum(channels["synthetic"] for channels in observed.values()) >= 10
    assert {relative for relative, channels in observed.items() if channels["synthetic"]} >= {
        AUDITOR + "/rules/exos.snmp.v1v2c-community/positive.conf",
        AUDITOR + "/rules/exos.snmp.v3-auth-priv/positive.conf",
        AUDITOR + "/rules/fabric-engine.snmp.v1v2c-community/positive.conf", SNMPV3_SOURCE,
        "netops-core/tests/fixtures/disclosure-strict/fabric_engine/secrets-derived.txt"}
    assert observed[SNMPV3_SOURCE]["synthetic"] == 2


@pytest.mark.parametrize("name", MOVED)
def test_the_old_module_paths_are_gone(name):
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module(name)


def test_fabric_engine_masking_table_is_keyed_fabric_engine_and_masks_a_runtime_secret():
    """xt-id (c): the Fabric Engine masking table carries the canonical key fabric_engine (formerly voss, the display
    name stays); a synthetic secret composed at run time in every Fabric Engine secret form of the table does not reach
    the output of the Extreme masker reached through the registry (module name voss unchanged, N-i)."""
    import secrets

    from netops_core.disclosure import classes
    from netops_core.secret_classes import CLASSES

    assert "fabric_engine" in classes.PLATFORMS and "voss" not in classes.PLATFORMS
    assert classes.PLATFORM_NAMES["fabric_engine"] == "Extreme Fabric Engine (VOSS)"
    assert not [syntax for item in CLASSES for syntax in item.syntax if syntax.platform == "voss"]
    forms = [syntax.form for item in CLASSES for syntax in item.syntax
             if syntax.platform == "fabric_engine" and "{secret}" in syntax.form and item.id != "known-target-secret"]
    assert len(forms) >= 5
    value = "Kq" + secrets.token_hex(8) + "Zw"
    masker = layer("voss")
    for form in forms:
        masked = masker.mask_text(form.replace(" / ", "\n").replace("{secret}", value) + "\n")
        assert value not in masked, form
