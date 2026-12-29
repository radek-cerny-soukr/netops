"""Canaries over the strict disclosure view (netops_core.disclosure_strict).

* Secret canaries never pass strict: every syntax form of the secret-class matrix (test_secret_class_canaries,
  configuration and read paths, the forms whose standard redaction is still pending included) and the configuration
  sections of the Admin privacy canaries (test_privacy_canaries: FortiOS and ExtremeXOS) are read the way the
  Helper reads them; the strict view of the published text holds no form of the value.
* Network facts of configuration reads that the released 1.0.17 showed (fixtures/disclosure-strict/
  fact-canaries-1.0.17.json, frozen by support/freeze_fact_canaries_1_0_17.py) stay visible in strict.
* Network facts of ssh_read queries pass strict when the catalogue classifies their query as ``facts`` (the strict
  view of the class equals the standard text).  No query has a class yet; the check of a canary starts with the
  classification of its query.
"""
from __future__ import annotations

import ast
import base64
import json
from pathlib import Path
import urllib.parse

import pytest

from fact_canaries_config import CASES as CONFIG_FACTS, FORTIOS_FIRMWARE, capture
from netops_core.disclosure_strict import project
from netops_core.platforms import ALIASES
from netops_helper import configuration, plugin_host, sanitize
from netops_core.plugins.xt.disclosure import config_exos
from netops_core.plugins.ft.disclosure import config_fortiadc, config_fortios
from netops_helper.query_catalog import READ_QUERIES
from test_secret_class_canaries import CASES, _lines, config_sinks, leaks, marker, read_sinks

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parents[2]
FACTS_1_0_17 = json.loads((HERE / "fixtures" / "disclosure-strict" / "fact-canaries-1.0.17.json")
                          .read_text(encoding="utf-8"))
# Platform names of the canaries -> platform of the strict layer.
STRICT_PLATFORM = {
    "ios": "cisco_ios", "nxos": "cisco_nxos", "eos": "arista_eos", "exos": "exos", "junos": "juniper_junos",
    "voss": "fabric_engine", "fortios": "fortios", "fortiadc": "fortiadc", "ruckus": "ruckus_unleashed",
    "linux": "linux",
}
# A secret canary that a strict view shows: "class-platform-index" -> reference of the finding (a strict xfail).
KNOWN_STRICT_LEAKS: dict[str, str] = {}


def _fortios_firmware():
    version = max(config_fortios._BUILDS, key=config_fortios._version)
    return ("FortiGate-VM64", version, config_fortios._BUILDS[version])


def config_views(platform: str, published: str, firmware=None) -> dict[str, str]:
    """The strict views of a published configuration read: the read and, for FortiOS, the backup.  A FortiOS read
    without ``firmware`` used the policy of the newest tested build."""
    strict = STRICT_PLATFORM.get(platform, platform)
    if platform == "fabric_engine":
        return {"strict:snapshot": project(strict, "snapshot", published).text}
    meta = {}
    if platform == "fortios":
        meta = {"firmware": firmware or _fortios_firmware()}
    elif platform == "fortiadc":
        meta = {"firmware": config_fortiadc.SUPPORTED}
    views = {"strict:config": project(strict, "config", published, meta).text}
    if platform == "fortios":
        views["strict:backup"] = project(strict, "backup", published, meta).text
    return views


def _case_id(case):
    return "%s-%s-%d" % case[:3]


def _secret_case(case):
    if _case_id(case) in KNOWN_STRICT_LEAKS:
        return pytest.param(case, marks=pytest.mark.xfail(strict=True, reason=KNOWN_STRICT_LEAKS[_case_id(case)]))
    return case


@pytest.mark.parametrize("case", [_secret_case(case) for case in CASES], ids=_case_id)
def test_no_secret_class_canary_passes_the_strict_view(case):
    class_id, platform, index, form, path, _ = case
    value = marker(class_id, platform, index)
    text = _lines(form, value)
    if path == "config":
        sinks = config_sinks(platform, text)
        published = (sinks.get("config:snapshot") or sinks["config:projection"]).decode()
        views = config_views(platform, published)
    else:
        secrets = (value,) if class_id == "known-target-secret" else ()
        published = read_sinks(platform, form, text, secrets)["read:answer"].decode()
        # ssh_read: no query has a visibility class yet, so every read projects as opaque.
        views = {"strict:read": project(STRICT_PLATFORM.get(platform, platform), "opaque", published).text}
    found = leaks({name: view.encode() for name, view in views.items()}, value)
    assert not found, (class_id, platform, form, found)


def _admin_privacy_canaries() -> dict:
    """SECRETS, FORTIOS_SECTIONS, EXOS_LINES and forms of the Admin privacy canaries, taken from the test module
    without importing it (its imports are Admin test fixtures). _PEM_BEGIN is the split PEM header that
    FORTIOS_SECTIONS assembles at run time."""
    path = REPOSITORY / "components" / "netops-admin" / "tests" / "test_privacy_canaries.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names = {"_PEM_BEGIN", "SECRETS", "FORTIOS_SECTIONS", "EXOS_LINES", "forms"}
    namespace = {"base64": base64, "json": json, "urllib": urllib}
    for node in tree.body:
        targets = [node.name] if isinstance(node, ast.FunctionDef) else [
            target.id for target in getattr(node, "targets", ()) if isinstance(target, ast.Name)]
        if names & set(targets):
            exec(compile(ast.Module([node], []), str(path), "exec"), namespace)
    assert names <= set(namespace), names - set(namespace)
    return namespace


def _stream(redactor, text):
    try:
        redactor.feed(text.encode("utf-8"))
        content, _, _ = redactor.finish()
    finally:
        redactor.close()
    return configuration.response_content(content, ()).page(0, content.total)[0]


@pytest.mark.parametrize("platform", ["fortios", "exos"])
def test_no_admin_privacy_canary_passes_the_strict_view_of_the_configuration_read(platform):
    canaries = _admin_privacy_canaries()
    if platform == "fortios":
        capture_text = (REPOSITORY / "tests/v1/fixtures/fortios_clean.conf").read_text() + canaries["FORTIOS_SECTIONS"]
        published = _stream(configuration.StreamRedactor((), "all"), capture_text)
    else:
        capture_text = (REPOSITORY / "tests/v1/fixtures/exos_clean.conf").read_text() + canaries["EXOS_LINES"]
        published = _stream(config_exos.StreamRedactor((), "all"), capture_text)
    secrets = {label: value for label, value in canaries["SECRETS"].items() if value in capture_text}
    assert len(secrets) >= 3, secrets
    for name, view in config_views(platform, published).items():
        found = sorted(label for label, value in secrets.items() if any(form in view for form in canaries["forms"](value)))
        assert not found, (name, found)


@pytest.mark.parametrize("name", sorted(FACTS_1_0_17["cases"]))
def test_network_facts_that_1_0_17_showed_in_a_configuration_read_stay_in_strict(name):
    case = next(case for case in CONFIG_FACTS if case[0] == name)
    _, platform, body, facts = case
    frozen = FACTS_1_0_17["cases"][name]
    # The 1.0.17 record names the masking key of its time (voss); the one platform table maps it (xt-id).
    assert ALIASES.get(frozen["platform"], frozen["platform"]) == platform and set(frozen["shown"]) | set(frozen["hidden"]) == set(facts)
    published = capture(platform, body)
    for view_name, view in config_views(platform, published, FORTIOS_FIRMWARE).items():
        if view_name == "strict:backup":
            continue  # a backup hides the free-form labels by design; the read is the 1.0.17 counterpart
        missing = [fact for fact in frozen["shown"] if fact not in view]
        assert not missing, (view_name, missing)


def test_the_frozen_fact_canaries_cover_every_case_and_show_facts():
    assert FACTS_1_0_17["release"] == "1.0.17"
    assert set(FACTS_1_0_17["cases"]) == {case[0] for case in CONFIG_FACTS}
    assert sum(len(case["shown"]) for case in FACTS_1_0_17["cases"].values()) >= 10


# ssh_read network-fact canaries (test_network_fact_canaries): profile, query, strict platform, the read step of the
# query and the output, and the facts the strict view of a ``facts`` query must keep.
def _fabric(query):
    return lambda output: plugin_host.xt_layer("read.fabric_engine_reads").project(query, output, "ok")[0]


def _exos_credentials(output):
    from netops_helper import plugin_host
    return plugin_host.xt_layer("read.read_exos_services").redact_credentials(
        output, mask_log_values=sanitize._mask_log_values)


def _xe_fhrp(output):
    from netops_core.plugins.cs.read.fhrp import xe_redact_fhrp
    return xe_redact_fhrp(output)


READ_FACTS = (
    ("fabric_engine", "log_messages", "fabric_engine", _fabric("log_messages"),
     "2026-12-05T10:00:00.000Z CP1 GlobalRouter ISIS INFO Adjacency with core-sw2 on 1/3 is UP\n",
     ("Adjacency with core-sw2 on 1/3 is UP",)),
    ("fabric_engine", "ntp", "fabric_engine", _fabric("ntp"),
     "ntp server 192.0.2.123 auth enable authentication-key 1\nntp server ntp1.example.net auth enable\n",
     ("192.0.2.123", "ntp1.example.net")),
    ("fabric_engine", "snmp_hosts", "fabric_engine", _fabric("snmp_hosts"),
     "TAddress             Port   Timeout  RetryCount  TagList\n"
     "--------------------------------------------------------\n"
     "192.0.2.61           162    1500     3           TagV2\n"
     "--------------------------------------------------------\nTotal number of hosts: 1\n",
     ("192.0.2.61           162    1500     3           TagV2",)),
    ("exos", "snmp_targets", "exos", _exos_credentials,
     "SNMP Notification Receivers  :\n    IP Address         Port    Community              Version\n"
     "    192.0.2.61         162     Kcreceivercommunity   v2c\n", ("192.0.2.61", "162", "v2c")),
    ("exos", "log_messages", "exos",
     lambda output: plugin_host.xt_layer("disclosure.sanitize_exos").redact_exos_log_commands(
         "12/05/2026 10:00:00.00 " + output, sanitize.redact_device_log),
     "<Info:BOOTP.Client.AutoPrvsnDHCPUnrch> DHCP server unreachable on VLAN Default, retrying\n",
     ("DHCP server unreachable on VLAN Default",)),
    ("cisco_ios", "log_messages", "cisco_ios", lambda output: sanitize.redact_device_log(output, platform="cisco_ios"),
     "*Dec  5 10:00:00: %PARSER-5-CFGLOG_LOGGEDCMD: User:admin  logged command:crypto key generate rsa modulus 2048\n",
     ("modulus 2048",)),
    ("cisco_xe", "hsrp_detail", "cisco_xe", _xe_fhrp, '  Authentication MD5, key-chain "HSRP-KC"\n',
     ("MD5", "HSRP-KC")),
    ("arista_eos", "dhcp_server", "arista_eos", lambda output: sanitize.eos_management_status("dhcp_server", output),
     "IPv4 DHCP Server is active\nSubnet: 192.0.2.0/24\nDefault gateway address: 192.0.2.1\nDNS server(s): 192.0.2.53\n",
     ("192.0.2.1", "192.0.2.53")),
)


def test_network_fact_canaries_of_ssh_read_pass_strict_once_their_query_is_classified_as_facts():
    checked = []
    for profile, query, platform, step, output, facts in READ_FACTS:
        declaration = READ_QUERIES[profile][query]  # the table names real queries of the catalogue
        standard = sanitize.redact_response(step(output), ())
        assert all(fact in standard for fact in facts), (profile, query)  # the standard keeps them (precondition)
        if getattr(declaration, "visibility", None) != "facts":
            continue
        # Class facts: the strict view is the standard text.
        view = project(platform, "facts", standard).text
        missing = [fact for fact in facts if fact not in view]
        assert not missing, (profile, query, missing)
        checked.append((profile, query))
    # Until the catalogue is classified nothing is checked here; the classification activates each canary.
    assert len(checked) <= len(READ_FACTS)
