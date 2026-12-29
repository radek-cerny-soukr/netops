"""Cisco configuration and log contracts."""

from contextlib import nullcontext
import importlib
import inspect
import re
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

import pytest

NAMES = """
config_indented__NXOS_MARKER config_indented__NxosStreamRedactor config_indented__NxosStreamRedactor__DIALECT
config_indented__NxosStreamRedactor__MARKER config_indented__NxosStreamRedactor__RULES
config_indented__NxosStreamRedactor__UNIT config_indented__NxosStreamRedactor___banner
config_indented__NxosStreamRedactor___complete config_indented__NxosStreamRedactor___end
config_indented__NxosStreamRedactor___heredoc config_indented__NxosStreamRedactor___last_line
config_indented__NxosStreamRedactor___preamble config_indented___MaskingStreamRedactor__RULES
config_indented___MaskingStreamRedactor____init__ config_indented___NXOS_BANNER config_indented___NXOS_HEADER
config_visibility__NXOS_FRAME config_visibility__SECTION_PLATFORMS config_visibility___snapshot_projection
config_visibility___view config_visibility__capture_section device_logs___other_log_queries
device_logs___unparsed_lines_coverage engine_config____getattr__ engine_config___config_read
engine_config__config_diff engine_config__config_diff__junos_live_diff history_kinds__OTHER_SOURCE_UNMEASURED
history_kinds__source_unmeasured login_pseudonyms___CONFIG_PLATFORMS login_pseudonyms__snapshot_accounts
sanitize__CISCO_ENABLE_ACCOUNT_SECRET sanitize__CISCO_ENABLE_SECRET sanitize__CISCO_MANAGEMENT_SECRET
sanitize__CISCO_TYPE7_SECRET sanitize__CISCO_USER_ACCOUNT_SECRET sanitize__CISCO_USER_SECRET
sanitize__NXOS_SNMP_COMMUNITY_TABLE sanitize___ACCOUNT_REPLACE sanitize___ACCOUNT_SECRETS
sanitize___CISCO_SA_CONTINUATION sanitize___CISCO_SA_HEX sanitize___CISCO_SA_SECRET sanitize___MOVED
sanitize___MOVED_PARTS sanitize___NXOS_SNMP_PAGER_SUFFIX sanitize____getattr__ sanitize___line_account_edits
sanitize___mask_community_rows sanitize___mask_logged_command sanitize___proxy_1_0_8 sanitize___redact_1_0_8
sanitize___redact_current sanitize___replace_enable sanitize___snmp_spans sanitize__redact_cisco_sa_keys
sanitize__redact_cisco_sa_keys__mask sanitize__redact_device_log sanitize__redact_device_log__nxos_audit
""".split()


def dependency(package, part, **attributes):
    """Instrument the actual sibling in the child interpreter."""
    module = importlib.import_module(package.__name__ + "." + part)
    vars(module).update(attributes)
    return module


def isolated():
    from netops_core import plugins, registry
    from netops_core.api import Family

    rules = registry.layer(Family.CISCO, "read.hcfg")
    assert set(name for name in sys.modules if name.startswith("netops_core.plugins.")) == {
        "netops_core.plugins.cs", "netops_core.plugins.cs.read", rules.__name__}
    assert not {"netops_helper", "netops_auditor", "netops_admin"}.intersection(sys.modules)
    assert "PACKAGES" not in vars(plugins) and "PLUGINS" not in vars(plugins)
    assert "cs" in plugins.PACKAGE_NAMES and not plugins._ROLES
    return rules


def streams(rules):
    from netops_core.plugins.cs import read
    from netops_helper import config_indented as decoder, config_visibility as visibility

    adapter = dependency(read, "config_cisco_nxos_adapter", COMMAND="show running-config", bind=Mock())
    decoder.bind_adapter()
    adapter.bind.assert_called_once_with(REDACTION_VERSION=decoder.REDACTION_VERSION)
    assert len(set(NAMES)) == 59
    for name in NAMES:
        assert hasattr(rules, name), name
    assert rules.config_indented___MaskingStreamRedactor____init__ is decoder._MaskingStreamRedactor.__init__
    assert rules.config_indented___MaskingStreamRedactor__RULES is decoder._MaskingStreamRedactor.RULES
    assert decoder.NXOS_MARKER == rules.config_indented__NXOS_MARKER == "<REDACTED>"
    assert visibility.NXOS_FRAME == "!Command: show running-config\n"
    assert decoder.NxosStreamRedactor is rules.config_indented__NxosStreamRedactor

    class Comparison(decoder.NxosStreamRedactor):
        def __init__(self, forbidden, section):
            super().__init__(forbidden, section)
            self.comparison = True

    for consumer in (decoder.NxosStreamRedactor, Comparison):
        stream = consumer((), "all")
        assert isinstance(stream, decoder._MaskingStreamRedactor)
        assert getattr(stream, "comparison", False) == (consumer is Comparison)
        stream.feed(visibility.NXOS_FRAME.encode() + b"banner motd ^Chello^C\nusername demo password 0 sample\n")
        content, hidden, count = stream.finish()
        assert len(hidden) == count == 1
        assert visibility._whole_text(content).endswith("username demo password 0 <REDACTED>\n")
    snapshot = SimpleNamespace(metadata={"comparison_view": True}, text=content, origin="read", firmware=())
    with patch.object(visibility, "_project", return_value=SimpleNamespace(text="header\nbody")) as project:
        assert visibility._snapshot_projection("cisco_nxos", snapshot)[1] == "body"
        project.assert_called_once_with("cisco_nxos", visibility.NXOS_FRAME + visibility._whole_text(content), (), "read")
        assert visibility._snapshot_projection("cisco_xe", snapshot)[1] == "header\nbody"
    auth = SimpleNamespace(alias="demo", redaction_secrets=())
    events = Mock()
    events.project.return_value = SimpleNamespace(text="visible", strict_layer="layer", coverage="full", refused=None)
    events.strict_content.return_value = "strict"
    events.select.return_value = (content, 1)
    events.content_digest.return_value = "digest"
    dependency(read, "config_cisco_projection", select=events.select)
    with (patch.object(visibility, "configuration", events), patch.object(visibility, "_project", events.project),
          patch.object(visibility.disclosure, "mode", return_value=visibility.disclosure.STRICT)):
        visibility.capture_section(auth, "id", "cisco_xe", "vlan 4", content, content, ())
    assert events.method_calls == [
        call._budget(8 * content.total), call.project("cisco_xe", visibility._whole_text(content), (), "read"),
        call.strict_content("visible"), call.select("strict", "cisco_xe", "vlan 4", ()), call.content_digest(content),
        call.put_strict_view(auth, "id", "cisco_xe", "digest", "layer", visibility._whole_text(content),
                             {"strict_layer": "layer", "strict_coverage": "full", "section_matches": 1})]


def catalogues(rules):
    from netops_helper import configuration, device_logs, login_pseudonyms, plugin_host
    from netops_helper.history import kinds

    platforms = ("cisco_ios", "cisco_xe", "cisco_nxos")
    queries = device_logs._other_log_queries()
    assert tuple(queries)[:6] == ("exos", "fabric_engine", *platforms, "arista_eos")
    assert tuple(device_logs._unparsed_lines_coverage())[:4] == tuple(
        (name, "log_history") for name in ("exos", *platforms))
    with patch.object(plugin_host, "capability", return_value={("first", "test"): frozenset()}):
        history = kinds.source_unmeasured()
    assert tuple(history) == (("first", "test"), ("exos", "dhcp_server"),
                              *((p, "dhcp_snooping_binding") for p in platforms))
    assert tuple(login_pseudonyms._CONFIG_PLATFORMS)[:6] == ("fortinet", "exos", *platforms, "arista_eos")
    for profile in platforms:
        assert queries[profile] == (device_logs._LOG_MESSAGES if profile == "cisco_nxos" else
                                    device_logs._LOG_MESSAGES | {"log_warnings"})
        assert history[profile, "dhcp_snooping_binding"] == {"hostname", "expiry"}
        with patch.object(configuration, "saved_snapshot_names", return_value=("target", [])) as saved:
            assert login_pseudonyms.snapshot_accounts("auth", profile) == frozenset()
            saved.assert_called_once_with("auth", profile)
    assert rules.engine_config____getattr__ == platforms


def logs(rules):
    from netops_core.plugins.cs import read
    from netops_helper import sanitize as role

    events = Mock()
    never = re.compile(r"(?!)")
    commands = dependency(read, "sanitize_cisco", bind=Mock(), _IOS_COMMAND_START=re.compile("prefix "),
                          _LOG_CISCO_SNMP_USER_START=never, _LOG_COMMAND_TRAILING_CREDENTIAL=never,
                          _LOG_CISCO_KEY_WRAP=never, _LOG_CISCO_KEY_WRAP_MAC=never, _LOG_CISCO_TRAILING_KEY=never,
                          _LOG_COMMAND_CREDENTIAL=re.compile(r"password (?P<value>\w+)"),
                          _LOG_NXOS_AUDIT=re.compile("audit (?P<body>.*)"), _LOG_NXOS_CREDENTIAL=never)
    mgmt = dependency(read, "sanitize_cisco_mgmt", bind=Mock(), nxos_management_output=events.output,
                      redact_ios_management=events.ios, redact_nxos_snmp_communities=events.snmp)
    role.nxos_management_output("query", "text")
    role.redact_ios_management("query", "text", classic_ios=True)
    role.redact_nxos_snmp_communities("text", community_secrets=set())
    assert events.method_calls == [call.output("query", "text"), call.ios("query", "text", classic_ios=True),
                                   call.snmp("text", community_secrets=set())]
    mgmt.bind.assert_called_once_with(_mask_log_values=role._mask_log_values)
    assert tuple(role._MOVED_PARTS) == (commands, mgmt, role._ruckus)
    assert role._MOVED["_LOG_NXOS_AUDIT"] is commands and role._LOG_NXOS_AUDIT is commands._LOG_NXOS_AUDIT
    commands.bind.assert_called_once_with(_SECRET_TYPE=role._SECRET_TYPE)
    assert rules.sanitize___mask_logged_command("prefix password sample", "cisco_xe") == "prefix password <REDACTED>"
    events.reset_mock()
    with (patch.object(role, "_log_command", return_value=events.first), patch.dict(
            role._LOG_STEPS, cisco_nxos=lambda output, *args: events.after(output))):
        events.first.sub.return_value = "audit prefix password sample"
        events.after.return_value = "done"
        assert role.redact_device_log("command: sample", platform="cisco_nxos") == "done"
    assert events.method_calls[0][0] == "first.sub"
    assert events.method_calls[1:] == [call.after("audit prefix password <REDACTED>")]
    assert role.redact_cisco_sa_keys("Key: sample\n  aabb\nvisible") == "Key: <REDACTED>\nvisible"


def credentials(rules):
    from netops_helper import sanitize as role

    assert role._ACCOUNT_SECRETS == (role.CISCO_USER_ACCOUNT_SECRET, role.CISCO_ENABLE_ACCOUNT_SECRET,
                                     role.AAA_SERVER_KEY, role.EXOS_ACCOUNT_SECRET, role.NXOS_SNMP_COMMUNITY_TABLE)
    assert tuple(role._ACCOUNT_REPLACE) == (role.NXOS_SNMP_COMMUNITY_TABLE, role.CISCO_ENABLE_ACCOUNT_SECRET)
    assert role._line_account_edits("username alice password 0 sample") == [
        (0, 32, "username alice password 0 <REDACTED>")]
    steps = []
    original = rules.sub

    def record(pattern, replace, value):
        steps.append(pattern)
        return original(pattern, replace, value)

    with (patch.object(role, "sub", record), patch.object(rules, "sub", record),
          patch.object(role, "_forti_enc_pattern", return_value=re.compile("(?!)")),
          patch.object(role, "_linux", return_value=SimpleNamespace(_linux_credentials=lambda text: text))):
        role._redact_1_0_8("plain", ())
        index = steps.index(role.SHADOW_HASH)
        assert steps[index:index+8] == [role.SHADOW_HASH, role.CISCO_ENABLE_SECRET, role.CISCO_USER_SECRET,
                                        role.SNMP_CLI_SECRET, role.COMMUNITY_VALUE_SECRET, role.SNMP_STATUS_SECRET,
                                        role.CISCO_TYPE7_SECRET, role.PRESHARED_SECRET]
        steps.clear()
        role._redact_current("plain", ())
        assert steps[5] == role.CISCO_MANAGEMENT_SECRET
        index = steps.index(role.SHADOW_HASH)
        assert steps[index:index+8] == [role.SHADOW_HASH, role.CISCO_ENABLE_SECRET, role.SNMP_CLI_SECRET,
                                        role.COMMUNITY_VALUE_SECRET, role.SNMP_STATUS_SECRET, role.PRESHARED_SECRET,
                                        role.CISCO_TYPE7_SECRET, role.PASSPHRASE_ASSIGNMENT]


def engine_services(rules):
    from netops_core.plugins.cs import read
    from netops_helper import configuration, engine, engine_config as role, plugin_host

    events = Mock()
    host = object()
    auth = SimpleNamespace(alias="demo", redaction_secrets=(), configuration_limits=None)
    platform = "cisco_xe"
    dependency(read, "family_cisco_engine", _ios_config_read=events.read, _ios_family_adapter=events.adapter,
               _startup_live_diff=events.live, _ios_identity=events.identity)
    dependency(read, "family_cisco_config", stored_firmware_fields=events.stored)
    events.adapter.return_value = "adapter"
    events.live.return_value = ("base", "other", True, {})
    events.stored.return_value = {}
    changed = Mock()
    changed.page.return_value = ([], None)
    changed.__len__ = lambda self: 0

    def rule(name, key, default=None):
        return {"STARTUP_COMPARISON": {platform: "IOS XE"}, "CLI_CONFIG_READ": True}.get(key, default)

    with (patch.object(plugin_host, "host", return_value=host), patch.object(configuration, "require"),
          patch.object(configuration, "family_rule", rule), patch.object(configuration, "scope"),
          patch.object(configuration, "capture", return_value=nullcontext()),
          patch.object(configuration, "compare", return_value=("text", changed, True, {})),
          patch.object(configuration, "payload", return_value={}), patch.object(role, "diff_profile"),
          patch.object(configuration, "response_content", return_value="text")):
        role._config_read(auth, platform, "all", persist=True)
        diff = inspect.unwrap(role.config_diff)
        diff(auth, platform, "startup", "running")
        diff(auth, platform, "base", "other")
        rules.engine_config__config_diff__junos_live_diff(_engine=role._services)(auth, "juniper_junos")
    assert events.method_calls == [
        call.read(auth, "all", False, "", 0, 48000, "full", False, (None, 0, None, None), platform,
                  persist=True, _engine=role._services, host=host),
        call.adapter(platform, _engine=role._services), call.live(auth, "adapter", _engine=role._services, host=host),
        call.stored(platform, {}, _engine=role._services), call.identity(auth, "juniper_junos", _engine=role._services)]
    assert role._services.read_from_device is engine.read_from_device


CHECKS = (streams, catalogues, logs, credentials, engine_services)


@pytest.mark.parametrize("check", CHECKS, ids=lambda check: check.__name__)
def test_layer(check):
    subprocess.run([sys.executable, "-B", __file__, check.__name__], check=True, timeout=120)


if __name__ == "__main__":
    selected = next(check for check in CHECKS if check.__name__ == sys.argv[1])
    selected(isolated())
