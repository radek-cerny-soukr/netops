"""Exercise the plugin with the Helper's actual policy, stream and log services.

The policies, commands and log patterns of the Helper's original modules (release 1.0.23) are pinned in EXPECTED:
SHA-256 of the canonical JSON of a policy (its fields by name, sets sorted), the commands and patterns as text.
"""
import dataclasses
import hashlib
import json
from types import SimpleNamespace

import pytest

from netops_core.api import UnsupportedConfigurationFirmware
from netops_core.disclosure_strict import markers, project
from netops_core.formats import ConfigurationRedactionError
from netops_core.plugins.ft.disclosure import config_fortiadc as adc, config_fortios as fos, sanitize_forti
from netops_helper import configuration, sanitize

EXPECTED = {'fortiadc_policy': '3d9f6ee94d74c1caab5209a4d5e7a8b642b4c7b05bb39afa8c0fb00a8527e66c',
 'fortios_default_policy': 'cd74b2ec95fd18642d7ee1707f0b39988b1a1caf61644897c6f6577251f5c78f',
 'fortios_policy': {'FortiGate-60F/7.6.8/3744': '2ca8080d625ee65f9d46263dbfaa264ac68a4a9717fdbe837caae70e463021d6',
                    'FortiGate-80F/8.0.2/0251': 'cd74b2ec95fd18642d7ee1707f0b39988b1a1caf61644897c6f6577251f5c78f',
                    'FortiGate-80F/8.0.3/0253': 'cd74b2ec95fd18642d7ee1707f0b39988b1a1caf61644897c6f6577251f5c78f'},
 'fortios_read_command': {'all': 'show full-configuration',
                          'router bgp': 'show full-configuration router bgp',
                          'wireless-controller vap': 'show full-configuration wireless-controller vap'},
 'log_patterns': {'_LOG_ADC_HTTP_FIELD': '(?i)(?<![\\w-])(?:http_)?(?:Set-Cookie|Cookie)["\']?[ \\t]*=[ '
                                         '\\t]*(?!(?:none|unknown)(?:[ '
                                         '\\t]|$))(?P<cookie_pairs>[^\\s"\';=]+(?:=(?:"(?:\\\\[^\\r\\n]|[^"\\\\\\r\\n])*"|\'(?:\\\\[^\\r\\n]|[^\'\\\\\\r\\n])*\')|=[^\\s;"\']*)?(?:[ '
                                         '\\t]*;[ '
                                         '\\t]*[\\w.-]+(?:=(?:"(?:\\\\[^\\r\\n]|[^"\\\\\\r\\n])*"|\'(?:\\\\[^\\r\\n]|[^\'\\\\\\r\\n])*\')|=[^\\s;"\']*)?)*)|(?<![\\w-])(?:http_)?(?:Proxy-)?Authorization["\']?[ '
                                         '\\t]*=[ \\t]*(?!(?:none|unknown)(?:[ '
                                         '\\t]|$))(?:(?:Basic|Bearer|Digest|OAuth|Negotiate|NTLM|AWS4-HMAC-SHA256|HOBA|Mutual|SCRAM-SHA-1|SCRAM-SHA-256|Token)[ '
                                         '\\t]+)?(?P<value>(?:(?:"(?:\\\\[^\\r\\n]|[^"\\\\\\r\\n])*"|\'(?:\\\\[^\\r\\n]|[^\'\\\\\\r\\n])*\')|[^\\s"\']+))|(?<![\\w-])(?:http_)?(?:Set-Cookie|Cookie)["\']?[ '
                                         '\\t]*=[ '
                                         '\\t]*(?P<quoted_cookie>(?:"(?:\\\\[^\\r\\n]|[^"\\\\\\r\\n])*"|\'(?:\\\\[^\\r\\n]|[^\'\\\\\\r\\n])*\'))|(?:[?&]|(?<![\\w-])http_qry=["\']?)(?:api_key|signature)=(?P<query_value>[^&#\\s"\'<>]+)',
                  '_LOG_ADC_HTTP_HEADER': '(?im)(?<![\\w-])(?:(?:Set-Cookie|Cookie)["\']?[ \\t]*:[ '
                                          '\\t]*|(?:Proxy-)?Authorization["\']?[ \\t]*:[ '
                                          '\\t]*(?:Basic|Bearer|Digest|OAuth|Negotiate|NTLM|AWS4-HMAC-SHA256|HOBA|Mutual|SCRAM-SHA-1|SCRAM-SHA-256|Token)[ '
                                          '\\t]+)(?P<value>(?:"(?:\\\\[^\\r\\n]|[^"\\\\\\r\\n])*"|\'(?:\\\\[^\\r\\n]|[^\'\\\\\\r\\n])*\')|(?:[^\\r\\n"\']|(?<==)(?:"(?:\\\\[^\\r\\n]|[^"\\\\\\r\\n])*"|\'(?:\\\\[^\\r\\n]|[^\'\\\\\\r\\n])*\'))+?(?=[ '
                                          '\\t]+[\\w-]+:[ \\t]|(?<![;, \\t])[ \\t]+[a-z][\\w-]*=|(?<!=)["\']|[ '
                                          '\\t]*$))|(?<![\\w-])(?:Proxy-)?Authorization["\']?[ \\t]*:[ '
                                          '\\t]*(?P<auth_token>(?:(?:"(?:\\\\[^\\r\\n]|[^"\\\\\\r\\n])*"|\'(?:\\\\[^\\r\\n]|[^\'\\\\\\r\\n])*\')|[^\\s"\']+))',
                  '_LOG_FORTINET_QUOTED_SET': '(?im)>>>[ \\t]+"set"[ '
                                              '\\t]+"(?:password|passwd|passphrase|psksecret|auth-pwd|priv-pwd|key|ppk-secret|secret)"[ '
                                              '\\t]+(?:"ENC"[ '
                                              '\\t]+)?(?P<value>(?:"(?:\\\\[^\\r\\n]|[^"\\\\\\r\\n])*"|\'(?:\\\\[^\\r\\n]|[^\'\\\\\\r\\n])*\'))',
                  '_LOG_FORTINET_SET': '(?im)(?:^|\\bcommand[ \\t]+(?:parse[ \\t]+error[ \\t]+before[ '
                                       '\\t]+[\'"]|[\'"]))[ \\t]*set[ '
                                       '\\t]+(?:password|passwd|passphrase|psksecret|auth-pwd|priv-pwd|key|ppk-secret|secret)[ '
                                       '\\t]+(?:ENC[ '
                                       '\\t]+)?(?P<value>(?:(?:"(?:\\\\[^\\r\\n]|[^"\\\\\\r\\n])*"|\'(?:\\\\[^\\r\\n]|[^\'\\\\\\r\\n])*\')|[^\\s,;"\']+))'}}


def canon(value):
    # As components/netops-core/tests/ft_parity.canon, for the frozen dataclass of a policy.
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return {item.name: canon(getattr(value, item.name)) for item in dataclasses.fields(value)}
    if isinstance(value, (list, tuple)):
        return [canon(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted((canon(item) for item in value), key=lambda item: json.dumps(item, sort_keys=True))
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise TypeError("no canonical form for %s" % type(value).__name__)


def digest(value):
    data = json.dumps(canon(value), sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(data.encode("utf-8")).hexdigest()

FG = ("FortiGate-60F", "7.6.8", "3744")
LOG = SimpleNamespace(LOG_QUOTED=sanitize._LOG_QUOTED, LOG_VALUE=sanitize._LOG_VALUE,
                      LOG_CLI_VALUE=sanitize._LOG_CLI_VALUE, mask_log_values=sanitize._mask_log_values)


@pytest.mark.parametrize("firmware", [FG, ("FortiGate-80F", "8.0.2", "0251"), ("FortiGate-80F", "8.0.3", "0253")])
def test_fortios_policy(firmware):
    policy = fos.policy_for(firmware, configuration=configuration)
    assert digest(policy) == EXPECTED["fortios_policy"]["/".join(firmware)]
    assert fos.policy_for(firmware, backup=True, configuration=configuration) is policy
    assert digest(fos.default_policy(configuration=configuration)) == EXPECTED["fortios_default_policy"]


def test_commands_and_product_boundary():
    for section in ("all", "router bgp", "wireless-controller vap"):
        args = section, section == "all", True
        assert fos.read_command(*args, configuration=configuration) == EXPECTED["fortios_read_command"][section]
    with pytest.raises(UnsupportedConfigurationFirmware):
        fos.policy_for(adc.SUPPORTED, configuration=configuration)
    section = adc.TLS_GET_FAMILY + " " + "x" * 35
    assert adc.read_command(section) == "get " + section
    with pytest.raises(ValueError):
        adc.read_command(section + "x")


@pytest.mark.parametrize("plugin,firmware", [(fos, FG), (adc, adc.SUPPORTED)])
def test_stream_and_strict_subset(plugin, firmware):
    policy = plugin.policy_for(firmware, configuration=configuration)
    if plugin is adc:
        assert digest(policy) == EXPECTED["fortiadc_policy"]
    # Derived from the Fortinet admin blocks in test_config_fortinet_secret_values.
    body = b'config system admin\nedit "example"\nset password ENC synthetic\n'
    for complete in (False, True):
        stream = configuration.StreamRedactor((), "all", policy=policy)
        try:
            stream.feed(body)
            if not complete:
                with pytest.raises(configuration.ConfigurationRedactionError) as error:
                    stream.finish()
                assert error.value.reason == "stream-incomplete"
                continue
            stream.feed(b"next\nend\n")
            content, _, count = stream.finish()
        finally:
            stream.close()
        standard = content.page(0, content.total)[0]
        assert count == 1 and "synthetic" not in standard and "credential#" in standard
        strict = project(policy.platform, "config", standard, {"firmware": list(firmware)})
        assert strict.refused is None and strict.coverage == "allowlist" and not strict.dropped
        for source, output in zip(standard.splitlines(), strict.text.splitlines(), strict=True):
            if output != source:
                assert any(marker in output for marker in markers.value_markers(policy.platform))
                assert "synthetic" not in output


def test_adc_split_and_interrupted_pager():
    output = []
    normalizer = adc.Normalizer(output.append, 100)
    normalizer.feed(b"first--Mo")
    normalizer.feed(b"re-- \r   \rsecond")
    normalizer.finish()
    assert b"".join(output) == b"firstsecond"
    incomplete = adc.Normalizer(output.append, 100)
    incomplete.feed(b"first--Mo")
    with pytest.raises(ValueError, match="inside a pager"):
        incomplete.finish()
    with pytest.raises(ConfigurationRedactionError):
        adc.Normalizer(output.append, 1).feed(b"xx")


def test_host_log_patterns():
    patterns = sanitize_forti.LogPatterns(LOG)
    for name in ("_LOG_ADC_HTTP_FIELD", "_LOG_ADC_HTTP_HEADER", "_LOG_FORTINET_SET", "_LOG_FORTINET_QUOTED_SET"):
        assert getattr(patterns, name).pattern == EXPECTED["log_patterns"][name]
    text = "set password ENC synthetic\r\nstatus: up"
    assert sanitize_forti.redact_operational_credentials(text, sanitize=LOG) == "set password ENC <REDACTED>\nstatus: up"
    assert sanitize_forti.redact_fortios_ipsec_keys("SK_ei: synthetic") == "SK_ei: <REDACTED>"


# Synthetic secrets in the shapes of FortiOS and FortiADC output (configuration lines, ENC values, operational fields);
# "{}" is replaced by a fresh random marker per line.
FORTI_SECRETS = {
    "fortios": ["set psksecret ENC {}", "set password ENC {}", 'set private-key "{}"', "api-token = {}",
                "set auth-pwd {}"],
    "fortiadc": ['set password "{}"', 'set key "{}"', "set secret ENC {}", "api_key: {}", "set passphrase {}"],
}


@pytest.mark.parametrize("platform", sorted(FORTI_SECRETS))
def test_sanitize_forti_withholds_synthetic_fortios_and_fortiadc_secrets(platform):
    """sanitize_forti.redact_operational_credentials with the Helper's sanitize service masks every synthetic secret of
    the platform and keeps the other lines; the Helper's plugin_call of the platform runs that same function."""
    from secrets import token_hex
    from netops_helper import plugin_host

    markers = [token_hex(12) for _ in FORTI_SECRETS[platform]]
    lines = [shape.format(marker) for shape, marker in zip(FORTI_SECRETS[platform], markers)]
    text = "\n".join(["status: up", *lines, "name: port1"]) + "\n"
    masked = sanitize_forti.redact_operational_credentials(text, sanitize=plugin_host.host().sanitize)
    assert [marker for marker in markers if marker in masked] == []
    assert masked.splitlines()[0] == "status: up" and masked.splitlines()[-1] == "name: port1"
    assert masked.count("<REDACTED>") == len(markers)
    assert plugin_host.plugin_call("redact_operational_credentials", platform, {"text": text}) == masked


def test_sanitize_forti_withholds_synthetic_fortios_ipsec_keys():
    from secrets import token_hex
    from netops_helper import plugin_host

    keys = [token_hex(16) for _ in range(3)]
    text = ("SK_ei: {}-{}\nesp=aes key=32 {}\nspi=0a1b2c3d\n".format(*keys))
    masked = sanitize_forti.redact_fortios_ipsec_keys(text)
    assert [key for key in keys if key in masked] == []
    assert "spi=0a1b2c3d" in masked
    assert plugin_host.plugin_call("redact_fortios_ipsec_keys", "fortios", {"text": text}) == masked
