"""The rules block of the role redaction (the HTTP headers, the log values, the secret labels, the terminal controls) is the
Core's (`netops_core.disclosure.sanitize_rules`) under the names `sanitize.py` has always had.

The 1.0.23 definitions of these names were character for character the Core's (the abstract syntax of each definition was
compared before the role's copy was deleted); the Core's own tests pin their results against the 1.0.23 outputs
(`netops-core/tests/test_disclosure_sanitize_rules.py`). Here: the role holds no copy, and a Fortinet log line goes
through the plugin."""
import ast
import re
from pathlib import Path

import pytest

from netops_core.disclosure import sanitize_rules as rules
from netops_helper import sanitize

NAMES = ['_SECRET_LABELS', '_DOUBLE_QUOTED', '_SINGLE_QUOTED', 'ASSIGNED_QUOTED_SECRET', 'ASSIGNED_BARE_SECRET', '_BEARER_END', 'BEARER_SECRET', 'SECRET_LABEL', 'LABEL_CHUNK', 'LABEL_OVERLAP', 'SNMP_CLI_SECRET', '_BGP_COMMUNITY_WORD', 'BGP_COMMUNITY_LIST', '_bgp_set_community', '_replace_snmp_cli', 'SNMP_STATUS_SECRET', '_LOG_QUOTED', '_LOG_VALUE', '_LOG_CLI_VALUE', '_LOG_TACACS_KEY', '_LOG_COMMAND_END', '_LOG_CREDENTIAL', '_LOG_BAD_COMMUNITY', '_LOG_AUTHFAIL_COMMUNITY', '_LOG_HTTP_AUTHORIZATION', '_LOG_HTTP_QUERY', '_LOG_WEBHOOK_PATHS', '_LOG_HTTP_AUTH_PARAMETER', '_LOG_HTTP_STRUCTURED_AUTH', '_log_value_edit', 'COMMUNITY_VALUE_SECRET', 'SNMP_BAD_COMMUNITY', 'CLI_OPTION_SECRET', 'SHADOW_HASH', '_json_text', '_HTTP_SCHEMES', '_HTTP_NOT_CREDENTIAL', '_HTTP_BLANK', '_HTTP_LABEL_START', 'HTTP_AUTHORIZATION', 'HTTP_COOKIE', '_HTTP_FIELD_END', '_HTTP_LINE_END', '_HTTP_LIST_ITEM', '_HTTP_JSON_STRING', '_HTTP_JSON_VALUE', '_HTTP_TEXT_VALUE', '_HTTP_TOKEN68', '_HTTP_QUOTE_OR_ESCAPE', '_HTTP_VALUE_QUOTE', '_HTTP_SCHEME', '_HTTP_TRAILING_BLANKS', '_HTTP_SET_COOKIE_ATTRIBUTES', 'HTTP_TOKEN_HEADER', 'URL_USERINFO', 'URL_QUERY_SECRET', '_masked', '_http_json_strings', '_http_value', '_http_open_field', '_http_header_edits', '_authorization_value', '_cookie_value', '_replace_headers', '_replace_authorization', '_replace_cookie', '_replace_value', '_replace_snmp_user', '_replace_pve_token', '_mask_http_headers', '_http_credentials', 'PRIVATE_PEM', 'LOG_PRIVATE_PEM', '_replace_credential', '_quoted_marker', '_MARKER', '_MARKERS_ONLY', '_MARKER_FIRST', '_replace_quoted', '_quoted_only', '_next_label', '_assigned', '_assigned_changes', 'ANSI_STRING_LIMIT', 'ANSI_CONTROL', 'C0_CONTROL', 'strip_terminal_controls', '_SNMP_PREFIX', '_CREDENTIAL_MARKER']


@pytest.mark.parametrize("name", NAMES)
def test_the_name_of_the_role_is_the_object_of_the_core(name):
    assert getattr(sanitize, name) is getattr(rules, name)


def test_the_role_defines_none_of_these_names_itself():
    tree = ast.parse(Path(sanitize.__file__).read_text(encoding="utf-8"))
    defined = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            defined.add(node.name)
        elif isinstance(node, ast.Assign):
            defined.update(target.id for target in node.targets if isinstance(target, ast.Name))
    assert defined.isdisjoint(NAMES)


def test_a_fortios_log_line_is_masked_by_the_plugin_and_a_cisco_line_is_not_asked_of_it(monkeypatch):
    from netops_helper import plugin_host

    asked = []
    original = plugin_host.plugin_call
    monkeypatch.setattr(plugin_host, "plugin_call", lambda *args, **keywords: (asked.append(args[0]),
                                                                              original(*args, **keywords))[1])
    line = "command parse error before 'set psksecret Zq9x-LongSecretValue-17'\n"
    masked = sanitize.redact_device_log(line, platform="fortinet")
    assert "Zq9x-LongSecretValue-17" not in masked and "<REDACTED>" in masked
    assert asked[-1] == "sanitize.redact_log"  # (the first call also builds the patterns of the plugin)
    asked.clear()
    sanitize.redact_device_log("Dec 16 sshd[1]: Accepted\n", platform="cisco_ios")
    assert asked == []
    adc = "http_cookie=session=Zq9x-LongSecretValue-17; path=/"
    assert "Zq9x-LongSecretValue-17" not in sanitize.redact_device_log(adc, platform="fortiadc")


def test_a_global_that_a_rule_reads_is_the_same_object_in_the_role_and_in_the_core():
    from release_pins import check_globals
    check_globals(sanitize, rules, NAMES)


def test_the_span_module_of_the_product_gives_the_rules_the_objects_of_the_core():
    assert sanitize._spans._JSON_STRING is rules._spans._JSON_STRING
    assert sanitize._spans.Marked is rules._spans.Marked


def test_patterns():
    from release_pins import check_release
    # The development baseline includes the bearer pattern correction after 1.0.23.
    check_release("test_patterns", {n: getattr(sanitize, n) for n in NAMES if isinstance(getattr(sanitize, n), re.Pattern)})
