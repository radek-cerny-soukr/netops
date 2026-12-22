"""Device logs: the common secret forms and Unicode format characters (finding F-07 of the 1.0.21 audit).

A device log bypasses the product response redaction (device_logs.strip_log_output), so the Helper applies the same
rules (netops.redaction.COMMON_SECRET_FORMS) with its own mask: `secret <value>`, the SNMP community in CLI syntax and
tokens of a known shape. Every other character of a log line stays (§83: addresses, users, ports, events). Unicode
format characters (bidi controls, zero-width characters) are removed with the terminal controls. Values are synthetic.
"""

import pytest

from netops_helper import sanitize
from test_device_log_preservation import _read

# Synthetic probes are split so secret scanners do not flag them.
_GHP_PREFIX = "".join(('ghp', '_'))

TOKEN = _GHP_PREFIX + "FIXTURE0003abcdefghijklmnopqrstuvwxyz"
LINUX = {"parameters": {"service": "ssh.service"}, "inventory": {"services": ("ssh.service",)}}
JOURNAL = "journalctl --no-pager -u ssh.service --since -1h"


@pytest.mark.parametrize("platform", ["linux", "cisco_ios", "exos", "fortinet", "juniper_junos", "arista_eos"])
def test_common_secret_forms_are_masked_in_every_log(platform):
    row = ("Dec 11 15:00:01 host app[7]: password=FixturePass01 secret FixtureSecret0002 token: " + TOKEN
           + " from 192.0.2.9 port 22\n"
           "Dec 11 15:00:02 host app[7]: snmp-server community FixtureCommunity0005 RO\n"
           "Dec 11 15:00:03 host app[7]: shared secret mismatch from 192.0.2.5 user operator\n"
           "Dec 11 15:00:04 host app[7]: set community 65000:100 additive bidi:\u202e\u2066x\u2069\n")
    expected = (f"Dec 11 15:00:01 host app[7]: password=<REDACTED> secret <REDACTED> token: {_GHP_PREFIX}<REDACTED>"
                " from 192.0.2.9 port 22\n"
                "Dec 11 15:00:02 host app[7]: snmp-server community <REDACTED> RO\n"
                "Dec 11 15:00:03 host app[7]: shared secret mismatch from 192.0.2.5 user operator\n"
                "Dec 11 15:00:04 host app[7]: set community 65000:100 additive bidi:x\n")
    assert sanitize.redact_device_log(row, platform=platform) == expected
    # idempotent: a second pass changes nothing
    assert sanitize.redact_device_log(expected, platform=platform) == expected


def test_format_characters_are_terminal_controls():
    assert sanitize.strip_terminal_controls("a\u202eb\u200bc\ufeffd\x1b[31me\x00") == "abcde"


def test_linux_journal_through_the_engine_masks_the_audit_shape(monkeypatch):
    # The shape of the journal of finding F-07 with neutral values (tests/v1/fixtures/standard_disclosure_journal.json).
    source = ("Dec 11 15:00:01 host sshd[1]: Accepted password for root from 192.0.2.1 port 22 ssh2\n"
              "password=FixturePass01 secret FixtureSecret0002 token: " + TOKEN + "\n"
              "snmp-server community FixtureCommunity0005 RO\n"
              "\x1b[31mANSI-RED\x1b[0m \x00NUL bidi:\u202e\n")
    expected = ("Dec 11 15:00:01 host sshd[1]: Accepted password for root from 192.0.2.1 port 22 ssh2\n"
                f"password=<REDACTED> secret <REDACTED> token: {_GHP_PREFIX}<REDACTED>\n"
                "snmp-server community <REDACTED> RO\n"
                "ANSI-RED NUL bidi:\n")
    assert _read(monkeypatch, "linux", "service_logs_recent", JOURNAL, source, **LINUX) == expected
