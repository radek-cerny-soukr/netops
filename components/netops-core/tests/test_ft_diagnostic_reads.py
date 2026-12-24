"""Recorded Helper results. Transcripts derived from the Helper tests (components/netops-helper/tests/)
test_fortios_diagnostics.py, test_fortiadc_adc_logs_logs.py (the name is the real one) and
test_fortiadc_operational.py, and from the FortiADC vs_stat and certificate fixtures.
Only the device wire and per-operation host services are simulated.
"""

from contextlib import nullcontext
from datetime import datetime, timezone
from hashlib import sha256
from types import SimpleNamespace

import pytest

from netops_core import api, failed_login, platforms, tested
from netops_core.plugins.ft.identity import fortios
from netops_core.plugins.ft.disclosure import config_fortiadc
from netops_core.plugins.ft.read import (
    diagnostic_reads as reads, fortiadc_catalogue as catalogue, fortiadc_diagnostics as adc,
    fortios_diagnostics as os_recipes, fortios_vdom, schema_read, slots,
)

IP = "192.0.2.183"
ADC = "Version: FortiADC-KVM v7.6.7,build0676,260522 (GA.M)"
OS = ("Version: FortiGate-VM64-KVM v7.6.7,build3704,240101\n"
      "Virtual domain configuration: disable\nCurrent virtual domain: root")
REFUSAL = "Please set filter type and subtype firstly"
LOG = ('begin to search logs\n'
       'date=2026-10-30 time=16:23:46 type="event" subtype="system" msg=System event\n'
       'display 20 lines log messages one time at most,you can tune the starline if you want to see more logs')
CAPTURE = ("interfaces=[port1]\nfilters=[host 192.0.2.183]\n"
           "2026-11-20 04:00:00.000123 port1 -- 192.0.2.183 -> 192.0.2.2: icmp")
MARKER = "fixture-marker"
PORT = [OS, 'config system interface\n edit "port1"\n set vdom "root"\n next\nend',
        "if=port1 family=00 type=1 index=4"]
LOG_DUMP = ("category: event\ndevice: disk\nstart-line: 1\nview-lines: 10\nmax-checklines: 0\n"
            "HA member: \nlog search mode: on-demand\npre-fetch-pages: 2\nOftp search string: " + MARKER)
LOG_DISPLAY = ('1 logs found.\n1 logs returned.\n\n1: date=2026-01-01 time=10:00:01 type="event" '
               f'srcip={IP} detail={MARKER} logdesc="Admin login failed" user="visitor42" '
               f'reason="name_invalid" msg="Administrator visitor42 login failed from {IP}"')
ADMIN_ROW = ('date=2026-11-17 time=11:06:49 log_id=0001001000 type=event subtype=user01'
             ' pri=information vd=root msg_id=35695 user=user01 ui=SSH(192.0.2.20) action=login'
             ' status=success reason=none logdesc=user01 login msg=User user01 login successfully from SSH(192.0.2.20)')
ADMIN_PAGE = LOG.replace(LOG.splitlines()[1], ADMIN_ROW + "\n" + ADMIN_ROW.replace("35695", "35694"))
DEBUG = "debug output: disable"
FLOW_FILTER = ("vf: any\nproto: any\nHost addr: any\nHost saddr: any\nHost daddr: any\n"
               "port: any\nsport: any\ndport: any")
CASES = {
    "os_logs": ("fortinet", "logs", IP, "port1", [*PORT, LOG_DUMP, LOG_DISPLAY, LOG_DUMP]),
    "admin_logs": ("fortiadc", "admin_event_logs", "", "", [ADC, "", REFUSAL, "", "", ADMIN_PAGE, "", "", REFUSAL]),
    "empty_flow": ("fortinet", "flow", IP, "port1", [*PORT, DEBUG, FLOW_FILTER, "", "", "", "", "", "", "", "",
                                                    FLOW_FILTER, DEBUG]),
    "timeout": ("fortinet", "sniffer", IP, "any", [TimeoutError()]),
    "sniffer": ("fortinet", "sniffer", IP, "any", [OS, "one packet " + MARKER]),
    "identity": ("fortinet", "sniffer", IP, "any", [ADC]),
    "ping": ("fortiadc", "ping", IP, "", [ADC, "echo reply " + MARKER]),
    "clipped": ("fortiadc", "ping", IP, "", [ADC, "é" * 501]),
    "bad_capture": ("fortiadc", "packet_capture", IP, "port1", [ADC, CAPTURE + "\nunknown"]),
    "bad_logs": ("fortiadc", "system_event_logs", "", "", [ADC, "active filter"]),
    "capture": ("fortiadc", "packet_capture", IP, "port1", [ADC, CAPTURE]),
    "logs": ("fortiadc", "system_event_logs", "", "", [ADC, "", REFUSAL, "", "", LOG, "", "", REFUSAL]),
    "admin": ("fortiadc", "admin_sessions", "", "", [
        ADC, "PID USER       VSZ STAT COMMAND\n 5405 root     30156 R    {sshd-session} sshd-session: user01@pts/0"]),
    "denied": ("fortiadc", "admin_sessions", "", "", [ADC, "Permission denied"]),
    "invalid": ("fortiadc", "disk_usage", IP, "", []),
}


class Wire:
    _last_prompt = b"unit # "

    def __init__(self, replies):
        self.replies = iter(replies)
        self.commands = []
        self.echo = ""

    def session(self, platform, *, capture_max_bytes):
        return self

    def send(self, command):
        self.commands.append(command)
        self.echo = command

    def expect(self, markers, timeout):
        reply = next(self.replies)
        if isinstance(reply, Exception):
            raise reply
        echo, self.echo = self.echo, ""
        return 0, (echo + "\r\n" + reply + "\r\n").encode() + self._last_prompt


def target(platform, recipe):
    return SimpleNamespace(
        ssh_platform=platform, alias="unit", login="user01", secrets=(MARKER,), redaction_secrets=(MARKER,),
        fortios_output_standard_verified=True, host_key_fingerprint=None,
        require_icmp=lambda: None, require_ssh_query=lambda family, query: None,
        read_inventory={"diagnostic_recipes": [recipe], "interfaces": ["port1", "any"], "addresses": [IP]},
    )


def redact(text, secrets, **kwargs):
    for marker in secrets:
        text = text.replace(marker, "<REDACTED>")
    return text


def pseudonymize(text, auth, platform):
    return failed_login.pseudonymize_failed_logins(
        text, platform, pseudonym=lambda name: "user-001", netops_logins=(auth.login,)).text


def timeout_failure(auth, recipe, code, *, platform=None):
    return {"ok": False, "target": auth.alias, "recipe": recipe, "error_code": code,
            "error": "The target did not answer in time (no connection, or no complete answer before the deadline); "
                     "check that it is up and reachable from the Helper (routing, firewall, SSH port) before changing "
                     "the account or the pinned host key"}


def services(wire):
    policy = SimpleNamespace(enrolled_lookup=lambda *args: IP, validate_inventory_item=lambda kind, value: value)
    sanitize = SimpleNamespace(
        LOG_QUOTED=r'"[^"]*"', LOG_VALUE=r'\S+', LOG_CLI_VALUE=r'\S+',
        mask_log_values=lambda text, *args: text, redact=redact,
    )
    recipes = os_recipes.Diagnostics(
        context_index=fortios_vdom.context_index, VdomRefused=fortios_vdom.VdomRefused,
        sessions_in_vdom=fortios_vdom.sessions_in_vdom, version_record=platforms.version_record,
        VersionRecordError=platforms.VersionRecordError, fortios_products=platforms.PRODUCT_HARDWARE["fortios"],
        CURRENT_VDOM=schema_read.CURRENT_VDOM, tested_support=tested.support, parse_interfaces=fortios.parse,
        canonical_interface=slots.canonical_fortios_interface, canonical_prefix=None,
        validate_inventory_item=policy.validate_inventory_item, validate_slot=None,
        enrolled_lookup=policy.enrolled_lookup, route_lookup=None, Unparsed=api.Unparsed,
        verify_identity=config_fortiadc.verify_identity, CLI_REFUSAL=adc.CLI_REFUSAL,
        interface_ipv4_addresses=adc.interface_ipv4_addresses, diagnose_refused=adc.diagnose_refused,
    )
    return reads.DiagnosticServices(
        host=SimpleNamespace(read_policy=policy, sanitize=sanitize), recipes=recipes,
        shell=reads.ShellServices(lambda seconds: seconds, lambda: None, RuntimeError,
                                  lambda data, command, prompt: data.removesuffix(prompt).decode().split("\r\n", 1)[1].strip(),
                                  lambda *args: False),
        locked=nullcontext, operation=lambda: nullcontext(wire),
        transport_cause=lambda error: "timeout" if isinstance(error, TimeoutError) else None,
        transport_failure=timeout_failure, diagnostic_reason=lambda *args: None,
        firmware_fields=lambda support: {"firmware_support": support}, config_firmware_fields=lambda *args, **kwargs: {},
        digest_text=lambda text: sha256(text.encode()).hexdigest(),
        redact_device_log=lambda text, auth, platform: redact(text, auth.redaction_secrets),
        pseudonymize=pseudonymize, strip_terminal_controls=None,
    )


STATS = """vdom name is root
\tvirtual-server: web, availability:UP
\t\tAPP Response: 1
\t\tClient RTT: 2
\t\tConcurrent Connections: 3
\t\tInbound Throughput: 4
\t\tOutbound Throughput: 5
\t\tRequests: 6
\t\tServer RTT: 7
\t\treal-server-pool: backend
\t\tid:1, hc_state: UP, last-state-change-time:
\t\t\tAPP Response: 1
\t\t\tConcurrent Connections: 3
\t\t\tInbound Throughput: 4
\t\t\tOutbound Throughput: 5
\t\t\tRequests: 6
\t\t\tServer RTT: 7"""
PARAMS = {"vdom": "root", "virtual_server": "web", "real_server": "1"}
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


class Rest:
    cookies = {}
    token = ""

    def read(self, endpoint, **kwargs):
        if endpoint == "platform/info":
            return {"firmwareVersion": ADC.removeprefix("Version: ")}
        if endpoint == "system_certificate_ca":
            return [{"mkey": "ca", "status": "valid", "subject": "example", "issuer": "example",
                     "validfrom": "2025-01-01 00:00:00 UTC", "validto": "2026-12-10 00:00:00 UTC", "extension": []}]
        return []


def certificate_auth():
    return SimpleNamespace(alias="unit", credential_kind="password", fortios_rest_port=443,
                           fortios_rest_certificate_sha256="0" * 64, require_tcp_port=int, secrets=())


@pytest.mark.parametrize("key", CASES)
def test_diagnostic_result_and_commands(key):
    platform, recipe, address, interface, replies = CASES[key]
    wire = Wire(replies)
    auth = target(platform, recipe)
    try:
        result = reads.fortios_diagnostics(
            auth, recipe, address, interface, max_bytes=1000,
            count=3 if recipe in ("admin_sessions", "disk_usage", "ping") else 1, services=services(wire))
    except ValueError as exc:
        result = (type(exc).__name__, str(exc))
    assert (result, wire.commands) == EXPECTED[key]


@pytest.mark.parametrize("query", ["slb_vs_overview", "slb_rs_stat"])
def test_statistics(query):
    page = {"ok": True, "platform": "fortiadc", "untrusted_device_output": STATS}
    assert catalogue.ssh_statistics("fortiadc", query, PARAMS, 0, page) == EXPECTED[query]


@pytest.mark.parametrize("key,rc", [("certificate", 0), ("missing", 1)])
def test_certificate_inventory(key, rc):
    reader = SimpleNamespace(target=lambda platform: ("192.0.2.1", None))
    bindings = catalogue.CertificateServices(
        validate_pagination=lambda offset, limit: (offset, limit),
        ssh_read_state=lambda *args: (None, "listing", None), operation=lambda: nullcontext(reader),
        read_failure=None, verified_read=lambda *args: (rc, ""), cli_refused=lambda *args, **kwargs: False,
        login=lambda client: nullcontext(Rest()), observe=lambda *args: None, now=lambda: NOW,
        sanitize_entries=lambda rows, session: rows, config_firmware_fields=lambda *args: {},
    )
    assert catalogue.certificate_inventory(
        certificate_auth(), "fortiadc", "certificate_inventory", {}, 0, 16000, None, services=bindings,
    ) == EXPECTED[key]


EXPECTED = {'os_logs': ({'ok': True,
              'target': 'unit',
              'recipe': 'logs',
              'vdom': 'root',
              'identity': ('FortiGate-VM64-KVM', '7.6.7', '3704'),
              'deadline_reached': False,
              'cleanup': 'verified',
              'log_state': 'ok',
              'filter_applied': {'category': 'event',
                                 'device': 'disk',
                                 'start-line': '1',
                                 'view-lines': '10',
                                 'max-checklines': '0',
                                 'HA member': '',
                                 'log search mode': 'on-demand',
                                 'pre-fetch-pages': '2',
                                 'Oftp search string': '<REDACTED>'},
              'filter_source': 'device current filter as read; not set by type, target or time',
              'coverage': 'loaded batch only, current category only',
              'searched_percent': None,
              'window': None,
              'found': 1,
              'loaded': 1,
              'matched': 1,
              'returned': 1,
              'time_range': ['2026-01-01 10:00:01', '2026-01-01 10:00:01'],
              'content_sha256': '4e949984e4caff542d0775ba7f169169013df7d5470660e58abc947e42cfbb79',
              'returned_bytes': 207,
              'truncated': False,
              'firmware_support': {'status': 'tested',
                                   'platform': 'FortiOS',
                                   'device_version': '7.6.7 build3704',
                                   'model': 'FortiGate-VM64-KVM',
                                   'tested_versions': ['FortiGate-60F 7.6.8 build3744',
                                                       'FortiGate-80F 8.0.2 build0251',
                                                       'FortiGate-VM64 8.0.2 build0251',
                                                       'FortiGate-VM64-KVM 7.6.7 build3704',
                                                       'FortiGate-VM64-KVM 8.0.0 build0167'],
                                   'message': None},
              'untrusted_device_output': '1: date=2026-01-01 time=10:00:01 type="event" srcip=192.0.2.183 '
                                         'detail=<REDACTED> logdesc="Admin login failed" user="user-001" '
                                         'reason="name_invalid" msg="Administrator user-001 login failed from '
                                         '192.0.2.183"'},
             ['get system status',
              'show full-configuration system interface "port1"',
              'diagnose netlink interface list port1',
              'execute log filter dump',
              'execute log display',
              'execute log filter dump']),
 'admin_logs': ({'ok': True,
                 'target': 'unit',
                 'platform': 'fortiadc',
                 'recipe': 'admin_event_logs',
                 'start_line': 0,
                 'scope': 'current event/admin display page; filters apply within this page; additional pages are '
                          'not included',
                 'identity': ['FortiADC-KVM', '7.6.7', '0676'],
                 'state': 'more_pages',
                 'cleanup': 'verified',
                 'deadline_reached': False,
                 'complete': False,
                 'loaded_records': 2,
                 'returned_records': 1,
                 'count_truncated': True,
                 'truncated': True,
                 'total_bytes': 517,
                 'returned_bytes': 258,
                 'line_count': 2,
                 'content_sha256': '1c4c966c757e6c9a2d219a178e08af763b7fdb5dfacbe70d390cf1b178520eb5',
                 'selected_sha256': 'beff200116e38d5edce3d5c952364d85e19359b0b4785933b47acc78b025d7ce',
                 'unrecognized_body': False,
                 'firmware_support': {'status': 'tested',
                                      'platform': 'FortiADC',
                                      'device_version': '7.6.7 build0676',
                                      'model': 'FortiADC-KVM',
                                      'tested_versions': ['FortiADC-KVM 7.6.7 build0676'],
                                      'message': None},
                 'untrusted_device_output': 'date=2026-11-17 time=11:06:49 log_id=0001001000 type=event '
                                            'subtype=user01 pri=information vd=root msg_id=35695 user=user01 '
                                            'ui=SSH(192.0.2.20) action=login status=success reason=none '
                                            'logdesc=user01 login msg=User user01 login successfully from '
                                            'SSH(192.0.2.20)',
                 'next_start_line': 1,
                 'since': None,
                 'until': None,
                 'records': [{'action': 'login', 'status': 'success', 'user': 'user01'}]},
                ['get system status',
                 'execute log filter show',
                 'execute log display 0',
                 'execute log filter type event',
                 'execute log filter subtype admin',
                 'execute log display 0',
                 'execute log filter clear',
                 'execute log filter show',
                 'execute log display 0']),
 'empty_flow': ({'ok': True,
                 'target': 'unit',
                 'recipe': 'flow',
                 'vdom': 'root',
                 'content_sha256': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
                 'identity': ('FortiGate-VM64-KVM', '7.6.7', '3704'),
                 'deadline_reached': False,
                 'cleanup': 'verified',
                 'total_bytes': 0,
                 'returned_bytes': 0,
                 'truncated': False,
                 'trace_state': 'empty',
                 'trace_summary': 'no packet was traced for the flow filter addr 192.0.2.183 proto 1 during the '
                                  '10 s window. An empty trace shows neither that the traffic passes nor that it '
                                  'is blocked. Check that the filter matches the real connection (addresses, '
                                  'ports, protocol), that this traffic passes through this FortiGate while the '
                                  'call runs, and that ICMP to or from this address is sent while the call runs.',
                 'firmware_support': {'status': 'tested',
                                      'platform': 'FortiOS',
                                      'device_version': '7.6.7 build3704',
                                      'model': 'FortiGate-VM64-KVM',
                                      'tested_versions': ['FortiGate-80F 8.0.2 build0251',
                                                          'FortiGate-VM64 8.0.2 build0251',
                                                          'FortiGate-VM64-KVM 7.6.7 build3704',
                                                          'FortiGate-VM64-KVM 8.0.0 build0167'],
                                      'message': None},
                 'untrusted_device_output': ''},
                ['get system status',
                 'show full-configuration system interface "port1"',
                 'diagnose netlink interface list port1',
                 'diagnose debug info',
                 'diagnose debug flow filter',
                 'diagnose debug flow filter addr 192.0.2.183',
                 'diagnose debug flow filter proto 1',
                 'diagnose debug flow trace start 1',
                 'diagnose debug enable',
                 'diagnose debug disable',
                 'diagnose debug flow trace stop',
                 'diagnose debug flow filter clear',
                 'diagnose debug flow filter',
                 'diagnose debug info']),
 'timeout': ({'ok': False,
              'target': 'unit',
              'recipe': 'sniffer',
              'error_code': 'timeout',
              'error': 'The target did not answer in time (no connection, or no complete answer before the '
                       'deadline); check that it is up and reachable from the Helper (routing, firewall, SSH '
                       'port) before changing the account or the pinned host key'},
             ['get system status']),
 'sniffer': ({'ok': True,
              'target': 'unit',
              'recipe': 'sniffer',
              'vdom': 'root',
              'content_sha256': '7b53da552117af2d4ebc30a1381e96300bd65f1b18b246e4fa63d03c340cb2c6',
              'identity': ('FortiGate-VM64-KVM', '7.6.7', '3704'),
              'deadline_reached': False,
              'cleanup': 'verified',
              'total_bytes': 21,
              'returned_bytes': 21,
              'truncated': False,
              'firmware_support': {'status': 'untested',
                                   'platform': 'FortiOS',
                                   'device_version': '7.6.7 build3704',
                                   'model': 'FortiGate-VM64-KVM',
                                   'tested_versions': ['FortiGate-60F 7.6.8 build3744'],
                                   'message': None},
              'untrusted_device_output': 'one packet <REDACTED>'},
             ['get system status', 'diagnose sniffer packet any "host 192.0.2.183 and icmp" 1 1 l']),
 'identity': (('UnsupportedPlatform', 'config_platform_not_supported: the target is not a FortiOS product'),
              ['get system status']),
 'ping': ({'ok': True,
           'target': 'unit',
           'platform': 'fortiadc',
           'recipe': 'ping',
           'count_applied': False,
           'fixed_ping_packets': 5,
           'content_sha256': 'aff88525e4687f17719cb86a07cb130251849195bd20cf74e024577aa44d2523',
           'identity': ('FortiADC-KVM', '7.6.7', '0676'),
           'deadline_reached': False,
           'complete': True,
           'cleanup': 'not_required',
           'total_bytes': 21,
           'returned_bytes': 21,
           'truncated': False,
           'firmware_support': {'status': 'tested',
                                'platform': 'FortiADC',
                                'device_version': '7.6.7 build0676',
                                'model': 'FortiADC-KVM',
                                'tested_versions': ['FortiADC-KVM 7.6.7 build0676', 'FortiADC-KVM 7.6.8 build0711'],
                                'message': None},
           'untrusted_device_output': 'echo reply <REDACTED>'},
          ['get system status', 'execute ping 192.0.2.183']),
 'clipped': ({'ok': True,
              'target': 'unit',
              'platform': 'fortiadc',
              'recipe': 'ping',
              'count_applied': False,
              'fixed_ping_packets': 5,
              'content_sha256': '85e81c706891a47e313a9f7d081c3462dfc72becb5b9c3744db7949f94676c06',
              'identity': ('FortiADC-KVM', '7.6.7', '0676'),
              'deadline_reached': False,
              'complete': False,
              'cleanup': 'not_required',
              'total_bytes': 1002,
              'returned_bytes': 1000,
              'truncated': True,
              'firmware_support': {'status': 'tested',
                                   'platform': 'FortiADC',
                                   'device_version': '7.6.7 build0676',
                                   'model': 'FortiADC-KVM',
                                   'tested_versions': ['FortiADC-KVM 7.6.7 build0676', 'FortiADC-KVM 7.6.8 build0711'],
                                   'message': None},
              'untrusted_device_output': 'éééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééééé'},
             ['get system status', 'execute ping 192.0.2.183']),
 'bad_capture': ({'ok': False,
                  'target': 'unit',
                  'platform': 'fortiadc',
                  'recipe': 'packet_capture',
                  'interface': 'port1',
                  'filter': 'host 192.0.2.183',
                  'count_requested': 1,
                  'state': 'incomplete',
                  'deadline_reached': False,
                  'complete': False,
                  'cleanup': 'not_required',
                  'packets_returned': 0,
                  'discarded_lines': 0,
                  'device_received': None,
                  'device_dropped': None,
                  'identity': ['FortiADC-KVM', '7.6.7', '0676'],
                  'unrecognized_body': True,
                  'content_sha256': '7f56ad831c172950bfd2bad15a783fd8d10b8d71b7f15769b9b0a4a90b6ab948',
                  'total_bytes': 66,
                  'returned_bytes': 66,
                  'truncated': False,
                  'records': [],
                  'firmware_support': {'status': 'tested',
                                       'platform': 'FortiADC',
                                       'device_version': '7.6.7 build0676',
                                       'model': 'FortiADC-KVM',
                                       'tested_versions': ['FortiADC-KVM 7.6.7 build0676', 'FortiADC-KVM 7.6.8 build0711'],
                                       'message': None},
                  'untrusted_device_output': '2026-11-20 04:00:00.000123 port1 -- 192.0.2.183 -> 192.0.2.2: icmp'},
                 ['get system status', "diagnose sniffer packet port1 'host 192.0.2.183' 4 1 a"]),
 'bad_logs': (('ValueError', 'bounded FortiADC system_event_logs read failed; the session was closed'),
              ['get system status', 'execute log filter show']),
 'capture': ({'ok': True,
              'target': 'unit',
              'platform': 'fortiadc',
              'recipe': 'packet_capture',
              'interface': 'port1',
              'filter': 'host 192.0.2.183',
              'count_requested': 1,
              'state': 'count_reached',
              'deadline_reached': False,
              'complete': True,
              'cleanup': 'not_required',
              'packets_returned': 1,
              'discarded_lines': 0,
              'device_received': None,
              'device_dropped': None,
              'identity': ['FortiADC-KVM', '7.6.7', '0676'],
              'unrecognized_body': False,
              'content_sha256': '7f56ad831c172950bfd2bad15a783fd8d10b8d71b7f15769b9b0a4a90b6ab948',
              'total_bytes': 66,
              'returned_bytes': 66,
              'truncated': False,
              'records': [{'time_utc': '2026-11-20 04:00:00.000123',
                           'interface': 'port1',
                           'source': '192.0.2.183',
                           'source_port': None,
                           'destination': '192.0.2.2',
                           'destination_port': None,
                           'detail': 'icmp'}],
              'firmware_support': {'status': 'tested',
                                   'platform': 'FortiADC',
                                   'device_version': '7.6.7 build0676',
                                   'model': 'FortiADC-KVM',
                                   'tested_versions': ['FortiADC-KVM 7.6.7 build0676', 'FortiADC-KVM 7.6.8 build0711'],
                                   'message': None},
              'untrusted_device_output': '2026-11-20 04:00:00.000123 port1 -- 192.0.2.183 -> 192.0.2.2: icmp'},
             ['get system status', "diagnose sniffer packet port1 'host 192.0.2.183' 4 1 a"]),
 'logs': ({'ok': True,
           'target': 'unit',
           'platform': 'fortiadc',
           'recipe': 'system_event_logs',
           'start_line': 0,
           'scope': 'current event/system display page; filters apply within this page',
           'identity': ['FortiADC-KVM', '7.6.7', '0676'],
           'state': 'data',
           'cleanup': 'verified',
           'deadline_reached': False,
           'complete': True,
           'loaded_records': 1,
           'returned_records': 1,
           'count_truncated': False,
           'truncated': False,
           'total_bytes': 76,
           'returned_bytes': 76,
           'line_count': 1,
           'content_sha256': '4fed3dcd2b0856ebaa3a605d7b9bc0fb186c727209f558d50311c1ad1471d7a2',
           'selected_sha256': '4fed3dcd2b0856ebaa3a605d7b9bc0fb186c727209f558d50311c1ad1471d7a2',
           'unrecognized_body': False,
           'firmware_support': {'status': 'tested',
                                'platform': 'FortiADC',
                                'device_version': '7.6.7 build0676',
                                'model': 'FortiADC-KVM',
                                'tested_versions': ['FortiADC-KVM 7.6.7 build0676'],
                                'message': None},
           'untrusted_device_output': 'date=2026-10-30 time=16:23:46 type="event" subtype="system" msg=System '
                                      'event',
           'next_start_line': None,
           'since': None,
           'until': None},
          ['get system status',
           'execute log filter show',
           'execute log display 0',
           'execute log filter type event',
           'execute log filter subtype system',
           'execute log display 0',
           'execute log filter clear',
           'execute log filter show',
           'execute log display 0']),
 'admin': ({'ok': True,
            'target': 'unit',
            'platform': 'fortiadc',
            'recipe': 'admin_sessions',
            'state': 'data',
            'complete': True,
            'cleanup': 'not_required',
            'identity': ['FortiADC-KVM', '7.6.7', '0676'],
            'count_applied': False,
            'content_sha256': 'eead0f7aec2a13d908f164330b981ed4c53aba9554395f1c81045a305893b68f',
            'total_bytes': 17,
            'returned_bytes': 17,
            'truncated': False,
            'untrusted_device_output': '5405 user01 pts/0',
            'admin_sessions': {'status': 'complete',
                               'transport': 'ssh',
                               'records': [{'pid': 5405, 'username': 'user01', 'terminal': 'pts/0', 'self': True}],
                               'preauth_count': 0,
                               'self_identified': True}},
           ['get system status', 'diagnose system ps']),
 'denied': ({'ok': False,
             'target': 'unit',
             'platform': 'fortiadc',
             'recipe': 'admin_sessions',
             'state': 'permission_denied',
             'complete': False,
             'cleanup': 'not_required',
             'identity': ['FortiADC-KVM', '7.6.7', '0676'],
             'count_applied': False,
             'content_sha256': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
             'total_bytes': 0,
             'returned_bytes': 0,
             'truncated': False,
             'untrusted_device_output': '',
             'error_code': 'permission_denied',
             'reason': 'diagnose_not_permitted',
             'error': 'FortiADC administrator SSH sessions require a system administrator account.'},
            ['get system status', 'diagnose system ps']),
 'invalid': (('ValueError', 'invalid bounded FortiADC monitoring read'), []),
 'slb_vs_overview': {'ok': True,
                     'platform': 'fortiadc',
                     'untrusted_device_output': 'vdom name is root\n'
                                                '\tvirtual-server: web, availability:UP\n'
                                                '\t\tAPP Response: 1\n'
                                                '\t\tClient RTT: 2\n'
                                                '\t\tConcurrent Connections: 3\n'
                                                '\t\tInbound Throughput: 4\n'
                                                '\t\tOutbound Throughput: 5\n'
                                                '\t\tRequests: 6\n'
                                                '\t\tServer RTT: 7\n'
                                                '\t\treal-server-pool: backend\n'
                                                '\t\tid:1, hc_state: UP, last-state-change-time:\n'
                                                '\t\t\tAPP Response: 1\n'
                                                '\t\t\tConcurrent Connections: 3\n'
                                                '\t\t\tInbound Throughput: 4\n'
                                                '\t\t\tOutbound Throughput: 5\n'
                                                '\t\t\tRequests: 6\n'
                                                '\t\t\tServer RTT: 7',
                     'statistics_status': 'data',
                     'virtual_servers': [{'virtual_server': 'web',
                                          'availability': 'UP',
                                          'counters': {'APP Response': 1,
                                                       'Client RTT': 2,
                                                       'Concurrent Connections': 3,
                                                       'Inbound Throughput': 4,
                                                       'Outbound Throughput': 5,
                                                       'Requests': 6,
                                                       'Server RTT': 7},
                                          'pools': [{'name': 'backend',
                                                     'members': [{'id': 1,
                                                                  'hc_state': 'UP',
                                                                  'last_state_change': None,
                                                                  'counters': {'APP Response': 1,
                                                                               'Concurrent Connections': 3,
                                                                               'Inbound Throughput': 4,
                                                                               'Outbound Throughput': 5,
                                                                               'Requests': 6,
                                                                               'Server RTT': 7}}]}]}]},
 'slb_rs_stat': {'ok': True,
                 'platform': 'fortiadc',
                 'untrusted_device_output': 'vdom name is root\n'
                                            '\tvirtual-server: web, availability:UP\n'
                                            '\t\tAPP Response: 1\n'
                                            '\t\tClient RTT: 2\n'
                                            '\t\tConcurrent Connections: 3\n'
                                            '\t\tInbound Throughput: 4\n'
                                            '\t\tOutbound Throughput: 5\n'
                                            '\t\tRequests: 6\n'
                                            '\t\tServer RTT: 7\n'
                                            '\t\treal-server-pool: backend\n'
                                            '\t\tid:1, hc_state: UP, last-state-change-time:\n'
                                            '\t\t\tAPP Response: 1\n'
                                            '\t\t\tConcurrent Connections: 3\n'
                                            '\t\t\tInbound Throughput: 4\n'
                                            '\t\t\tOutbound Throughput: 5\n'
                                            '\t\t\tRequests: 6\n'
                                            '\t\t\tServer RTT: 7',
                 'statistics_status': 'data',
                 'real_server_statistics': {'pool': 'backend',
                                            'id': 1,
                                            'hc_state': 'UP',
                                            'last_state_change': None,
                                            'counters': {'APP Response': 1,
                                                         'Concurrent Connections': 3,
                                                         'Inbound Throughput': 4,
                                                         'Outbound Throughput': 5,
                                                         'Requests': 6,
                                                         'Server RTT': 7}}},
 'certificate': {'target': 'unit',
                 'platform': 'fortiadc',
                 'query': 'certificate_inventory',
                 'scope': 'account-visible global VDOM',
                 'ok': True,
                 'complete': True,
                 'certificates': [{'name': 'ca',
                                   'kind': 'ca',
                                   'references': [],
                                   'status': 'valid',
                                   'subject': 'example',
                                   'issuer': 'example',
                                   'not_before': '2025-01-01T00:00:00+00:00',
                                   'not_after': '2026-12-10T00:00:00+00:00',
                                   'days_to_expiry': 9,
                                   'expired': False,
                                   'expires_within_30_days': True,
                                   'san': None}],
                 'observed_count': 1,
                 'expires_within_30_days': 1,
                 'missing': [],
                 'device_output_trust': 'untrusted',
                 'status': 'ok'},
 'missing': {'target': 'unit',
             'platform': 'fortiadc',
             'query': 'certificate_inventory',
             'scope': 'account-visible global VDOM',
             'ok': True,
             'complete': False,
             'certificates': [{'name': 'ca',
                               'kind': 'ca',
                               'references': [],
                               'status': 'valid',
                               'subject': 'example',
                               'issuer': 'example',
                               'not_before': '2025-01-01T00:00:00+00:00',
                               'not_after': '2026-12-10T00:00:00+00:00',
                               'days_to_expiry': 9,
                               'expired': False,
                               'expires_within_30_days': True,
                               'san': None}],
             'observed_count': 1,
             'expires_within_30_days': 1,
             'missing': [{'source': 'acme_status', 'reason': 'incomplete_output'}],
             'device_output_trust': 'untrusted',
             'status': 'incomplete'}}


@pytest.mark.parametrize("platform", ["fortinet", "fortiadc"])
@pytest.mark.parametrize("refusal", ["invalid", "unauthorized", None])
def test_diagnostic_order_and_scope(monkeypatch, platform, refusal):
    """Trace real recipe methods, including the point at which a session can open."""
    from dataclasses import replace
    from inspect import signature

    adc = platform == "fortiadc"
    prefix = "adc_" if adc else ""
    recipe, interface = ("health_check_verify", "") if adc else ("sniffer", "any")
    filters = ({"health_check": "check1"} if adc else
               {"vdom": "root", "destination_port": 8443, "sniffer_filter": "port"})
    auth = target(platform, recipe)
    auth.read_inventory.update(diagnostic_vdoms=["root"], adc_health_checks=["check1"])
    if refusal == "unauthorized":
        auth.read_inventory["diagnostic_recipes"] = []
    calls = []

    def observe(owner, step):
        name = prefix + step
        original = getattr(owner, name)

        def traced(*args, **kwargs):
            calls.append((step, signature(original).bind(*args, **kwargs).arguments))
            return original(*args, **kwargs)
        monkeypatch.setattr(owner, name, traced)

    observe(os_recipes.Diagnostics, "validate")
    observe(os_recipes if adc else os_recipes.Diagnostics, "authorize")
    observe(os_recipes.Diagnostics, "run")
    wire = Wire([TimeoutError()])

    def open_session():
        calls.append(("open", {}))
        return nullcontext(wire)

    bindings = replace(services(wire), operation=open_session)
    timeout = 0 if refusal == "invalid" else 7

    def execute():
        return reads.fortios_diagnostics(auth, recipe, IP, interface, count=1, timeout=timeout,
                                         max_bytes=1000, services=bindings, **filters)

    if refusal:
        with pytest.raises(ValueError, match="limits" if refusal == "invalid" else "not enrolled"):
            execute()
        assert not wire.commands
        expected = ["validate"] if refusal == "invalid" else ["validate", "authorize"]
    else:
        assert execute()["error_code"] == "timeout"
        assert wire.commands == ["get system status"]
        expected = ["validate", "authorize", "open", "run"]
    assert [step for step, _ in calls] == expected
    for step, args in calls:
        if step == "open":
            continue
        assert (args["recipe"], args["address"], args["interface"]) == (recipe, IP, interface)
        if step != "authorize":
            assert args["timeout"] == timeout
        if adc:
            assert args["health_check"] == filters["health_check"]
        else:
            assert (args["vdom"], args["destination_port"]) == ("root", 8443)
