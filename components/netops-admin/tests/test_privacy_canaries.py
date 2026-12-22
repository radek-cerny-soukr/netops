from __future__ import annotations

import base64
import dataclasses
import json
import re
import socket
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from conftest import request_bytes
from fake_exos import FIRMWARE, FakeExos
from fake_fortios import FakeFortiOS
from test_execute import make_runtime as make_fortios_runtime
from test_execute_exos import make_runtime as make_exos_runtime

from netops_admin import plugin_host
from netops_admin import cli, enrollment, execute, notify, readiness
from netops_admin.config import DEFAULT_LIMITS
from netops_admin.errors import Rejected
from netops_admin.request import parse_request
from approved_apply import approved_apply

# Synthetic probes are split so secret scanners do not flag them.
_PEM_BEGIN = '-----BEGIN'
_SK_LIVE_PREFIX = "".join(('sk_live', '_'))

SECRETS = {
    "fortios admin password": "SH2K7cAdm+Hash/q8Zr2Lw=",
    "fortios local user passwd": "K7cUsr+Passwd/T4g9Vx=",
    "fortios ipsec psksecret": "K7cPsk+Secret/Mn3Yh0=",
    "fortios certificate password": "K7cCrt+Pass/Rb5Wq1=",
    "fortios certificate private key": "K7cKey+Body/Jd8Pz6Ns=",
    "fortios snmp community": "K7cSnmp+Comm/Hx2Fe7=",
    "fortios radius secret": "K7cRad+Secret/Gw4Kt3=",
    "fortios tacacs key": "K7cTac+Key/Zq6Uc9=",
    "fortios wifi passphrase": "K7cWifi+Phrase/Lp1Ba5=",
    "fortios custom command password": "K7cCustomPassword+Rm3Jx9=",
    "fortios webhook query token": "K7cWebhookToken+Pv2Wk8=",
    "fortios secret on the planned object": "K7cObj+Passwd/Sy7Rk2=",
    "exos account hash": "K7cExos+Acct/Dm7Hs2=",
    "exos radius shared-secret": "K7cExRad+Secret/Vn9Qe4=",
    "exos tacacs shared-secret": "K7cExTac+Secret/Cy3Jw8=",
    "exos snmp community": "K7cExSnmp+Comm/Tk5Rg1=",
    "vault password": "K7cVault+Password/Xe2Nf6=",
    "vault private key": "K7cVault+KeyBody/Wu4Ld0=",
    "free text": "K7cFree+Text/Pq3Mz8=",
}
ATTRIBUTE = "k7c attr Vb8Wn"
PORT_STRING = "K7cVb8Wn"
ATTRIBUTE_VALUES = {"text attribute": "Vb8Wn"}
TOPIC = "k7c_topic_0001"
LIMITS = dict(DEFAULT_LIMITS, changes_per_device_per_hour=100, changes_per_day=100, rejections_per_hour=100)

FORTIOS_SECTIONS = "".join((
    'config system admin\n    edit "netops-rw"\n        set password ENC %s\n    next\nend\n'
    % SECRETS["fortios admin password"],
    'config user local\n    edit "k7c-user"\n        set type password\n        set passwd ENC %s\n    next\nend\n'
    % SECRETS["fortios local user passwd"],
    'config vpn ipsec phase1-interface\n    edit "k7c-tunnel"\n        set psksecret ENC %s\n    next\nend\n'
    % SECRETS["fortios ipsec psksecret"],
    'config vpn certificate local\n    edit "k7c-cert"\n        set password ENC %s\n'
    f'        set private-key "{_PEM_BEGIN} ENCRYPTED PRIVATE KEY-----\n%s\n-----END ENCRYPTED PRIVATE KEY-----"\n'
    '    next\nend\n' % (SECRETS["fortios certificate password"], SECRETS["fortios certificate private key"]),
    'config system snmp community\n    edit 1\n        set name "%s"\n    next\nend\n' % SECRETS["fortios snmp community"],
    'config user radius\n    edit "k7c-radius"\n        set server "192.0.2.50"\n        set secret ENC %s\n    next\nend\n'
    % SECRETS["fortios radius secret"],
    'config user tacacs+\n    edit "k7c-tacacs"\n        set server "192.0.2.51"\n        set key ENC %s\n    next\nend\n'
    % SECRETS["fortios tacacs key"],
    'config wireless-controller vap\n    edit "k7c-vap"\n        set passphrase ENC %s\n    next\nend\n'
    % SECRETS["fortios wifi passphrase"],
    'config switch-controller custom-command\n    edit "switch-maintenance"\n'
    '        set command "config system admin\nedit operator\nset password %s\nnext\nend"\n    next\nend\n'
    % SECRETS["fortios custom command password"],
    'config system automation-action\n    edit "notification-webhook"\n'
    '        set uri "https://hooks.example.test/notify?token=%s&view=summary"\n    next\nend\n'
    % SECRETS["fortios webhook query token"],
))
EXOS_LINES = "".join((
    'configure radius mgmt-access primary server 192.0.2.50 1812 client-ip 192.0.2.2 vr VR-Mgmt'
    ' shared-secret encrypted "%s"\n' % SECRETS["exos radius shared-secret"],
    'configure tacacs primary server 192.0.2.51 49 client-ip 192.0.2.2 vr VR-Mgmt'
    ' shared-secret encrypted "%s"\n' % SECRETS["exos tacacs shared-secret"],
    "configure snmpv3 add community %s name %s user v1v2c_ro\n"
    % (SECRETS["exos snmp community"], SECRETS["exos snmp community"]),
))
NOTIFICATION_HEADERS = {"Accept-Encoding", "Connection", "Content-Length", "Content-Type", "Host", "User-Agent",
                        "Title", "Priority", "Tags"}


class CanaryFortiOS(FakeFortiOS):
    def __init__(self):
        super().__init__()
        self.object_secret = False

    def snapshot(self):
        head, rest = super().snapshot().split("end\n", 1)
        if self.object_secret:
            rest = rest.replace('    edit "spare-host"\n', '    edit "spare-host"\n        set passwd ENC %s\n'
                                % SECRETS["fortios secret on the planned object"], 1)
        return head + "end\n" + FORTIOS_SECTIONS + rest

    def query(self, command):
        if command == "show system admin":
            return "config system admin\n" + "".join(
                '    edit "%s"\n        set comments "account"\n        set password ENC %s\n    next\n'
                % (name, SECRETS["fortios admin password"]) for name in self.admins) + "end\n"
        return super().query(command)


class CanaryExos(FakeExos):
    def __init__(self):
        super().__init__()
        self.account_hashes = {name: SECRETS["exos account hash"] for name in self.accounts}

    def snapshot(self):
        return super().snapshot().replace("#\n# Module vlan configuration.\n",
                                          EXOS_LINES + "#\n# Module vlan configuration.\n", 1)


def forms(value: str) -> set:
    raw = value.encode("utf-8")
    found = {value, value.rsplit("/", 1)[-1].rstrip("="), raw.hex(), raw.hex().upper(),
             urllib.parse.quote(value, safe=""), urllib.parse.quote_plus(value), json.dumps(value)[1:-1]}
    for shift in range(3):
        bits = (shift + len(raw)) * 8
        for encode in (base64.b64encode, base64.urlsafe_b64encode):
            text = encode(b"\0" * shift + raw).decode("ascii")
            found.add(text[-(-shift * 8 // 6):bits // 6])
    return found


def leaks(texts: dict, needles: dict) -> list:
    return sorted({(label, where) for where, text in texts.items() for label, value in needles.items()
                   if any(form in text for form in forms(value))})


def collected(tmp_path, *extra) -> dict:
    texts = {}
    for path in sorted(tmp_path.rglob("*")):
        if path.is_file() and "inputs" not in path.relative_to(tmp_path).parts:
            texts[str(path.relative_to(tmp_path))] = path.read_bytes().decode("utf-8", "replace")
    for name, text in extra:
        texts[name] = text
    return texts


class _Collector(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.captured.append({"path": self.path, "headers": dict(self.headers.items()),
                                     "body": body.decode("utf-8", "replace")})
        self.send_response(self.server.statuses.pop(0) if self.server.statuses else 200)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


@pytest.fixture
def ntfy(tmp_path, monkeypatch):
    for name in ("http_proxy", "HTTP_PROXY", "https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
        monkeypatch.delenv(name, raising=False)
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Collector)
    server.captured, server.statuses = [], []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    topic = tmp_path / "inputs" / "ntfy.env"
    topic.parent.mkdir(parents=True, exist_ok=True)
    topic.write_text("NTFY_TOPIC=%s\n" % TOPIC)
    # No wall-clock limit for the local collector: a delivery fails only where a test queues an error status.
    # With a limit (it was 5 s) a slow or loaded machine let the sender process time out, the operation kept
    # notification "failed", and Admin then rightly refused the next apply with notification_pending.
    try:
        yield server, notify.NtfyNotifier("http://127.0.0.1:%d" % server.server_address[1], str(topic), None)
    finally:
        server.shutdown()
        server.server_close()


def notification_texts(server) -> str:
    return json.dumps(server.captured, sort_keys=True)


def assert_notifications_carry_only_operational_fields(server, device, runtime):
    records = {record["change_id"]: record for record in runtime.store.records()}
    assert server.captured
    for sent in server.captured:
        assert sent["path"] == "/" + TOPIC
        assert set(sent["headers"]) <= NOTIFICATION_HEADERS, sent["headers"]
        lines = sent["body"].split("\n")
        result = re.fullmatch(r"result: ([a-z-]+)", lines[0]).group(1)
        record = records[re.fullmatch(r"change: ([0-9a-f]{32})", lines[2]).group(1)]
        assert sent["headers"]["Title"] == "netops-admin %s %s" % (device, result)
        assert sent["headers"]["Priority"] == notify.PRIORITIES.get(result, "4")
        assert sent["headers"]["Tags"] == "netops"
        plan = record["plan"]
        assert lines[1] == "operation: %s %s %s" % (plan["op"], plan["table"], plan["key"])
        assert lines[3] == "request: %s" % record["request_id"]
        for line in lines[4:]:
            assert (line == "reason: %s" % record["reason"]
                    or re.fullmatch(r"other administrator sessions were active: [0-9]+", line)
                    or re.fullmatch(r"differences: [0-9]+", line)
                    or line == "the device is blocked until a person investigates it"), line


class Journal:
    def __init__(self):
        self.entries = []

    def keep(self, label, action):
        try:
            value = action()
        except Rejected as exc:
            self.entries.append(json.dumps([label, "rejected", exc.reasons, str(exc)]))
            return None
        self.entries.append(json.dumps([label, value], default=str))
        return value

    def text(self) -> str:
        return "\n".join(self.entries)


def fortios_request(**fields):
    fields.setdefault("reason", "reason %s" % SECRETS["free text"])
    fields.setdefault("user_request", "please %s" % SECRETS["free text"])
    fields.setdefault("changes", {"subnet": "192.0.2.30/32", "comment": ATTRIBUTE})
    return parse_request(request_bytes(**fields))


def exos_request(**fields):
    fields.setdefault("table", "vlan")
    fields.setdefault("key", "guest")
    fields.setdefault("changes", {"tag": 3999, "description": ATTRIBUTE})
    return fortios_request(**fields)


def enrolled(runtime, name, notifier, base):
    status = base / "export-status.json"

    def fresh():
        status.write_text(json.dumps({"updated_at": time.time(), "pending": 0, "audit_file": runtime.config.audit_file}))

    fresh()
    runtime.config = dataclasses.replace(runtime.config, export_status_file=str(status), limits=dict(LIMITS))
    runtime.notifier = notifier
    runtime.store.clear_enrollment(name)
    return fresh


def safeguard_removed_by_a_person(device):
    device.stitches.clear()
    device.triggers.clear()
    device.actions.clear()


def apply_with(device, runtime, name, request, hook):
    blocks = []

    def on_apply(fake, lines):
        blocks.append(lines)
        fake.fail_at_line = None
        if len(blocks) == 2:
            hook(fake, lines)

    device.on_apply = on_apply
    try:
        return approved_apply(runtime, name, request)
    finally:
        device.on_apply = None


def fortios_paths(base, notifier, journal):
    device = CanaryFortiOS()
    runtime = make_fortios_runtime(base, device)
    fresh = enrolled(runtime, "lab", notifier, base)
    keep = journal.keep
    device.foreign_session_users = ["k7c-other"]
    assert keep("enroll", lambda: enrollment.run(runtime, "lab", "192.0.2.254/32"))["enrollment"] == "valid"
    assert keep("doctor", lambda: readiness.doctor(runtime, "lab"))["firmware"]
    assert keep("preview", lambda: execute.preview(runtime, "lab", fortios_request(request_id="k7c-preview-1")))["result"] == "ready"
    created = keep("create", lambda: approved_apply(runtime, "lab", fortios_request(request_id="k7c-create-1")))
    assert created["result"] == "confirmed"
    keep("repeat", lambda: approved_apply(runtime, "lab", fortios_request(request_id="k7c-create-1")))
    keep("preview known", lambda: execute.preview(runtime, "lab", fortios_request(request_id="k7c-create-1")))
    updated = keep("update", lambda: approved_apply(runtime, "lab", fortios_request(
        op="update", key="spare-host", changes={"comment": ATTRIBUTE}, request_id="k7c-update-1")))
    assert updated["result"] == "confirmed"
    assert keep("undo", lambda: execute.undo(runtime, updated["change_id"], "undo %s" % SECRETS["free text"]))["result"] == "confirmed"
    assert keep("delete", lambda: approved_apply(runtime, "lab", fortios_request(
        op="delete", key="new-host", changes={}, request_id="k7c-delete-1")))["result"] == "confirmed"
    keep("referenced", lambda: approved_apply(runtime, "lab", fortios_request(
        op="delete", key="srv-web", changes={}, request_id="k7c-reject-1")))
    keep("name in use", lambda: approved_apply(runtime, "lab", fortios_request(key="srv-web", request_id="k7c-reject-2")))
    keep("protected", lambda: execute.preview(runtime, "lab", fortios_request(key="all", request_id="k7c-reject-3")))

    failed = keep("refused line", lambda: apply_with(device, runtime, "lab", fortios_request(
        key="k7c-host-2", request_id="k7c-fail-1"), lambda fake, lines: setattr(fake, "fail_at_line", 3)))
    device.fail_at_line = None
    assert failed["result"] == "reverted"
    fresh()
    lied = keep("check identity", lambda: apply_with(device, runtime, "lab", fortios_request(
        key="k7c-host-3", request_id="k7c-check-1"),
        lambda fake, lines: setattr(fake, "check_override", {"k7c-host-3": {"subnet": "192.0.2.98 255.255.255.255"}})))
    device.check_override = None
    assert lied["result"] == "reverted"
    device.drop_comment = True
    mismatch = keep("mismatch", lambda: approved_apply(runtime, "lab", fortios_request(
        op="update", key="spare-host", changes={"comment": ATTRIBUTE + " two"}, request_id="k7c-mismatch-1")))
    device.drop_comment = False
    assert mismatch["reason"] == "prediction mismatch" and mismatch["postcheck_differences"]
    fresh()
    foreign = keep("secret on the object", lambda: apply_with(device, runtime, "lab", fortios_request(
        op="update", key="spare-host", changes={"comment": ATTRIBUTE + " three"}, request_id="k7c-foreign-1"),
        lambda fake, lines: setattr(fake, "object_secret", True)))
    assert foreign["result"] in ("revert-failed", "reverted", "unknown") and foreign["differences"]
    safeguard_removed_by_a_person(device)
    keep("blocked apply", lambda: approved_apply(runtime, "lab", fortios_request(key="k7c-host-4", request_id="k7c-blocked-1")))
    keep("blocked preview", lambda: execute.preview(runtime, "lab", fortios_request(key="k7c-host-4", request_id="k7c-blocked-2")))
    keep("blocked doctor", lambda: readiness.doctor(runtime, "lab"))
    keep("unblock", lambda: execute.unblock(runtime, "lab", "checked %s" % SECRETS["free text"]))
    keep("outside the profile", lambda: approved_apply(runtime, "lab", fortios_request(
        op="update", key="spare-host", changes={"comment": "x"}, request_id="k7c-outside-1")))
    keep("outside the profile preview", lambda: execute.preview(runtime, "lab", fortios_request(
        op="update", key="spare-host", changes={"comment": "x"}, request_id="k7c-outside-2")))
    device.object_secret = False
    device.addresses["spare-host"]["comment"] = "unused"
    fresh()
    kept = keep("foreign value on the object", lambda: apply_with(device, runtime, "lab", fortios_request(
        op="update", key="spare-host", changes={"subnet": "192.0.2.77/32"}, request_id="k7c-foreign-2"),
        lambda fake, lines: fake.addresses["spare-host"].__setitem__("comment", ATTRIBUTE + " foreign")))
    assert kept["result"] == "unknown"
    assert any(item.startswith("comment: expected str (length ") for item in kept["differences"])
    assert leaks({"differences": str(kept["differences"])}, ATTRIBUTE_VALUES) == []
    expected = f"comment: expected str (length {len('unused')}), found str (length {len(ATTRIBUTE + ' foreign')})"
    assert expected in kept["differences"]
    assert all(ATTRIBUTE not in item for item in kept["differences"])
    safeguard_removed_by_a_person(device)
    keep("unblock after the foreign value", lambda: execute.unblock(runtime, "lab", "checked"))
    device.addresses["spare-host"]["comment"] = "unused"
    fresh()
    return device, runtime, fresh


def fortios_failures(device, runtime, fresh, server, journal):
    keep = journal.keep
    server.statuses.append(500)
    undelivered = keep("undelivered", lambda: approved_apply(runtime, "lab", fortios_request(key="k7c-host-5", request_id="k7c-notify-1")))
    assert undelivered["notification"] == "failed"
    keep("refused while undelivered", lambda: approved_apply(runtime, "lab", fortios_request(key="k7c-host-6", request_id="k7c-notify-2")))
    assert keep("notify retry", lambda: execute.notify_retry(runtime, undelivered["change_id"]))["notification"] == "sent"

    def crash(fake, lines):
        fake._run(lines)
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        apply_with(device, runtime, "lab", fortios_request(key="k7c-host-7", request_id="k7c-crash-1"), crash)
    keep("refused while running", lambda: approved_apply(runtime, "lab", fortios_request(key="k7c-host-8", request_id="k7c-crash-2")))
    settled = keep("recover", lambda: execute.recover(runtime, "lab"))
    assert [record["result"] for record in settled] == ["reverted"]
    fresh()
    lost = keep("unreadable after the change", lambda: apply_with(device, runtime, "lab", fortios_request(
        key="k7c-host-9", request_id="k7c-unreadable-1"), lambda fake, lines: setattr(fake, "unreadable", True)))
    device.unreadable = False
    assert lost["result"] == "unknown"
    keep("doctor while blocked", lambda: readiness.doctor(runtime, "lab"))
    device.stitches.clear()
    device.triggers.clear()
    device.actions.clear()
    device.addresses.pop("k7c-host-9", None)
    keep("unblock again", lambda: execute.unblock(runtime, "lab", "checked"))
    broken = runtime.store.requests / "k7c-broken-0001.json"
    broken.write_text("{\"request_id\": ")
    keep("unreadable journal", lambda: approved_apply(runtime, "lab", fortios_request(key="k7c-host-10", request_id="k7c-broken-0001")))
    keep("unreadable journal preview", lambda: execute.preview(runtime, "lab", fortios_request(key="k7c-host-10", request_id="k7c-broken-0001")))
    broken.unlink()
    keep("status", lambda: execute.refresh_delivery(runtime, runtime.store.operation(undelivered["change_id"])))
    device.unreadable = True
    keep("unreadable before the change", lambda: approved_apply(runtime, "lab", fortios_request(key="k7c-host-11", request_id="k7c-unreadable-2")))
    keep("unreadable doctor", lambda: readiness.doctor(runtime, "lab"))
    device.unreadable = False


def write_config(path, runtime, name, platform, **device):
    fields = {"platform": platform, "address": "192.0.2.1", "host_key_fingerprint": "SHA256:" + "A" * 43,
              "vault": str(path.parent / "vault.json"), "credential": "rw", "check_credential": "ro"}
    fields.update(device)
    path.write_text(json.dumps({"version": 1, "state_dir": runtime.config.state_dir,
                                "audit_file": runtime.config.audit_file, "devices": {name: fields}}))
    return str(path)


@pytest.mark.parametrize("userinfo", ["webhook-userinfo-canary", "webhook-userinfo-canary:pa?ss#1",
                                      "webhook-userinfo-canary:pa@ss"])
def test_fortios_webhook_masks_entire_url_userinfo(userinfo):
    from netops_core.plugins.ft.disclosure import fortios_redact

    text = ('config system automation-action\n    edit webhook\n'
            f'        set uri "https://{userinfo}@hooks.example.test/notify?view=summary"\n'
            '    next\nend\n')
    public = fortios_redact.public_text(text, configuration=plugin_host.host().configuration)
    assert 'set uri "https://<redacted-secret>@hooks.example.test/notify?view=summary"' in public
    assert "webhook-userinfo-canary" not in public


@pytest.mark.parametrize(("uri", "public"), [
    # RFC 3986: the authority ends at "?" or "#", so "@" in the query is not userinfo
    ("https://hooks.example.test?to=ops@example.org", "https://hooks.example.test?to=ops@example.org"),
    ("https://hooks.example.test:8443?to=ops@example.org", "https://hooks.example.test:8443?to=ops@example.org"),
    ("https://hooks.example.test#to=ops@example.org", "https://hooks.example.test#to=ops@example.org"),
    ("https://T0KEN-userinfo-canary@hooks.example.test?to=ops@example.org",
     "https://<redacted-secret>@hooks.example.test?to=ops@example.org"),
    # a mistyped password with a raw "?" or "#": ":" and a value that is not a port
    ("https://user:pa?ss#1-userinfo-canary@hooks.example.test", "https://<redacted-secret>@hooks.example.test"),
])
def test_fortios_url_userinfo_follows_the_rfc_authority(uri, public):
    from netops_core.plugins.ft.disclosure import fortios_redact

    for field in ("uri", "comments"):
        section = "system automation-action" if field == "uri" else "firewall address"
        text = f'config {section}\n    edit notify\n        set {field} "{uri}"\n    next\nend\n'
        hidden = set()
        result = fortios_redact.redact(text, _hidden=hidden, configuration=plugin_host.host().configuration)[0]
        assert f'set {field} "{public}"' in result
        assert "userinfo-canary" not in result
        if public == uri:
            assert hidden == set()
        else:
            assert any("userinfo-canary" in value for value in hidden)
    # A structured URL field follows the same RFC 3986 rule: a URL without userinfo stays whole
    # (host and query with "@"), a real userinfo hides the whole secret value
    text = f'config system external-resource\n    edit feed\n        set resource "{uri}"\n    next\nend\n'
    result = fortios_redact.public_text(text, configuration=plugin_host.host().configuration)
    if public == uri:
        assert f'set resource "{uri}"' in result, result
    else:
        assert "set resource ENC <redacted-secret>" in result and "@" not in result, result
    assert "userinfo-canary" not in result


def test_fortios_scrub_removes_userinfo_and_header_values_from_audit_messages():
    from netops_core.plugins.ft.disclosure import fortios_redact

    raw = ('config system automation-action\n    edit webhook\n'
           '        set uri "https://T0KEN-scrub-canary@hooks.example.test?to=ops@example.org"\n'
           '        set headers "Content-Type: application/json" "Authorization: Bearer header-scrub-canary"\n'
           '        set http-body "{\\"url\\": \\"https://user:pa?ss#1-body-scrub-canary@backup.example.test\\"}"\n'
           '        config http-headers\n            edit 1\n                set key "Cookie"\n'
           '                set value "session=cookie-scrub-canary"\n            next\n        end\n'
           '    next\nend\n'
           'Proxy-Authorization: Basic diagnostic-scrub-canary\n')
    message = ("audit gate: webhook https://T0KEN-scrub-canary@hooks.example.test?to=ops@example.org sends "
               "header-scrub-canary, cookie session=cookie-scrub-canary, pa?ss#1-body-scrub-canary and "
               "diagnostic-scrub-canary to hooks.example.test")
    scrubbed = fortios_redact.scrub(message, raw, configuration=plugin_host.host().configuration)
    assert "scrub-canary" not in scrubbed
    assert "hooks.example.test?to=ops" in scrubbed and scrubbed.endswith("to hooks.example.test")
    hidden = fortios_redact._hidden_values(raw, (), configuration=plugin_host.host().configuration)
    for value in ("T0KEN-scrub-canary", "header-scrub-canary", "cookie-scrub-canary", "diagnostic-scrub-canary"):
        assert any(value in item for item in hidden), value
    assert not any("hooks.example.test" in item for item in hidden)


def test_fortios_scrub_splits_only_url_userinfo_and_header_values_at_the_colon():
    """A known credential such as admin:fortigate is hidden whole and by its words, never by its part
    after ":", so an audit gate message keeps the word fortigate; the password of URL userinfo and of a credential
    header is still hidden alone."""
    from netops_core.plugins.ft.disclosure import fortios_redact

    raw = ('config firewall address\n    edit "n7"\n        set comments "backup admin:fortigate account"\n'
           '        set fqdn "https://svc:n7-userinfo-pass@backup.example.test/n7"\n    next\nend\n'
           'Authorization: Basic svc:n7-header-pass\n')
    hidden = fortios_redact._hidden_values(raw, ("admin:fortigate",),
                 configuration=plugin_host.host().configuration)
    assert "fortigate" not in hidden and "admin:fortigate" in hidden
    assert {"n7-userinfo-pass", "n7-header-pass"} <= hidden, hidden
    message = ("audit gate: fortigate policy n7 for admin:fortigate refused; n7-userinfo-pass and n7-header-pass "
               "quoted")
    scrubbed = fortios_redact.scrub(message, raw, forbidden=("admin:fortigate",),
                   configuration=plugin_host.host().configuration)
    assert scrubbed.startswith("audit gate: fortigate policy n7 for <redacted-secret> refused"), scrubbed
    assert "n7-userinfo-pass" not in scrubbed and "n7-header-pass" not in scrubbed


@pytest.mark.parametrize(("line", "public"), [
    ("Warning: Proxy-Authorization: Basic prefixed-proxy-canary",
     "Warning: Proxy-Authorization: Basic <redacted-secret>"),
    ("Warning: Authorization: Bearer prefixed-auth-canary", "Warning: Authorization: Bearer <redacted-secret>"),
    ("Warning: Cookie: session=prefixed-cookie-canary", "Warning: Cookie: <redacted-secret>"),
    ("hook 7 failed (Authorization: prefixed-bare-canary)", "hook 7 failed (Authorization: <redacted-secret>)"),
    # A name after a character that is no token character
    ("hdr=Authorization: Bearer prefixed-eq-canary", "hdr=Authorization: Bearer <redacted-secret>"),
    ("<b>Authorization: Bearer prefixed-tag-canary", "<b>Authorization: Bearer <redacted-secret>"),
    ("probe|Cookie: session=prefixed-pipe-canary", "probe|Cookie: <redacted-secret>"),
])
def test_fortios_diagnostic_masks_a_credential_header_after_a_prefix(line, public):
    """A diagnostic line whose credential header follows a prefix (the header line rule reads the first
    name of the line, here Warning): the header value is masked, the prefix and the header name stay."""
    from netops_core.plugins.ft.disclosure import fortios_redact

    result = fortios_redact.public_text("config system global\n    set hostname fw\nend\n" + line + "\n",
                 configuration=plugin_host.host().configuration)
    assert public in result and "prefixed-" not in result, result
    assert "prefixed-" not in fortios_redact.scrub("check: " + line, line,
                                  configuration=plugin_host.host().configuration)
    # a header that is no credential header keeps its value after a prefix too
    assert fortios_redact.mask_text("Warning: X-Site: branch-7", configuration=plugin_host.host().configuration) == "Warning: X-Site: branch-7"


@pytest.mark.parametrize(("value", "public"), [
    ("Warning: Proxy-Authorization:\n Basic dzEzLWNhbmFyeQ==", "Warning: Proxy-Authorization:\n Basic <redacted-secret>"),
    ("Warning: Proxy-Authorization: Basic\n dzEzLWNhbmFyeQ==", "Warning: Proxy-Authorization: Basic\n <redacted-secret>"),
    ("Warning: Proxy-Authorization:\nBasic dzEzLWNhbmFyeQ==", "Warning: Proxy-Authorization:\nBasic <redacted-secret>"),
    ("Proxy-Authorization: Basic\n dzEzLWNhbmFyeQ==\nX-Site: branch-7",
     "Proxy-Authorization: Basic\n <redacted-secret>\nX-Site: branch-7"),
])
def test_fortios_credential_header_value_on_the_next_line_is_masked(value, public):
    """A credential header whose value is empty or a scheme alone continues on the next line of a
    multi-line description; that line is masked in the public text and in scrubbed messages."""
    from netops_core.plugins.ft.disclosure import fortios_redact

    raw = 'config firewall address\n    edit "w13r2"\n        set comments "%s"\n    next\nend\n' % value
    result = fortios_redact.public_text(raw, configuration=plugin_host.host().configuration)
    assert 'set comments "%s"' % public in result, result
    assert "dzEz" not in result
    assert fortios_redact.mask_text(value, configuration=plugin_host.host().configuration) == public
    scrubbed = fortios_redact.scrub("audit gate: proxy dzEzLWNhbmFyeQ== refused for w13r2", raw,
                   configuration=plugin_host.host().configuration)
    assert "dzEz" not in scrubbed and "w13r2" in scrubbed


def test_fortios_diagnostic_header_value_folded_on_the_next_line_is_masked():
    """A diagnostic header line without a value and its indented continuation lines (obs-fold);
    the next line without indentation is a diagnostic of its own and stays."""
    from netops_core.plugins.ft.disclosure import fortios_redact

    raw = ("config system global\n    set hostname fw\nend\n"
           "Warning: Proxy-Authorization: Basic\n  dzEzLWNhbmFyeQ==\n  dzEzLWZvbGQ=\nproxy w13r2 retried\n"
           "Authorization:\nw13r2 not a header value\n")
    result = fortios_redact.public_text(raw, configuration=plugin_host.host().configuration)
    assert ("Warning: Proxy-Authorization: Basic\n  <redacted-secret>\n  <redacted-secret>\nproxy w13r2 retried\n"
            "Authorization:\nw13r2 not a header value\n") in result, result
    scrubbed = fortios_redact.scrub("dzEzLWNhbmFyeQ== dzEzLWZvbGQ= w13r2", raw,
                   configuration=plugin_host.host().configuration)
    assert "dzEz" not in scrubbed and "w13r2" in scrubbed


@pytest.mark.parametrize(("line", "public"), [
    ('set comments "Warning: Proxy-Authorization: Basic quoted-proxy-canary"',
     'set comments "Warning: Proxy-Authorization: Basic <redacted-secret>"'),
    ('"Authorization: Bearer quoted-list-canary" "X-Site: branch-7"',
     '"Authorization: Bearer <redacted-secret>" "X-Site: branch-7"'),
    ('"Authorization: Bearer quoted-first-canary" "Cookie: session=quoted-second-canary" "X-Site: branch-7"',
     '"Authorization: Bearer <redacted-secret>" "Cookie: <redacted-secret>" "X-Site: branch-7"'),
    ("'Authorization: Bearer quoted-single-canary' 'X-Site: branch-7'",
     "'Authorization: Bearer <redacted-secret>' 'X-Site: branch-7'"),
])
def test_fortios_header_value_ends_at_its_closing_quote(line, public):
    """In a raw line the value of a quoted credential header ends at its closing quote; the quote
    and the next item of a header list stay."""
    from netops_core.plugins.ft.disclosure import fortios_redact

    assert fortios_redact.mask_text(line, configuration=plugin_host.host().configuration) == public
    if line.startswith('"'):
        result = fortios_redact.public_text("config system global\n    set hostname fw\nend\n" + line + "\n",
                     configuration=plugin_host.host().configuration)
        assert public in result and "quoted-" not in result, result


def test_fortios_public_text_is_stable_when_redacted_again():
    """The public text passes the Helper value rules again unchanged (no second masking of
    https://<redacted-secret>@host or of a masked header), so the text and the snapshot hash a plan binds stay."""
    import hashlib

    from netops_core.plugins.ft.disclosure import fortios_redact

    raw = ('config system automation-action\n    edit webhook\n'
           '        set uri "https://T0KEN-stable-canary@hooks.example.test/notify?to=ops@example.org"\n'
           f'        set http-body "{{\\"url\\": \\"https://{_SK_LIVE_PREFIX}stable:@api.example.test/v1\\"}}"\n'
           '        set headers "Authorization: Bearer stable-header-canary" "X-Site: branch-7"\n'
           '    next\nend\n')
    first = fortios_redact.public_text(raw, configuration=plugin_host.host().configuration)
    assert "stable-" not in first and "sk_live" not in first
    assert 'set uri "https://<redacted-secret>@hooks.example.test/notify?to=ops@example.org"' in first
    second = fortios_redact.public_text(str(first), configuration=plugin_host.host().configuration)
    assert str(second) == str(first)
    assert hashlib.sha256(str(second).encode()).hexdigest() == hashlib.sha256(str(first).encode()).hexdigest()
    for value in ("https://<redacted-secret>@hooks.example.test/notify", "Authorization: Bearer <redacted-secret>"):
        assert fortios_redact.mask_text(value, configuration=plugin_host.host().configuration) == value


@pytest.mark.parametrize("field", ["headers", "http-headers"])
def test_fortios_webhook_masks_each_quoted_header(field):
    from netops_core.plugins.ft.disclosure import fortios_redact

    text = ('config system automation-action\n    edit webhook\n'
            f'        set {field} "Content-Type: application/json" "Authorization: Bearer auth-header-canary" '
            '"Cookie: session=cookie-header-canary" "Proxy-Authorization: Basic proxy-header-canary"\n'
            '    next\nend\n')
    public = fortios_redact.public_text(text, configuration=plugin_host.host().configuration)
    assert (f'set {field} "Content-Type: application/json" "Authorization: Bearer <redacted-secret>" '
            '"Cookie: <redacted-secret>" "Proxy-Authorization: Basic <redacted-secret>"') in public
    assert "-header-canary" not in public


def test_fortios_secrets_reach_no_output_journal_audit_or_notification(tmp_path, ntfy, capsys):
    from netops_core.plugins.ft.disclosure import fortios_redact

    public = fortios_redact.public_text(CanaryFortiOS().snapshot(), configuration=plugin_host.host().configuration)
    assert 'set command "config system admin\nedit operator\nset password <redacted-secret>' in public
    assert "hooks.example.test/notify?token=<redacted-secret>&view=summary" in public
    assert leaks({"snapshot": public}, SECRETS) == []
    server, notifier = ntfy
    journal = Journal()
    device, runtime, fresh = fortios_paths(tmp_path / "fortios", notifier, journal)
    fortios_failures(device, runtime, fresh, server, journal)
    config = write_config(tmp_path / "inputs" / "admin.json", runtime, "lab", "fortios")
    changes = sorted(path.stem for path in runtime.store.operations.glob("*.json"))
    for change_id in changes:
        journal.entries.append(json.dumps(cli.main(["status", "--config", config, "--change-id", change_id])))
    journal.entries.append(json.dumps(cli.main(["status", "--config", config, "--request-id", "k7c-create-1"])))
    printed = capsys.readouterr()
    texts = collected(tmp_path, ("results", journal.text()), ("stdout", printed.out), ("stderr", printed.err),
                      ("notifications", notification_texts(server)))
    assert leaks(texts, SECRETS) == []
    audit_and_notifications = {name: text for name, text in texts.items()
                               if name in ("notifications",) or name.endswith("audit.jsonl")}
    assert len(audit_and_notifications) == 2
    assert leaks(audit_and_notifications, ATTRIBUTE_VALUES) == []
    assert ATTRIBUTE in texts["results"]
    assert_notifications_carry_only_operational_fields(server, "lab", runtime)
    assert any("other administrator sessions were active: 1" in sent["body"] for sent in server.captured)
    assert any("enrollment-preflight" in sent["headers"]["Title"] for sent in server.captured)


E2E_CANARIES = {
    "webhook userinfo token": "K7cUserinfo+Token~Ab1",
    "webhook authorization header": "K7cHeader+Bearer/Cd2",
    "vault write password": "K7cVaultRw+Pass/Ef3",
    "vault check password": "K7cVaultRo+Pass/Gh4",
}


class E2EFortiOS(CanaryFortiOS):
    """A FortiGate whose configuration quotes a webhook userinfo token, a credential header and both vault values."""

    def snapshot(self):
        head, rest = super().snapshot().split("end\n", 1)
        return head + "end\n" + (
            'config system automation-action\n    edit "k7c-e2e-webhook"\n'
            '        set description "rotated from %s and %s"\n'
            '        set uri "https://%s@hooks.example.test?to=ops@example.org"\n'
            '        set headers "Content-Type: application/json" "Authorization: Bearer %s"\n'
            '    next\nend\n' % (E2E_CANARIES["vault write password"], E2E_CANARIES["vault check password"],
                                 E2E_CANARIES["webhook userinfo token"], E2E_CANARIES["webhook authorization header"])
        ) + rest


def test_fortios_userinfo_header_and_vault_canaries_end_to_end(tmp_path, monkeypatch, capsys, ntfy):
    """Preview, apply and undo of one plan through MCP over the real DeviceAccess: only its SSH transport answers
    from a simulated FortiGate (reads through _fortinet/_fortinet_read, the write lines through the simulator) and the
    notification goes to a local HTTP collector."""
    import contextlib
    from types import SimpleNamespace

    from netops_admin import access as access_module, mcp_server, plugin_host
    from netops_core.plugins.ft.disclosure import fortios_redact
    from netops_admin.fortinet_execution import exec_fortios
    from netops_core import vault

    device = E2EFortiOS()
    status = tmp_path / "inputs" / "export-status.json"
    status.parent.mkdir(parents=True, exist_ok=True)
    status.write_text(json.dumps({"updated_at": time.time(), "pending": 0,
                                  "audit_file": str(tmp_path / "audit" / "audit.jsonl")}))
    runtime = make_fortios_runtime(tmp_path, device, export_status=str(status))
    store = vault.Vault("/nonexistent/vault.json", (
        vault.Credential("rw", "password", E2E_CANARIES["vault write password"], login="netops-rw"),
        vault.Credential("ro", "password", E2E_CANARIES["vault check password"], login="netops-check"),
    ))
    monkeypatch.setattr(vault, "load", lambda path, *, names: store)
    read_commands = []

    def opened(config_device):
        access = access_module.DeviceAccess(config_device)

        @contextlib.contextmanager
        def session(credential, address=None):
            yield SimpleNamespace(context=None, login=credential.login)

        def read(shell, command, seconds, **options):
            read_commands.append((shell.login, command))
            if command == "get system console":
                answer = "output              : standard\n"
            elif command == "show":
                answer = device.snapshot()
            elif shell.login == "netops-check":
                answer = device.check_query(command)
            else:
                answer = device.query(command)
            return SimpleNamespace(rc=0, stdout=answer.encode(), stderr=b"", continuation=False, context=None)

        access._fortinet = session
        access._fortinet_read = read
        # the write transport: the approved lines reach the simulated FortiGate as they would over SSH
        access.apply = lambda steps, spec, **options: device.apply(steps, spec)
        return access

    runtime.access_factory = execute._keyed(opened, runtime.store)
    monkeypatch.setattr(mcp_server, "configured_runtime", lambda: runtime)
    public = runtime.access_factory(runtime.config.devices["lab"]).snapshot()
    webhook = public[public.index('edit "k7c-e2e-webhook"'):].split("next\n", 1)[0]
    assert 'set uri "https://<redacted-secret>@hooks.example.test?to=ops@example.org"' in webhook, webhook
    assert '"Authorization: Bearer <redacted-secret>"' in webhook, webhook
    assert 'set description "rotated from <redacted-secret> and <redacted-secret>"' in webhook, webhook

    body = dict(device="lab", table="firewall address", key="new-host", op="create",
                changes={"subnet": "192.0.2.30/32", "comment": "e2e host"}, request_id="k7c-e2e-preview-1",
                reason="e2e canary", user_request="preview the e2e host")
    reply = mcp_server.admin_preview(**body)
    assert reply["result"] == "ready", reply
    assert ("netops-rw", "show") in read_commands
    printed = capsys.readouterr()
    texts = collected(tmp_path, ("mcp", json.dumps(reply, default=str)), ("stdout", printed.out),
                      ("stderr", printed.err))
    assert any(name.endswith("audit.jsonl") for name in texts)
    assert leaks(texts, E2E_CANARIES) == []
    assert leaks({"public": public}, E2E_CANARIES) == []

    # apply and undo of the same plan: the readbacks of the administrator table and of the audit gate run with the
    # canaries on the device; the journal, the audit, the MCP answers and the notifications name none of them
    server, notifier = ntfy
    status.write_text(json.dumps({"updated_at": time.time(), "pending": 0, "audit_file": runtime.config.audit_file}))
    runtime.config = dataclasses.replace(runtime.config, limits=dict(LIMITS), mcp_undo=True)
    runtime.notifier = notifier
    readbacks = {"account_table": [], "audit_source": []}
    adapter = plugin_host.native("admin.exec_fortios")
    account_table, audit_source = adapter.account_table, exec_fortios.audit_source

    def observed_account_table(access, tag_key, *, host):
        read, raw = account_table(access, tag_key, host=host)
        readbacks["account_table"].append(str(read))
        return read, raw

    def observed_audit_source(access, public_text, text=None):
        raw = audit_source(access, public_text, text)
        readbacks["audit_source"].append(str(public_text))
        if raw is not None:
            assert any(value in raw for value in E2E_CANARIES.values())
        return raw

    monkeypatch.setattr(adapter, "account_table", observed_account_table)
    monkeypatch.setattr(exec_fortios, "audit_source", observed_audit_source)
    replies = {"preview": reply}
    replies["apply"] = mcp_server.admin_apply(**body, expected_plan_sha256=reply["plan_sha256"])
    assert replies["apply"]["result"] == "confirmed", replies["apply"]
    assert "new-host" in device.addresses
    change_id = replies["apply"]["change_id"]
    replies["undo preview"] = mcp_server.admin_undo_preview(change_id, "e2e canary undo")
    assert replies["undo preview"]["result"] == "ready", replies["undo preview"]
    replies["undo"] = mcp_server.admin_undo(change_id, "e2e canary undo", replies["undo preview"]["plan_sha256"])
    assert replies["undo"]["result"] == "confirmed", replies["undo"]
    assert "new-host" not in device.addresses
    assert readbacks["account_table"] and readbacks["audit_source"], readbacks
    records = [runtime.store.operation(change_id), runtime.store.operation(replies["undo"]["change_id"])]
    assert all(record["status"] == "finished" for record in records)
    assert len(server.captured) >= 2
    printed = capsys.readouterr()
    texts = collected(tmp_path, ("mcp", json.dumps(replies, default=str)), ("stdout", printed.out),
                      ("stderr", printed.err), ("journal", json.dumps(records, default=str)),
                      ("readbacks", json.dumps(readbacks)), ("notifications", notification_texts(server)))
    assert any(name.endswith("audit.jsonl") for name in texts)
    assert any("operations" in name for name in texts)
    assert leaks(texts, E2E_CANARIES) == []
    assert_notifications_carry_only_operational_fields(server, "lab", runtime)


def test_exos_secrets_reach_no_output_journal_audit_or_notification(tmp_path, ntfy, capsys):
    server, notifier = ntfy
    journal = Journal()
    keep = journal.keep
    base = tmp_path / "exos"
    device = CanaryExos()
    runtime = make_exos_runtime(base, device)
    fresh = enrolled(runtime, "sw", notifier, base)
    assert keep("enroll", lambda: enrollment.run(runtime, "sw", "3998"))["enrollment"] == "valid"
    assert keep("doctor", lambda: readiness.doctor(runtime, "sw"))["firmware"]
    assert keep("preview", lambda: execute.preview(runtime, "sw", exos_request(request_id="k7c-preview-1")))["result"] == "ready"
    assert keep("create", lambda: approved_apply(runtime, "sw", exos_request(request_id="k7c-create-1")))["result"] == "confirmed"
    port = keep("display string", lambda: approved_apply(runtime, "sw", exos_request(
        table="ports", op="update", key="11", changes={"display-string": PORT_STRING}, request_id="k7c-port-1")))
    assert port["result"] == "confirmed"
    assert keep("undo", lambda: execute.undo(runtime, port["change_id"], "back"))["result"] == "confirmed"
    keep("protected", lambda: approved_apply(runtime, "sw", exos_request(op="delete", key="Default", changes={},
                                                                         request_id="k7c-reject-1")))
    keep("tag in use", lambda: approved_apply(runtime, "sw", exos_request(key="other", changes={"tag": 10},
                                                                          request_id="k7c-reject-2")))
    device.drop_description = True
    mismatch = keep("mismatch", lambda: approved_apply(runtime, "sw", exos_request(
        op="update", key="spare", changes={"description": ATTRIBUTE + " two"}, request_id="k7c-mismatch-1")))
    device.drop_description = False
    assert mismatch["reason"] == "prediction mismatch"
    fresh()
    failed = keep("refused line", lambda: apply_with(device, runtime, "sw", exos_request(
        key="guest2", changes={"tag": 3997}, request_id="k7c-fail-1"), lambda fake, steps: setattr(fake, "fail_at_line", 1)))
    device.fail_at_line = None
    assert failed["result"] == "reverted"
    device.unsaved = False
    fresh()
    lost = keep("unreadable after the change", lambda: apply_with(device, runtime, "sw", exos_request(
        key="guest3", changes={"tag": 3996}, request_id="k7c-unreadable-1"), lambda fake, steps: setattr(fake, "unreadable", True)))
    device.unreadable = False
    assert lost["result"] == "unknown"
    keep("blocked", lambda: approved_apply(runtime, "sw", exos_request(key="guest4", changes={"tag": 3995},
                                                                       request_id="k7c-blocked-1")))
    keep("doctor while blocked", lambda: readiness.doctor(runtime, "sw"))
    config = write_config(tmp_path / "inputs" / "admin.json", runtime, "sw", "exos", firmware=FIRMWARE,
                          accounts=["admin", "netops-rw"])
    for path in sorted(runtime.store.operations.glob("*.json")):
        journal.entries.append(json.dumps(cli.main(["status", "--config", config, "--change-id", path.stem])))
    printed = capsys.readouterr()
    texts = collected(tmp_path, ("results", journal.text()), ("stdout", printed.out), ("stderr", printed.err),
                      ("notifications", notification_texts(server)))
    assert leaks(texts, SECRETS) == []
    audit_and_notifications = {name: text for name, text in texts.items()
                               if name == "notifications" or name.endswith("audit.jsonl")}
    assert len(audit_and_notifications) == 2
    assert leaks(audit_and_notifications, ATTRIBUTE_VALUES) == []
    assert_notifications_carry_only_operational_fields(server, "sw", runtime)


def test_mcp_answers_carry_no_secret(tmp_path, ntfy, monkeypatch):
    fastmcp = pytest.importorskip("fastmcp")
    import asyncio

    from netops_admin import mcp_server

    server, notifier = ntfy
    device = CanaryFortiOS()
    base = tmp_path / "mcp"
    runtime = make_fortios_runtime(base, device)
    enrolled(runtime, "lab", notifier, base)
    enrollment.run(runtime, "lab", "192.0.2.254/32")
    monkeypatch.setattr(mcp_server, "_CONFIGURATION", runtime.config)
    monkeypatch.setattr(mcp_server, "build_runtime", lambda config: runtime)

    def call(name, arguments):
        async def run():
            async with fastmcp.Client(mcp_server.mcp) as client:
                result = await client.call_tool(name, arguments, raise_on_error=False)
                return json.dumps([result.structured_content, [getattr(item, "text", "") for item in result.content]])
        return asyncio.run(run())

    def arguments(**fields):
        body = {"device": "lab", "table": "firewall address", "op": "create", "key": "k7c-mcp-host",
                "changes": {"subnet": "192.0.2.40/32", "comment": ATTRIBUTE}, "reason": SECRETS["free text"],
                "user_request": SECRETS["free text"], "request_id": "k7c-mcp-0001"}
        body.update(fields)
        return body

    def approved(preview, body):
        # every apply carries the plan_sha256 of the preview of the same change; a refused preview has none, and
        # the apply then meets the same refusal before a (well-formed) hash is compared
        return dict(body, expected_plan_sha256=(json.loads(preview)[0] or {}).get("plan_sha256") or "0" * 64)

    answers = [call("admin_doctor", {"device": "lab"}), call("admin_preview", arguments())]
    answers += [call("admin_apply", approved(answers[1], arguments())),
                call("admin_status", {"request_id": "k7c-mcp-0001"})]
    update = arguments(op="update", key="spare-host", changes={"comment": ATTRIBUTE}, request_id="k7c-mcp-0002")
    ahead = call("admin_preview", update)
    device.drop_comment = True
    answers.append(call("admin_apply", approved(ahead, update)))
    device.drop_comment = False
    delete = arguments(op="delete", key="srv-web", changes={}, request_id="k7c-mcp-0003")
    answers.append(call("admin_apply", approved(call("admin_preview", delete), delete)))
    device.object_secret = True
    answers.append(call("admin_preview", arguments(op="update", key="spare-host", changes={"comment": "x"},
                                                   request_id="k7c-mcp-0004")))
    answers.append(call("admin_apply", approved(answers[6], arguments(op="update", key="spare-host",
                                                                      changes={"comment": "x"},
                                                                      request_id="k7c-mcp-0005"))))
    device.unreadable = True
    answers.append(call("admin_doctor", {"device": "lab"}))
    # the unreadable device refuses before any plan exists, so the well-formed hash is never compared
    answers.append(call("admin_apply", dict(arguments(key="k7c-mcp-host2", request_id="k7c-mcp-0006"),
                                            expected_plan_sha256="0" * 64)))
    assert '"confirmed"' in answers[2] and '"prediction mismatch"' in answers[4] and "passwd" in answers[7]
    texts = collected(tmp_path, ("answers", "\n".join(answers)), ("notifications", notification_texts(server)))
    assert leaks(texts, SECRETS) == []


def test_offline_plan_and_verify_print_no_secret(tmp_path, capsys):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    device = CanaryFortiOS()
    clean = inputs / "fortios.conf"
    clean.write_text(device.snapshot())
    device.object_secret = True
    dirty = inputs / "fortios-object-secret.conf"
    dirty.write_text(device.snapshot())
    broken = inputs / "fortios-broken.conf"
    text = clean.read_text()
    broken.write_text(text[:text.index(SECRETS["fortios certificate private key"]) + 4])
    exos = inputs / "exos.conf"
    exos.write_text(CanaryExos().snapshot())
    requests = {}
    for name, fields in {
        "update": {"op": "update", "key": "spare-host", "changes": {"comment": ATTRIBUTE}},
        "delete": {"op": "delete", "key": "srv-web", "changes": {}},
        "vlan": {"table": "vlan", "key": "guest", "changes": {"tag": 3999, "description": ATTRIBUTE}},
    }.items():
        requests[name] = inputs / ("%s.json" % name)
        requests[name].write_bytes(request_bytes(reason=SECRETS["free text"], user_request=SECRETS["free text"], **fields))
    outputs = []

    def run(*argv):
        code = cli.main([str(item) for item in argv])
        printed = capsys.readouterr()
        outputs.append(printed.out + printed.err)
        return code, printed.out

    code, plan = run("plan", "--platform", "fortios", "--snapshot", clean, "--request", requests["update"])
    assert code == 0
    (tmp_path / "plan.json").write_text(plan)
    assert run("plan", "--platform", "fortios", "--snapshot", dirty, "--request", requests["update"])[0] == cli.EXIT_REJECTED
    assert "passwd" in outputs[-1]
    assert run("plan", "--platform", "fortios", "--snapshot", clean, "--request", requests["delete"])[0] == cli.EXIT_REJECTED
    assert run("plan", "--platform", "fortios", "--snapshot", broken, "--request", requests["update"])[0] == cli.EXIT_REJECTED
    # the cut-off secret is refused at the input boundary, without any of its text
    assert "snapshot_secret_unredacted" in outputs[-1]
    assert run("verify", "--plan", tmp_path / "plan.json", "--snapshot", dirty, "--expect", "before")[0] == cli.EXIT_MISMATCH
    assert run("verify", "--plan", tmp_path / "plan.json", "--snapshot", clean, "--expect", "before")[0] == 0
    assert run("plan", "--platform", "exos", "--firmware", FIRMWARE, "--snapshot", exos, "--request", requests["vlan"])[0] == 0
    assert run("plan", "--platform", "exos", "--snapshot", exos, "--request", requests["vlan"])[0] == cli.EXIT_REJECTED
    texts = collected(tmp_path, ("outputs", "\n".join(outputs)))
    assert leaks(texts, SECRETS) == []


def closed_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@pytest.mark.parametrize("mode", [0o600, 0o644])
def test_vault_secrets_stay_out_of_refusals_of_the_real_device_access(tmp_path, capsys, mode):
    inputs = tmp_path / "inputs"
    inputs.mkdir()
    vault = inputs / "vault.json"
    vault.write_text(json.dumps({"version": 2, "credentials": {
        "rw": {"kind": "password", "login": "netops-rw", "value": SECRETS["vault password"]},
        "ro": {"kind": "ssh-key", "login": "netops-check",
               "value": f"{_PEM_BEGIN} OPENSSH PRIVATE KEY-----\n%s\n-----END OPENSSH PRIVATE KEY-----\n"
                        % SECRETS["vault private key"]},
    }}))
    vault.chmod(mode)
    config = inputs / "admin.json"
    config.write_text(json.dumps({"version": 1, "state_dir": str(tmp_path / "state"),
                                  "audit_file": str(tmp_path / "audit" / "audit.jsonl"), "devices": {"lab": {
                                      "platform": "fortios", "address": "127.0.0.1", "port": closed_port(),
                                      "host_key_fingerprint": "SHA256:" + "A" * 43, "vault": str(vault),
                                      "credential": "rw", "check_credential": "ro"}}}))
    request = inputs / "request.json"
    request.write_bytes(request_bytes(reason=SECRETS["free text"], user_request=SECRETS["free text"]))
    outputs = []
    for argv in (["doctor", "--config", config, "--device", "lab"],
                 ["preview", "--config", config, "--device", "lab", "--request", request],
                 # a well-formed hash lets apply reach the (closed) device port like preview does
                 ["apply", "--config", config, "--device", "lab", "--request", request,
                  "--expect-plan-sha256", "0" * 64]):
        code = cli.main([str(item) for item in argv])
        printed = capsys.readouterr()
        outputs.append(printed.out + printed.err)
        assert code in (cli.EXIT_NOT_READY, cli.EXIT_REJECTED)
    assert "credentials" in outputs[0]
    texts = collected(tmp_path, ("outputs", "\n".join(outputs)))
    assert leaks(texts, SECRETS) == []


def test_the_detector_finds_every_encoding_of_a_canary():
    for value in SECRETS.values():
        raw = value.encode("utf-8")
        shown = [value, json.dumps({"value": value}), value.replace("/", "\\/"), raw.hex(), raw.hex().upper(),
                 urllib.parse.quote(value, safe=""), urllib.parse.quote_plus(value)]
        for shift in range(3):
            shown.append(base64.b64encode(b"ab"[:shift] + raw + b"tail").decode("ascii"))
            shown.append(base64.urlsafe_b64encode(b"xy"[:shift] + raw).decode("ascii"))
        for text in shown:
            assert leaks({"probe": "before %s after" % text}, {"canary": value}) == [("canary", "probe")], text
    assert leaks({"probe": "nothing here"}, SECRETS) == []
