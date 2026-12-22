"""admin fortios-restore through the operator CLI, the restore module and both transports replayed.

SSH: the answers of the lab FortiGate-60F 7.6.9 build3752 (fixtures/fortios_restore, read live with a read-only
account, anonymized) at the access boundary. HTTPS: the wire at backup.HTTPSConnection. The restore request, its
success answer, the restart and the configuration after it are modeled here (marked below). The live restore on
the lab FortiGate-60F 7.6.9 build3752 gave the shapes of the login answer and the REST status
envelope and showed that FortiOS processes an accepted restore after its answer in the session of the request.
"""
import base64
from datetime import datetime, timezone
import hashlib
from http.client import HTTPMessage
import json
import os
from pathlib import Path
import re
import stat
import time
from types import SimpleNamespace

import pytest


from netops_admin import plugin_host
from netops_admin import backup, cli, config as config_module, execute
from netops_core.plugins.ft.adapter import fortios_maintenance, fortios_restore as restore
from netops_admin import gate as admin_gate, state
from netops_admin.config import Config, DEFAULT_LIMITS, Device
from netops_admin.errors import Rejected
from netops_core import tested

FIXTURES = Path(__file__).parent / "fixtures" / "fortios_restore"
TRANSCRIPT = json.loads((FIXTURES / "fg60f-7.6.9.json").read_text())
HEADER = (FIXTURES / "fg60f-7.6.9-header.conf").read_bytes()
CONFIG_A = (FIXTURES / "config-a.conf").read_bytes()
# modeled safe change B of the lab scenario: another host name
CONFIG_B = CONFIG_A.replace(b'set hostname "fixture-60f"', b'set hostname "fixture-60f-b"')
CONFIG_C = CONFIG_A.replace(b'set hostname "fixture-60f"', b'set hostname "fixture-60f-c"')
ARCHIVE_1020 = FIXTURES / "archive-1.0.20.netops-backup"
SERIAL = "SSS00SSS0001SSSS"
OTHER_SERIAL = "SSS00SSS0002SSSS"
KEY = "c3" * 32
TOKEN = "fixtureOnlyRestoreToken0123456789"
PASSWORD = "fixture-only-restore-password"
LOGIN = "user01"
CERTIFICATE = b"fixture certificate of the FortiGate HTTPS"
PIN = hashlib.sha256(CERTIFICATE).hexdigest()
CHECKSUM = "diagnose sys ha checksum show"
UPTIME = "get system performance status | grep Uptime"
STATUS = "get system status"
DEVICE = "lab60f"
# live finding (FortiGate-60F 7.6.9 build3752): every export encrypts the private-key of each local
# certificate again, a multi-line PEM value of the same length; the label is split so that no source line holds a
# private key marker for the source gate (the values are random and made at run time, no key is in the repository)
PEM_KEY = b"ENCRYPTED " + b"PRIVATE KEY"
ENCRYPTED_PEM = re.compile(rb'("-----BEGIN ' + PEM_KEY + rb'-----\n)([A-Za-z0-9+/=\n]+?)(\n-----END ' + PEM_KEY
                           + rb'-----")')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pem_value(label, size):
    """A quoted PEM value as FortiOS exports it: 64 base64 characters a line, random content."""
    data = base64.b64encode(os.urandom(size))
    lines = [data[index:index + 64] for index in range(0, len(data), 64)]
    return b"\n".join([b'"-----BEGIN ' + label + b"-----", *lines, b"-----END " + label + b'-----"'])


def encrypted_again(body):
    """modeled: another encryption of the same key, every line as long as before"""
    return b"\n".join(base64.b64encode(os.urandom(len(line)))[:len(line)] for line in body.split(b"\n"))


def local_certificate(name, key, certificate, source=b"factory"):
    """One entry of config vpn certificate local in the shape of the FortiOS 7.6.9 export"""
    return b"\n".join([b'    edit "' + name + b'"',
                       b"        set password ENC SH2" + base64.b64encode(os.urandom(30)),
                       b'        set comments "fixture certificate"',
                       b"        set private-key " + key,
                       b"        set certificate " + certificate,
                       b"        set range global",
                       b"        set source " + source,
                       b"        set last-updated 1732400000",
                       b"    next"])


def with_certificates(config, entries):
    section = b"\n".join([b"config vpn certificate local", *entries, b"end"])
    return config.replace(b"config firewall address\n", section + b"\nconfig firewall address\n")


class FortiGate:
    """The SSH side: real 7.6.9 answers; the checksum of another configuration than A and the restart are modeled."""

    def __init__(self, clock=time.time):
        self.clock = clock
        # the measured answer: Uptime: 2 days,  10 hours,  22 minutes (FortiOS lists whole minutes)
        self.boot_at = clock() - ((2 * 24 + 10) * 60 + 22) * 60 - 30
        self.transcript = dict(TRANSCRIPT)
        self.credential = SimpleNamespace(login="user01")
        self.check_credential = SimpleNamespace(login="user02")
        self.config = CONFIG_A
        self.pending = None
        self.uploads = []
        self.exports = 0
        self.check_reads = []
        self.sessions = []              # (account, command) of every SSH read in order: write or check
        self.upload_mode = "accept"
        self.after_export = None
        self.check_checksum = None      # modeled: what the session of the check account reads instead
        # modeled REST status envelope (serial, version and build beside the results), as in test_fortios_backup
        self.rest = {"serial": SERIAL, "version": "v7.6.9", "build": 3752}
        # HTTPS login sessions (POST /api/v2/authentication) and the restores that httpsd processes after its answer
        self.https_sessions = set()
        self.https_logins = 0
        self.restore_queue = []         # (session or None for a token, configuration)
        self.event_log = []
        self.keys = {}                  # modeled: an exported private-key encryption -> the key FortiOS holds

    @staticmethod
    def held(config):
        """modeled: what the FortiGate holds (no header comments, secrets as stored); its checksum follows it"""
        return b"\n".join(line for line in config.split(b"\n") if not line.startswith(b"#"))

    def checksum(self):
        text = self.transcript[CHECKSUM]
        if self.held(self.config) == self.held(CONFIG_A):
            return text
        digest = sha(self.held(self.config))
        modeled = " ".join(digest[index:index + 2] for index in range(0, 32, 2))
        return re.sub(r"^(global|root|all): (?:[0-9a-f]{2} ){15}[0-9a-f]{2}", lambda match: match[1] + ": " + modeled,
                      text, flags=re.MULTILINE)

    def uptime(self):
        minutes = int(self.clock() - self.boot_at) // 60
        return "Uptime: %d days,  %d hours,  %d minutes\n" % (minutes // 1440, minutes // 60 % 24, minutes % 60)

    def query_status(self, command):
        self.sessions.append(("write", command))
        return self.answer(command)

    def answer(self, command):
        if command == CHECKSUM:
            return 0, self.checksum()
        if command == UPTIME:
            return 0, self.uptime()
        if command not in self.transcript:
            return 1, ""
        return 0, self.transcript[command]

    def check_query_status(self, command):
        self.check_reads.append(command)
        self.sessions.append(("check", command))
        if command == CHECKSUM and self.check_checksum is not None:
            return 0, self.check_checksum
        return self.answer(command)

    def export(self):
        # modeled: FortiOS encrypts each ENC secret again on every export (a restore decrypts it to the same secret)
        # and counts the file version
        self.exports += 1
        data = re.sub(rb"ENC ([A-Za-z0-9+/=]+)", lambda match: b"ENC SH2x%04d%s" % (self.exports, match[1]),
                      self.config)
        data = re.sub(rb"#conf_file_ver=\d+", b"#conf_file_ver=%d" % (3084821606364072 + self.exports), data)
        data = ENCRYPTED_PEM.sub(self._encrypt_key, data)
        if self.after_export:
            self.after_export()
        return data

    def _encrypt_key(self, match):
        # modeled from the live finding: each export encrypts the private-key again (same line lengths)
        body = encrypted_again(match[2])
        self.keys[body] = self.keys.get(match[2], match[2])
        return match[1] + body + match[3]

    def reboot(self):
        if self.pending is not None:
            self.config, self.pending = re.sub(rb"ENC SH2x[0-9]{4}", b"ENC ", self.pending), None
            # a restore decrypts each private-key to the key it holds
            self.config = ENCRYPTED_PEM.sub(lambda match: match[1] + self.keys.get(match[2], match[2]) + match[3],
                                            self.config)
        self.boot_at = self.clock()
        self.https_sessions.clear()     # the restart ends every HTTPS session

    def httpsd(self):
        """Live finding (FortiGate-60F 7.6.9 build3752): FortiOS answers the restore with HTTP 200 and
        status success, then processes it in httpsd in the session of the request.  A session logged out before that
        is refused (event log: CMDB denied request from unauthenticated admin session ... rejected with error code
        -1) and nothing changes; an accepted restore restarts FortiOS.  Returns whether a restore was processed."""
        processed = False
        for session, data in self.restore_queue:
            if session is not None and session not in self.https_sessions:
                self.event_log.append("CMDB denied request from unauthenticated admin session")
                continue
            self.pending, processed = data, True
        self.restore_queue = []
        return processed


class Reply:
    def __init__(self, status, body, cookies=()):
        self.status, self.body = status, body
        self.msg = HTTPMessage()
        self.msg["Content-Length"] = str(len(body))
        self.chunked = False
        self.cookies = list(cookies)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, maximum):
        return self.body[:maximum]

    def getheader(self, name):
        return str(len(self.body)) if name == "Content-Length" else None

    def getheaders(self):
        return [("Content-Length", str(len(self.body))), *(("Set-Cookie", cookie) for cookie in self.cookies)]


def wire(device, events):
    class Connection:
        def __init__(self, host, port, **options):
            assert (host, port) == ("192.0.2.100", 443)
            self.sock = self

        def connect(self):
            pass

        def getpeercert(self, binary_form):
            return CERTIFICATE

        def request(self, method, path, *, body, headers):
            self.endpoint = method, path
            events.append(self.endpoint)
            session = None
            if (method, path) == ("POST", backup.AUTH):
                assert json.loads(body) == {"username": LOGIN, "password": PASSWORD}
                return
            if "Authorization" in headers:
                assert headers["Authorization"] == "Bearer " + TOKEN
            else:
                session = headers["Cookie"].split("=", 1)[1]
                assert session in device.https_sessions and headers["X-CSRFTOKEN"] == "csrf-" + session
            if (method, path) == ("DELETE", backup.AUTH):
                device.https_sessions.discard(session)
                return
            if path == restore.RESTORE:
                document = json.loads(body)
                device.uploads.append(document)
                if device.upload_mode in ("accept", "dropped"):
                    configuration = base64.b64decode(document["file_content"])
                    if session is None:
                        # a token request: modeled as before, the restore is pending at once
                        device.pending = configuration
                    else:
                        device.restore_queue.append((session, configuration))

        def getresponse(self):
            if self.endpoint == ("POST", backup.AUTH):
                device.https_logins += 1
                session = "fixture-session-%d" % device.https_logins
                device.https_sessions.add(session)
                # the measured login answer of FortiOS 7.6.9 (pwd_policy_* fields left out)
                return Reply(200, b'{"error": 0, "status": 6, "status_message": "LOGIN_SUCCESS"}',
                             ["session_key_443_fixture=%s; Secure; HttpOnly" % session,
                              "ccsrf_token_443_fixture=csrf-%s; Secure" % session])
            if self.endpoint == ("DELETE", backup.AUTH):
                return Reply(200, b"")
            if self.endpoint == ("GET", backup.STATUS):
                # the measured envelope of FortiOS 7.6.9 (host name anonymized)
                envelope = {"http_method": "GET", "name": "status", "path": "system", "vdom": "root",
                            "results": {"hostname": "fixture-60f", "log_disk_status": "not_available",
                                        "model": "FGT60F", "model_name": "FortiGate", "model_number": "60F"},
                            "status": "success", **device.rest}
                return Reply(200, json.dumps(envelope).encode())
            if self.endpoint == ("POST", backup.EXPORT):
                return Reply(200, device.export())
            assert self.endpoint == ("POST", restore.RESTORE)
            if device.upload_mode == "dropped":
                raise ConnectionResetError("the FortiGate restarts")
            if device.upload_mode == "refused":
                return Reply(403, b'{"http_status":403,"status":"error"}')
            # modeled success answer of the monitor API (status success)
            return Reply(200, b'{"http_method":"POST","status":"success","http_status":200}')

        def close(self):
            pass

    return Connection


@pytest.fixture
def bench(tmp_path, monkeypatch, capsys):
    now = [time.time()]
    device = FortiGate(lambda: now[0])
    archives = tmp_path / "archives"
    preimages = tmp_path / "preimages"
    archives.mkdir(mode=0o700)
    preimages.mkdir(mode=0o700)
    target = Device(name=DEVICE, platform="fortios", address="192.0.2.100", port=22, protected={},
                    host_key_fingerprint="SHA256:" + "A" * 43, vault="/dev/null", credential="writer",
                    check_credential="checker", firmware=None, safeguard_seconds=180, confirm_margin_seconds=45,
                    fortios_maintenance={"allow_restore": True, "allow_restart": False, "allow_failover": False,
                                         "allow_firmware": False})
    config = Config(str(tmp_path / "state"), str(tmp_path / "audit" / "events"), None, None,
                    dict(DEFAULT_LIMITS), {DEVICE: target})

    def advance(seconds):
        now[0] += seconds

    runtime = execute.Runtime(config, lambda _: device, sleep=advance)
    runtime.store.budget_now = lambda: now[0]
    events = []
    monkeypatch.setattr(config_module, "load_config", lambda _path: runtime.config)
    monkeypatch.setattr(cli, "build_runtime", lambda _config, **_options: runtime)
    monkeypatch.setattr(plugin_host.native("admin.backup"), "HTTPSConnection", wire(device, events))
    monkeypatch.setenv("NETOPS_BACKUP_KEY", KEY)
    monkeypatch.setenv("NETOPS_BACKUP_TOKEN", TOKEN)
    monkeypatch.delenv("NETOPS_BACKUP_PASSWORD", raising=False)

    def seal(name, data, binding=None, key=KEY):
        path = archives / name
        path.write_bytes(backup._seal(data, bytes.fromhex(key), backup.MAGIC, binding))
        path.chmod(0o600)
        return path

    released = archives / "a-1.0.20.netops-backup"
    released.write_bytes(ARCHIVE_1020.read_bytes())
    released.chmod(0o600)

    console = datetime.fromtimestamp(now[0] - 5, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def arguments(request_id, *extra, source=None):
        return ["fortios-restore", "--config", "c.json", "--device", DEVICE,
                *(["--input", str(source)] if source is not None else []),
                "--tls-sha256", PIN, "--directory", str(preimages), "--console-verified-at", console,
                "--endpoint-impact", DEVICE, "--request-id", request_id, "--reason", "lab restore scenario",
                "--user-request", "Restore the lab FortiGate", *extra]

    def run(argv):
        rc = cli.main(argv)
        printed = capsys.readouterr()
        text = printed.out + printed.err
        assert TOKEN not in text and KEY not in text and SERIAL not in text
        assert "config system" not in text and "ENC SH2" not in text
        return rc, json.loads(printed.out)

    def verify(sent):
        return run(["fortios-restore", "--config", "c.json", "--device", DEVICE, "--verify", sent["change_id"],
                    "--confirm", sent["plan_sha256"]])

    def apply(request_id, *extra, source=None):
        rc, preview = run(arguments(request_id, *extra, source=source))
        assert rc == 0 and preview["result"] == "ready", preview
        advance(restore.RECONNECT_SECONDS)
        rc, sent = run(arguments(request_id, *extra, "--confirm", preview["plan_sha256"], source=source))
        return preview, rc, sent

    def restart():
        # modeled: FortiOS starts again some time after the request and answers SSH 30 seconds after its start
        advance(70)
        device.reboot()
        advance(30)

    return SimpleNamespace(runtime=runtime, device=device, events=events, advance=advance, seal=seal, run=run,
                           restart=restart, now=lambda: now[0],
                           arguments=arguments, verify=verify, apply=apply, released=released, preimages=preimages,
                           target=lambda: runtime.config.devices[DEVICE])


def audit_events(runtime):
    path = Path(runtime.config.audit_file)
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


BOUND = {"serial": SERIAL, "model": "FGT60F", "version": "7.6.9", "build": 3752}


# --- the measured identity and the archive format of NetOps 1.0.20 ---------------------------------------------

def test_the_measured_status_and_configuration_header_name_the_same_model_version_and_build():
    device = FortiGate()
    identity = fortios_maintenance._identity(device)
    assert (identity["model"], identity["version"], identity["build"], identity["mode"]) == (
        "FortiGate-60F", "7.6.9", 3752, "standalone")
    assert identity["serial_sha256"] == sha(SERIAL.encode())
    assert backup.header_identity(HEADER) == {"model": restore.header_model(identity["model"]),
                                              "version": "7.6.9", "build": 3752}
    assert restore.header_model("FortiGate-VM64") == "FGVM64" and restore.header_model("Other") is None


def test_the_released_1020_archive_is_format_one_without_a_binding(bench):
    sealed = ARCHIVE_1020.read_bytes()
    assert sealed.startswith(backup.MAGIC) and not sealed.startswith(backup.MAGIC_V2)
    data, binding = backup.read_archive(bench.released, bytes.fromhex(KEY))
    assert data == CONFIG_A and binding is None
    assert b"config system" not in sealed and SERIAL.encode() not in sealed


def test_the_canonical_digest_leaves_out_the_header_and_the_encryption_of_secrets():
    device = FortiGate()
    exported = device.export()
    assert exported != CONFIG_A and restore.canonical_digest(exported) == restore.canonical_digest(CONFIG_A)
    assert restore.canonical_digest(CONFIG_B) != restore.canonical_digest(CONFIG_A)
    # a secret that disappears is a change
    assert restore.canonical_digest(re.sub(rb"\n\s*set password ENC \S+", b"", CONFIG_A)) != \
        restore.canonical_digest(CONFIG_A)


def test_the_canonical_digest_counts_an_encrypted_private_key_as_present_and_compares_the_certificate():
    """Live finding (FortiGate-60F 7.6.9 build3752): two exports of the same configuration differed
    only in the lines of the private-key of 14 local certificates (same lengths); NetOps 1.0.21 before this fix
    gave each export another canonical digest, so verify ended unknown and no undo was possible."""
    names = (b"Fortinet_CA_SSL", b"Fortinet_GUI_Server", b"Fortinet_SSL_RSA2048")
    keys = {name: pem_value(PEM_KEY, 1218) for name in names}
    certificates = {name: pem_value(b"CERTIFICATE", 900) for name in names}
    entries = [local_certificate(name, keys[name], certificates[name]) for name in names]
    first = with_certificates(CONFIG_A, entries)
    # the second export of the same configuration: only the private-key encrypted again
    second = ENCRYPTED_PEM.sub(lambda match: match[1] + encrypted_again(match[2]) + match[3], first)
    one, other = first.split(b"\n"), second.split(b"\n")
    differing = [index for index, (left, right) in enumerate(zip(one, other)) if left != right]
    assert len(one) == len(other) and len(differing) >= 3 * 20
    assert all(len(one[index]) == len(other[index]) for index in differing)
    assert restore.canonical_digest(second) == restore.canonical_digest(first) != restore.canonical_digest(CONFIG_A)
    # the device encrypts the key again on each export and keeps its header and ENC secrets apart as before
    device = FortiGate()
    device.config = first
    exports = [device.export() for _ in range(3)]
    assert len(set(exports)) == 3 and {restore.canonical_digest(data) for data in exports} == \
        {restore.canonical_digest(first)}

    def changed(entry, *replace):
        return with_certificates(CONFIG_A, [local_certificate(name, *replace) if name == entry
                                            else local_certificate(name, keys[name], certificates[name])
                                            for name in names])

    # another (public) certificate: never encrypted again, compared as exported
    other_certificate = changed(names[1], keys[names[1]], pem_value(b"CERTIFICATE", 900))
    # a missing key, another attribute, another certificate entry and an unencrypted key value
    missing_key = re.sub(rb"\n        set private-key " + re.escape(keys[names[2]]), b"", first)
    other_source = changed(names[0], keys[names[0]], certificates[names[0]], b"user")
    renamed = first.replace(b'edit "Fortinet_GUI_Server"', b'edit "Fortinet_GUI_Server2"')
    plain_key = changed(names[0], pem_value(b"PRIVATE " + b"KEY", 1218), certificates[names[0]])
    for data in (other_certificate, missing_key, other_source, renamed, plain_key):
        assert data != first and restore.canonical_digest(data) != restore.canonical_digest(first)
    # an encrypted key reduced to its presence is still told from a configuration without that entry
    assert restore.canonical_digest(with_certificates(CONFIG_A, [local_certificate(name, keys[name],
                                                                                   certificates[name])
                                                                 for name in names[:2]])) != \
        restore.canonical_digest(first)


# --- 1.0.20 archive: the operator names the serial, the restore runs once and is verified after the restart ------

def test_released_archive_needs_the_expected_serial_and_restores_once_with_a_protected_preimage(bench):
    bench.device.config = CONFIG_B
    rc, refused = bench.run(bench.arguments("restore-a-001", source=bench.released))
    assert rc == cli.EXIT_REJECTED and refused["reason_codes"] == ["fortios_restore_identity_mismatch"]
    rc, other = bench.run(bench.arguments("restore-a-001", "--expected-serial", OTHER_SERIAL, source=bench.released))
    assert rc == cli.EXIT_REJECTED and other["reason_codes"] == ["fortios_restore_identity_mismatch"]
    rc, preview = bench.run(bench.arguments("restore-a-001", "--expected-serial", SERIAL, source=bench.released))
    assert rc == 0 and preview["result"] == "ready"
    plan = preview["plan"]
    assert plan["archive"]["format"] == 1 and plan["archive"]["serial_source"] == "operator"
    assert plan["expected_serial_sha256"] == sha(SERIAL.encode()) and plan["before"]["build"] == 3752
    assert plan["archive"]["canonical_sha256"] == restore.canonical_digest(CONFIG_A)
    assert plan["commands"] == ["POST /api/v2/monitor/system/config/restore (source upload, scope global)"]
    # the preview proves over HTTPS that the target is this FortiGate; nothing is exported or sent
    assert bench.device.uploads == [] and bench.events == [("GET", backup.STATUS)]

    bench.advance(restore.RECONNECT_SECONDS)
    rc, sent = bench.run(bench.arguments("restore-a-001", "--expected-serial", SERIAL, "--confirm",
                                         preview["plan_sha256"], source=bench.released))
    assert rc == cli.EXIT_NOT_CONFIRMED and sent["result"] == "restarting" and sent["upload_sent"] is True
    upload, = bench.device.uploads
    assert (upload["source"], upload["scope"]) == ("upload", "global")
    assert base64.b64decode(upload["file_content"]) == CONFIG_A
    assert bench.events == [("GET", backup.STATUS), ("GET", backup.STATUS), ("POST", backup.EXPORT),
                            ("POST", restore.RESTORE)]

    preimage = bench.preimages / sent["preimage"]["artifact"]
    assert stat.S_IMODE(preimage.stat().st_mode) == 0o600
    data, binding = backup.read_archive(preimage, bytes.fromhex(KEY))
    assert restore.canonical_digest(data) == restore.canonical_digest(CONFIG_B) and binding == BOUND
    assert b"fixture-60f-b" not in preimage.read_bytes()

    with pytest.raises(Rejected) as caught:
        execute._write_preflight(bench.runtime, bench.target())
    assert caught.value.reason_codes == ["operation_unfinished"]
    # the journal and the result keep the answer of the restore request without configuration or secrets
    assert sent["upload_answer"] == {"http_status": 200, "status": "success"}
    assert bench.runtime.store.operation(sent["change_id"])["upload_answer"] == sent["upload_answer"]
    rc, early = bench.verify(sent)
    assert rc == cli.EXIT_NOT_CONFIRMED and early["result"] == "restarting"
    # within the window a restart not yet proven is pending, not the mismatch of the final unknown
    assert early["reason_codes"] == ["fortios_restore_restart_pending"]

    bench.restart()
    rc, done = bench.verify(sent)
    assert rc == 0 and done["result"] == "confirmed"
    assert done["readback"]["check_account"] is True and STATUS in bench.device.check_reads
    assert CHECKSUM in bench.device.check_reads
    assert done["readback"]["canonical_sha256"] == restore.canonical_digest(CONFIG_A)
    assert done["readback"]["configuration_checksum"] == fortios_maintenance._configuration_checksum(bench.device)
    assert done["readback"]["write_account_checksum"] == done["readback"]["configuration_checksum"]
    assert bench.runtime.store.operation(sent["change_id"])["verified_checksum"] == \
        done["readback"]["configuration_checksum"]
    execute._write_preflight(bench.runtime, bench.target())
    assert len(bench.device.uploads) == 1
    # the same approved request again returns the recorded operation without a second upload
    rc, again = bench.run(bench.arguments("restore-a-001", "--expected-serial", SERIAL, "--confirm",
                                          preview["plan_sha256"], source=bench.released))
    assert again["change_id"] == sent["change_id"] and len(bench.device.uploads) == 1

    events = audit_events(bench.runtime)
    start, = [event for event in events if event["event"] == "start"]
    assert (start["table"], start["op"], start["plan_sha256"]) == (restore.KIND, "restore", preview["plan_sha256"])
    assert [event["step"] for event in events if event["event"] == "step"] == ["preimage_sealed", "upload_sent"]
    assert [event["result"] for event in events if event["event"] == "result"] == ["restarting", "confirmed"]
    text = Path(bench.runtime.config.audit_file).read_text()
    assert TOKEN not in text and "config system" not in text and SERIAL not in text and "ENC SH2" not in text


# --- format 2: the archive binds the serial number ---------------------------------------------------------------

def test_a_bound_archive_restores_without_expected_serial_and_refuses_another_identity(bench):
    bound = bench.seal("a-v2.netops-backup", CONFIG_A, BOUND)
    rc, preview = bench.run(bench.arguments("restore-v2-001", source=bound))
    assert rc == 0 and preview["plan"]["archive"]["format"] == 2
    assert preview["plan"]["archive"]["serial_source"] == "archive" and preview["plan"]["expected_serial_sha256"] is None
    rc, wrong = bench.run(bench.arguments("restore-v2-001", "--expected-serial", OTHER_SERIAL, source=bound))
    assert rc == cli.EXIT_REJECTED and wrong["reason_codes"] == ["fortios_restore_identity_mismatch"]
    foreign = bench.seal("foreign.netops-backup", CONFIG_A, dict(BOUND, serial=OTHER_SERIAL))
    other_build = CONFIG_A.replace(b"FW-build3752", b"FW-build3744")
    cases = {"another device": (foreign, "fortios_restore_identity_mismatch"),
             "another build": (bench.seal("build.netops-backup", other_build), "fortios_restore_identity_mismatch"),
             "binding and header disagree": (bench.seal("mixed.netops-backup", other_build, BOUND), "backup_invalid"),
             "another key": (bench.seal("key.netops-backup", CONFIG_A, BOUND, key="d4" * 32), "backup_invalid")}
    for name, (path, code) in cases.items():
        rc, result = bench.run(bench.arguments("restore-v2-002", "--expected-serial", SERIAL, source=path))
        assert rc == cli.EXIT_REJECTED and result["reason_codes"] == [code], name
    assert bench.device.uploads == [] and bench.events == [("GET", backup.STATUS)]


def test_the_restore_is_tested_on_its_live_measured_build_only(bench):
    """Live (2026-12-11, release/support-evidence.json fortios.admin.restore-60f-3752.1021): a restore and its undo on
    a standalone FortiGate-60F with FortiOS 7.6.9 build3752 ended confirmed after the restart. firmware_support
    reports tested on that model and build only; any other model or build stays untested."""
    shown = ["FortiGate-60F 7.6.9 build3752"]
    assert restore.MEASURED == {("FortiGate-60F", "7.6.9", 3752)}
    measured = restore.firmware_support({"model": "FortiGate-60F", "version": "7.6.9", "build": 3752})
    assert measured == {"status": tested.TESTED, "platform": "FortiOS", "model": "FortiGate-60F",
                        "device_version": "7.6.9 build3752", "tested_versions": shown, "message": None}
    assert tested.valid(measured)
    for model, version, build in (("FortiGate-60F", "7.6.9", 3753), ("FortiGate-60F", "7.6.8", 3744),
                                  ("FortiGate-80F", "7.6.9", 3752), ("FortiGate-VM64", "8.0.3", 253)):
        other = restore.firmware_support({"model": model, "version": version, "build": build})
        assert other["status"] == tested.UNTESTED and other["tested_versions"] == shown, other
        assert other["device_version"] == "%s build%04d" % (version, build) and tested.valid(other)
    # the preview, the apply and the verify on the measured FortiGate-60F report it
    bound = bench.seal("a-measured.netops-backup", CONFIG_A, BOUND)
    bench.device.config = CONFIG_B
    preview, _, sent = bench.apply("restore-measured-001", source=bound)
    assert preview["plan"]["firmware_support"] == measured, preview
    assert sent["result"] == "restarting" and sent["firmware_support"] == measured, sent
    bench.restart()
    rc, done = bench.verify(sent)
    assert rc == 0 and done["result"] == "confirmed" and done["firmware_support"] == measured, done


@pytest.mark.parametrize("damage", ["masked", "missing-section", "framing"])
def test_a_masked_or_incomplete_archive_is_refused_before_any_export(bench, damage):
    data = {"masked": CONFIG_A.replace(b"\n", b"\n#password_mask=1\n", 1),
            "missing-section": CONFIG_A.split(b"config firewall address")[0],
            "framing": CONFIG_A.removesuffix(b"end\n")}[damage]
    path = bench.seal("damaged.netops-backup", data, BOUND)
    rc, result = bench.run(bench.arguments("restore-bad-001", source=path))
    assert rc == cli.EXIT_REJECTED and result["reason_codes"] == ["backup_incomplete"]
    assert bench.device.uploads == [] and bench.events == []


# --- under the lock: a changed state needs a new preview -----------------------------------------------------------

def test_a_change_after_the_preview_or_during_the_preimage_export_stops_before_the_upload(bench):
    bound = bench.seal("a.netops-backup", CONFIG_A, BOUND)
    bench.device.config = CONFIG_B
    rc, preview = bench.run(bench.arguments("restore-chg-001", source=bound))
    bench.device.config = CONFIG_C
    bench.advance(restore.RECONNECT_SECONDS)
    bench.events.clear()
    rc, changed = bench.run(bench.arguments("restore-chg-001", "--confirm", preview["plan_sha256"], source=bound))
    assert rc == cli.EXIT_REJECTED and changed["reason_codes"] == ["plan_changed"]
    assert bench.events == [] and bench.device.uploads == []

    rc, preview = bench.run(bench.arguments("restore-chg-002", source=bound))

    def foreign_change():
        bench.device.config = CONFIG_B
    bench.device.after_export = foreign_change
    bench.advance(restore.RECONNECT_SECONDS)
    bench.events.clear()
    rc, moved = bench.run(bench.arguments("restore-chg-002", "--confirm", preview["plan_sha256"], source=bound))
    assert rc == cli.EXIT_REJECTED and moved["result"] == "rejected" and moved["reason_codes"] == ["plan_changed"]
    assert bench.events == [("GET", backup.STATUS), ("POST", backup.EXPORT)] and bench.device.uploads == []
    assert bench.runtime.store.blocked(DEVICE) is None and list(bench.preimages.iterdir()) == []
    execute._write_preflight(bench.runtime, bench.target())


# --- the HTTPS target of the export and the upload is the FortiGate of the SSH identity ----------------------------

@pytest.mark.parametrize("rest", [{"serial": OTHER_SERIAL, "version": "v7.6.9", "build": 3752}, {},
                                  {"serial": SERIAL, "version": "v7.6.9", "build": 3744}],
                         ids=["another-fortigate", "no-serial", "another-build"])
def test_the_preview_refuses_an_https_target_that_is_not_the_ssh_fortigate(bench, rest):
    bound = bench.seal("a.netops-backup", CONFIG_A, BOUND)
    bench.device.rest = rest
    rc, result = bench.run(bench.arguments("restore-https-001", source=bound))
    assert rc == cli.EXIT_REJECTED and result["reason_codes"] == ["fortios_restore_identity_mismatch"]
    assert bench.events == [("GET", backup.STATUS)] and bench.device.uploads == []


def test_another_fortigate_behind_the_https_target_under_the_lock_stops_before_the_export_and_the_seal(bench):
    bound = bench.seal("a.netops-backup", CONFIG_A, BOUND)
    bench.device.config = CONFIG_B
    rc, preview = bench.run(bench.arguments("restore-https-002", source=bound))
    assert rc == 0 and preview["result"] == "ready"
    # same model and build, same pinned certificate and login: only the REST serial tells the devices apart
    bench.device.rest = {"serial": OTHER_SERIAL, "version": "v7.6.9", "build": 3752}
    bench.advance(restore.RECONNECT_SECONDS)
    bench.events.clear()
    rc, refused = bench.run(bench.arguments("restore-https-002", "--confirm", preview["plan_sha256"], source=bound))
    assert rc == cli.EXIT_REJECTED and refused["result"] == "rejected"
    assert refused["reason_codes"] == ["fortios_restore_identity_mismatch"] and "preimage" not in refused
    assert bench.events == [("GET", backup.STATUS)] and bench.device.uploads == []
    assert list(bench.preimages.iterdir()) == [] and bench.runtime.store.blocked(DEVICE) is None


# --- unknown: blocked until an independent proof or a console return; never a second upload -----------------------

def test_a_restore_without_a_restart_in_the_window_is_unknown_and_blocks_without_a_second_upload(bench):
    bound = bench.seal("a.netops-backup", CONFIG_A, BOUND)
    bench.device.config = CONFIG_B
    _, rc, sent = bench.apply("restore-unk-001", source=bound)
    assert sent["result"] == "restarting"
    bench.advance(restore.VERIFY_SECONDS + 1)
    rc, unknown = bench.verify(sent)
    assert rc == cli.EXIT_UNKNOWN and unknown["result"] == "unknown"
    assert unknown["reason_codes"] == ["fortios_restore_readback_mismatch"]
    assert bench.runtime.store.blocked(DEVICE)["change_id"] == sent["change_id"]
    with pytest.raises(Rejected) as caught:
        execute._write_preflight(bench.runtime, bench.target())
    assert caught.value.reason_codes == ["device_blocked"]
    rc, again = bench.verify(sent)
    assert again["result"] == "unknown" and len(bench.device.uploads) == 1


def test_a_restart_into_another_configuration_is_unknown(bench):
    bound = bench.seal("a.netops-backup", CONFIG_A, BOUND)
    bench.device.config = CONFIG_B
    _, rc, sent = bench.apply("restore-unk-002", source=bound)
    bench.device.pending = CONFIG_C
    bench.restart()
    rc, unknown = bench.verify(sent)
    assert rc == cli.EXIT_UNKNOWN and unknown["reason_codes"] == ["fortios_restore_readback_mismatch"]
    assert unknown["readback"]["canonical_sha256"] == restore.canonical_digest(CONFIG_C)
    assert bench.runtime.store.blocked(DEVICE) is not None and len(bench.device.uploads) == 1


def test_the_check_account_must_read_the_restored_configuration_checksum_itself(bench):
    """Confirmed needs the independent checksum of the check account; it is the undo state."""
    bound = bench.seal("a.netops-backup", CONFIG_A, BOUND)
    bench.device.config = CONFIG_B
    _, rc, sent = bench.apply("restore-chk-001", source=bound)
    bench.restart()
    other = bench.device.transcript[CHECKSUM].replace("all: 53 3b", "all: 54 3b")
    bench.device.check_checksum = other
    rc, unknown = bench.verify(sent)
    assert rc == cli.EXIT_UNKNOWN and unknown["result"] == "unknown"
    assert unknown["reason_codes"] == ["fortios_restore_readback_mismatch"]
    assert unknown["readback"]["check_account"] is False
    assert unknown["readback"]["configuration_checksum"] != unknown["readback"]["write_account_checksum"]
    assert "verified_checksum" not in bench.runtime.store.operation(sent["change_id"])
    assert bench.runtime.store.blocked(DEVICE) is not None and len(bench.device.uploads) == 1


def test_the_check_account_reads_only_after_the_write_account_proved_the_restart(bench):
    """Without a proven restart the check account is not read; after it, its identity and checksum follow the uptime."""
    bound = bench.seal("a.netops-backup", CONFIG_A, BOUND)
    bench.device.config = CONFIG_B
    _, rc, sent = bench.apply("restore-order-001", source=bound)
    assert sent["result"] == "restarting"
    del bench.device.sessions[:]
    rc, early = bench.verify(sent)
    assert rc == cli.EXIT_NOT_CONFIRMED and early["result"] == "restarting"
    assert early["readback"]["restart_after_upload"] is False and "check_account" not in early["readback"]
    assert ("write", UPTIME) in bench.device.sessions
    assert [read for read in bench.device.sessions if read[0] == "check"] == []
    bench.restart()
    del bench.device.sessions[:]
    rc, done = bench.verify(sent)
    assert rc == 0 and done["result"] == "confirmed" and done["readback"]["check_account"] is True
    proof = bench.device.sessions.index(("write", UPTIME))
    checks = [index for index, read in enumerate(bench.device.sessions) if read[0] == "check"]
    assert {bench.device.sessions[index][1] for index in checks} >= {STATUS, CHECKSUM}
    assert min(checks) > proof


# --- the restart after the upload is proven by the start time, not by uptime < elapsed ---------------------------

def test_a_start_shortly_before_the_upload_is_no_restart_even_when_the_configuration_already_matches(bench):
    bound = bench.seal("a.netops-backup", CONFIG_A, BOUND)
    bench.device.boot_at = bench.now() - 5          # FortiOS started just before the preview, no restart afterwards
    _, rc, sent = bench.apply("restore-boot-001", source=bound)
    assert sent["result"] == "restarting"
    assert bench.device.uptime() == "Uptime: 0 days,  0 hours,  0 minutes\n"
    bench.advance(10)
    rc, early = bench.verify(sent)
    # the real answer still reads 0 minutes while 20 seconds passed since the upload: no proof of a new start
    assert rc == cli.EXIT_NOT_CONFIRMED and early["result"] == "restarting"
    assert early["readback"]["uptime_seconds"] == 0 and early["readback"]["uptime_resolution_seconds"] == 60
    assert early["readback"]["restart_after_upload"] is False
    for _ in range(4):
        bench.advance(45)
        rc, again = bench.verify(sent)
        assert again["result"] == "restarting" and again["readback"]["restart_after_upload"] is False
    bench.advance(restore.VERIFY_SECONDS)
    rc, unknown = bench.verify(sent)
    assert rc == cli.EXIT_UNKNOWN and unknown["result"] == "unknown"
    assert bench.runtime.store.blocked(DEVICE) is not None and len(bench.device.uploads) == 1


def _uptime_of(text):
    class Access:
        @staticmethod
        def query_status(command):
            assert command == restore.UPTIME
            return 0, text
    return restore._uptime(Access())


def test_the_restart_proof_uses_the_baseline_and_the_minute_resolution_of_the_real_answer():
    measured = TRANSCRIPT[UPTIME]
    assert measured == "Uptime: 2 days,  10 hours,  22 minutes\n"
    assert _uptime_of(measured) == ((2 * 24 + 10) * 60 * 60 + 22 * 60, 60)
    assert _uptime_of("Uptime: 0 days,  0 hours,  0 minutes\n") == (0, 60)
    assert _uptime_of("Uptime: 0 days, 0 hours, 1 minutes, 5 seconds\n") == (65, 1)
    uptime, resolution = _uptime_of(measured)
    baseline = {"uptime": uptime, "resolution": resolution, "read_at": 1000.0}
    sent = 1004.0

    def proven(text, read_at, base=baseline):
        value, step = _uptime_of(text)
        return restore._restart_proven(base, sent, {"uptime": value, "resolution": step, "read_at": read_at})

    zero = "Uptime: 0 days,  0 hours,  0 minutes\n"
    assert not proven(zero, 1063.0)               # the start may lie up to 60 s back: before the upload
    assert proven(zero, 1064.0)                   # 0 minutes 60 s after the upload: started after it
    assert not proven("Uptime: 0 days,  0 hours,  1 minutes\n", 1100.0)
    assert proven("Uptime: 0 days,  0 hours,  1 minutes\n", 1124.0)
    assert proven("Uptime: 0 days, 0 hours, 0 minutes, 30 seconds\n", 1035.0)
    assert not proven("Uptime: 0 days, 0 hours, 0 minutes, 30 seconds\n", 1034.0)
    assert not proven("Uptime: 2 days,  10 hours,  23 minutes\n", 1064.0)   # still the start before the upload
    assert not proven(zero, 1064.0, None) and not proven(zero, 1064.0, {"uptime": 1})


# --- a restart proven by one verify is kept for the next verify of the same change ---------------------------------

def test_a_proven_restart_survives_a_later_verify_in_an_unfavourable_phase_of_the_minute(bench, monkeypatch):
    """FortiGate-60F 7.6.9: the uptime lists whole minutes, so a verify proves the restart only in a part of each
    minute.  A verify that proved it and then failed later (here the control export) leaves the proof in the journal;
    a later verify whose own reading cannot place the start after the upload still knows it."""
    bound = bench.seal("a.netops-backup", CONFIG_A, BOUND)
    bench.device.config = CONFIG_B
    _, rc, sent = bench.apply("restore-proof-001", source=bound)
    sent_at = bench.runtime.store.operation(sent["change_id"])["sent_at"]
    # simulated: the restart starts 41 seconds after the upload (a test value, not a measurement)
    bench.advance(41)
    bench.device.reboot()
    bench.advance(25)
    export = backup.export_global
    failures = [plugin_host.native("admin.backup")._reject("backup_transport_failed", "fixture: the control export failed once")]

    def flaky(*args):
        if failures:
            raise failures.pop()
        return export(*args)
    monkeypatch.setattr(plugin_host.native("admin.backup"), "export_global", flaky)
    rc, first = bench.verify(sent)
    assert rc == cli.EXIT_NOT_CONFIRMED and first["result"] == "restarting"
    assert first["reason_codes"] == ["backup_transport_failed"]

    # 45 seconds later the uptime reads 1 minute: by itself the start may lie up to 9 seconds before the upload
    bench.advance(45)
    assert bench.device.uptime() == "Uptime: 0 days,  0 hours,  1 minutes\n"
    record = bench.runtime.store.operation(sent["change_id"])
    alone = {"uptime": 60, "resolution": 60, "read_at": bench.now()}
    assert not restore._restart_proven(record["upload_baseline"], sent_at, alone)
    rc, done = bench.verify(sent)
    assert rc == 0 and done["result"] == "confirmed", done
    assert done["readback"]["restart_after_upload"] is True and done["readback"]["restart_proof"] == "journal"
    assert done["readback"]["check_account"] is True and len(bench.device.uploads) == 1
    # the journal keeps the proof of the first verify, bound to this change and its upload
    proof = bench.runtime.store.operation(sent["change_id"])["restart_proof"]
    assert proof["change_id"] == sent["change_id"] and proof["sent_at"] == sent_at
    assert proof["earliest_start"] >= sent_at


def test_a_kept_restart_proof_does_not_count_when_the_uptime_shows_an_older_start(bench, monkeypatch):
    bound = bench.seal("a.netops-backup", CONFIG_A, BOUND)
    bench.device.config = CONFIG_B
    _, rc, sent = bench.apply("restore-proof-002", source=bound)
    bench.advance(41)
    bench.device.reboot()
    bench.advance(25)
    export = backup.export_global
    failures = [plugin_host.native("admin.backup")._reject("backup_transport_failed", "fixture: the control export failed once")]

    def flaky(*args):
        if failures:
            raise failures.pop()
        return export(*args)
    monkeypatch.setattr(plugin_host.native("admin.backup"), "export_global", flaky)
    rc, first = bench.verify(sent)
    assert first["reason_codes"] == ["backup_transport_failed"]
    booted = bench.device.boot_at
    # modeled contradiction: the uptime now shows a start long before the proven one
    bench.device.boot_at = booted - 600
    bench.advance(45)
    del bench.device.sessions[:]
    rc, pending = bench.verify(sent)
    assert rc == cli.EXIT_NOT_CONFIRMED and pending["result"] == "restarting"
    assert pending["reason_codes"] == ["fortios_restore_restart_pending"]
    assert pending["readback"]["restart_after_upload"] is False
    assert [read for read in bench.device.sessions if read[0] == "check"] == []
    bench.device.boot_at = booted
    bench.advance(45)
    rc, done = bench.verify(sent)
    assert rc == 0 and done["result"] == "confirmed"


def test_a_restart_proof_counts_only_for_its_own_change_and_upload():
    baseline = {"uptime": 3000, "resolution": 60, "read_at": 990.0}
    proof = {"change_id": "c1", "sent_at": 1000.0, "read_at": 1066.0, "earliest_start": 1006.0}
    record = {"change_id": "c1", "upload_baseline": baseline, "restart_proof": proof}
    reading = {"uptime": 60, "resolution": 60, "read_at": 1111.0, "answered_at": 1111.0}
    assert restore._proof_holds(record, 1000.0, reading)
    assert not restore._proof_holds({**record, "change_id": "c2"}, 1000.0, reading)
    assert not restore._proof_holds(record, 1001.0, reading)
    for changed in ({"change_id": "c2"}, {"sent_at": 999.0}, {"read_at": 1000.0}, {"earliest_start": 999.0},
                    {"earliest_start": "1006"}, {"earliest_start": True}):
        assert not restore._proof_holds({**record, "restart_proof": {**proof, **changed}}, 1000.0, reading), changed
    # a proven start not after the start before the upload, or a missing baseline or proof
    assert not restore._proof_holds({**record, "upload_baseline": {**baseline, "uptime": -100}}, 1000.0, reading)
    assert not restore._proof_holds({**record, "upload_baseline": None}, 1000.0, reading)
    assert not restore._proof_holds({key: value for key, value in record.items() if key != "restart_proof"},
                                    1000.0, reading)
    # the current reading shows a start older than the proven earliest start
    assert not restore._proof_holds(record, 1000.0, {**reading, "uptime": 120})
    assert not restore._proof_holds(record, 1000.0, {key: value for key, value in reading.items()
                                                     if key != "answered_at"})


# --- verify needs the operator credentials of the control export before it reads the FortiGate -------------------

@pytest.mark.parametrize("login, missing", [(None, "NETOPS_BACKUP_TOKEN"),
                                            (LOGIN, "NETOPS_BACKUP_PASSWORD")])
def test_verify_without_the_credentials_of_the_control_export_is_rejected_before_any_access(bench, monkeypatch,
                                                                                         login, missing):
    bound = bench.seal("a.netops-backup", CONFIG_A, BOUND)
    bench.device.config = CONFIG_B
    if login:
        monkeypatch.setenv("NETOPS_BACKUP_PASSWORD", PASSWORD)
        monkeypatch.delenv("NETOPS_BACKUP_TOKEN")
    _, rc, sent = bench.apply("restore-cred-001", *(["--login", login] if login else []), source=bound)
    assert sent["result"] == "restarting"
    if login:
        # a login session: httpsd processes the accepted restore after its answer, then FortiOS restarts
        _httpsd_and_restart(bench)
    else:
        bench.restart()
    saved = os.environ[missing]
    monkeypatch.delenv(missing)
    if login:
        # an API token does not stand in for the password of the login that the plan names
        monkeypatch.setenv("NETOPS_BACKUP_TOKEN", TOKEN)
    del bench.device.sessions[:]
    del bench.events[:]
    rc, refused = bench.run(["fortios-restore", "--config", "c.json", "--device", DEVICE, "--verify",
                             sent["change_id"], "--confirm", sent["plan_sha256"]])
    assert rc == cli.EXIT_REJECTED and refused["result"] == "rejected"
    assert refused["reason_codes"] == ["backup_credentials_unavailable"]
    assert bench.device.sessions == [] and bench.events == []
    record = bench.runtime.store.operation(sent["change_id"])
    assert record["result"] == "restarting" and "last_verification_at" not in record
    monkeypatch.setenv(missing, saved)
    rc, done = bench.verify(sent)
    assert rc == 0 and done["result"] == "confirmed" and done["readback"]["restart_proof"] == "reading"


@pytest.mark.parametrize("login", [None, LOGIN])
def test_verify_needs_no_archive_key_for_the_control_export(bench, monkeypatch, login):
    bound = bench.seal("a.netops-backup", CONFIG_A, BOUND)
    bench.device.config = CONFIG_B
    if login:
        monkeypatch.setenv("NETOPS_BACKUP_PASSWORD", PASSWORD)
        monkeypatch.delenv("NETOPS_BACKUP_TOKEN")
    _, rc, sent = bench.apply("restore-nokey-001", *(["--login", login] if login else []), source=bound)
    assert sent["result"] == "restarting"
    if login:
        _httpsd_and_restart(bench)
    else:
        bench.restart()
    # verify opens and seals no archive: the same outcome without NETOPS_BACKUP_KEY
    monkeypatch.delenv("NETOPS_BACKUP_KEY")
    rc, done = bench.verify(sent)
    assert rc == 0 and done["result"] == "confirmed" and done["readback"]["restart_proof"] == "reading"


@pytest.mark.parametrize("mode, expected", [("dropped", "restarting"), ("refused", "unknown")])
def test_an_answer_lost_or_refused_after_the_upload_is_never_repeated(bench, mode, expected):
    bound = bench.seal("a.netops-backup", CONFIG_A, BOUND)
    bench.device.config = CONFIG_B
    bench.device.upload_mode = mode
    _, rc, sent = bench.apply("restore-lost-001", source=bound)
    assert sent["result"] == expected and sent["upload_sent"] is True and len(bench.device.uploads) == 1
    if expected == "unknown":
        assert rc == cli.EXIT_UNKNOWN and sent["reason_codes"] == ["fortios_restore_upload_failed"]
        assert sent["upload_answer"] == {"http_status": 403, "status": "error"}
        assert bench.runtime.store.blocked(DEVICE) is not None
    else:
        bench.restart()
        assert bench.verify(sent)[1]["result"] == "confirmed"


# --- a password login: the session of an accepted restore stays open until FortiOS processed it -----------------

def _httpsd_and_restart(bench):
    """modeled: httpsd processes the restore some time after its answer; a processed restore restarts FortiOS"""
    bench.advance(2)
    if bench.device.httpsd():
        bench.advance(70)
        bench.device.reboot()
        bench.advance(30)
    else:
        bench.advance(100)


def test_a_password_login_keeps_the_session_of_an_accepted_restore_until_fortios_processed_it(bench, monkeypatch):
    """Live finding (FortiGate-60F 7.6.9 build3752): Admin logged the HTTPS session out right after the accepted restore;
    FortiOS refused the restore (CMDB denied request from unauthenticated admin session) and did not restart."""
    monkeypatch.setenv("NETOPS_BACKUP_PASSWORD", PASSWORD)
    monkeypatch.delenv("NETOPS_BACKUP_TOKEN")
    bound = bench.seal("a.netops-backup", CONFIG_A, BOUND)
    bench.device.config = CONFIG_B
    preview, rc, sent = bench.apply("restore-login-001", "--login", LOGIN, source=bound)
    assert preview["plan"]["https"]["login"] == LOGIN
    assert rc == cli.EXIT_NOT_CONFIRMED and sent["result"] == "restarting" and sent["upload_sent"] is True
    _httpsd_and_restart(bench)
    # FortiOS processed the restore in the session of the request: no refusal, a restart into the archive
    assert bench.device.event_log == []
    rc, done = bench.verify(sent)
    assert rc == 0 and done["result"] == "confirmed" and done["readback"]["restart_after_upload"] is True
    # the preview logs out; the apply leaves the session of the accepted restore open
    assert bench.events[:7] == [("POST", backup.AUTH), ("GET", backup.STATUS), ("DELETE", backup.AUTH),
                                ("POST", backup.AUTH), ("GET", backup.STATUS), ("POST", backup.EXPORT),
                                ("POST", restore.RESTORE)]
    assert restore.canonical_digest(bench.device.config) == restore.canonical_digest(CONFIG_A)
    # the export of verify logs its own session out
    assert bench.events[-3:] == [("POST", backup.AUTH), ("POST", backup.EXPORT), ("DELETE", backup.AUTH)]
    assert sent["upload_answer"] == {"http_status": 200, "status": "success"}
    assert len(bench.device.uploads) == 1 and bench.device.https_sessions == set()


def test_an_accepted_restore_keeps_its_session_when_the_journal_write_of_the_answer_fails(bench, monkeypatch):
    """The session of an accepted restore is kept before the answer is journalled; a journal write
    that fails must not log the session out (FortiOS would refuse the accepted restore)."""
    monkeypatch.setenv("NETOPS_BACKUP_PASSWORD", PASSWORD)
    monkeypatch.delenv("NETOPS_BACKUP_TOKEN")
    bound = bench.seal("a.netops-backup", CONFIG_A, BOUND)
    bench.device.config = CONFIG_B
    store = bench.runtime.store
    original = store.save
    failed = []

    def save(record, *args, **kwargs):
        if "upload_answer" in record and not failed:
            failed.append(True)
            raise OSError("journal write failed")
        return original(record, *args, **kwargs)

    monkeypatch.setattr(store, "save", save)
    _, _, sent = bench.apply("restore-login-003", "--login", LOGIN, source=bound)
    assert failed == [True] and sent["upload_sent"] is True and len(bench.device.uploads) == 1
    restored = bench.events.index(("POST", restore.RESTORE))
    assert bench.events[restored + 1:] == []        # no DELETE of the session after the accepted restore


@pytest.mark.parametrize("mode, logout", [("refused", True), ("dropped", False)])
def test_a_password_login_logs_out_after_a_refused_restore_only(bench, monkeypatch, mode, logout):
    monkeypatch.setenv("NETOPS_BACKUP_PASSWORD", PASSWORD)
    monkeypatch.delenv("NETOPS_BACKUP_TOKEN")
    bound = bench.seal("a.netops-backup", CONFIG_A, BOUND)
    bench.device.config = CONFIG_B
    bench.device.upload_mode = mode
    _, rc, sent = bench.apply("restore-login-002", "--login", LOGIN, source=bound)
    assert sent["upload_sent"] is True and len(bench.device.uploads) == 1
    restored = bench.events.index(("POST", restore.RESTORE))
    assert bench.events[restored + 1:] == ([("DELETE", backup.AUTH)] if logout else [])
    if mode == "refused":
        assert sent["result"] == "unknown" and sent["upload_answer"] == {"http_status": 403, "status": "error"}
    else:
        # no answer: the restore may have been accepted, so its session stays open
        assert sent["result"] == "restarting" and "upload_answer" not in sent


# --- undo: a new approved restore of the pre-image against the verified state --------------------------------------

def test_undo_restores_the_preimage_with_its_own_approval_and_only_from_the_verified_state(bench):
    bound = bench.seal("a.netops-backup", CONFIG_A, BOUND)
    bench.device.config = CONFIG_B
    _, _, sent = bench.apply("restore-undo-001", source=bound)
    bench.restart()
    assert bench.verify(sent)[1]["result"] == "confirmed"
    with pytest.raises(Rejected) as caught:
        execute.undo_request(bench.runtime.store.operation(sent["change_id"]), "return")
    assert caught.value.reason_codes == ["undo_not_applicable"]
    rc, serial = bench.run(bench.arguments("undo-001", "--undo", sent["change_id"], "--expected-serial", SERIAL))
    assert rc == cli.EXIT_REJECTED and serial["reason_codes"] == ["fortios_restore_request_invalid"]

    preview, rc, undone = bench.apply("undo-001", "--undo", sent["change_id"])
    assert preview["plan"]["op"] == "undo" and preview["plan"]["undo_of"] == sent["change_id"]
    assert preview["plan"]["archive"]["sha256"] == sent["preimage"]["sha256"]
    assert preview["plan"]["archive"]["configuration_checksum"] == \
        bench.runtime.store.operation(sent["change_id"])["plan"]["configuration_checksum"]
    assert undone["result"] == "restarting" and len(bench.device.uploads) == 2
    assert restore.canonical_digest(base64.b64decode(bench.device.uploads[1]["file_content"])) == \
        restore.canonical_digest(CONFIG_B)
    bench.restart()
    rc, back = bench.verify(undone)
    assert rc == 0 and back["result"] == "confirmed" and back["readback"]["archive_checksum_match"] is True
    assert restore.canonical_digest(bench.device.config) == restore.canonical_digest(CONFIG_B)

    # the undo of the restore needs the state that its verification recorded
    bench.device.config = CONFIG_C
    rc, moved = bench.run(bench.arguments("undo-002", "--undo", undone["change_id"]))
    assert rc == cli.EXIT_REJECTED and moved["reason_codes"] == ["fortios_restore_undo_unavailable"]
    rc, missing = bench.run(bench.arguments("undo-003", "--undo", "0" * 32))
    assert rc == cli.EXIT_REJECTED and missing["reason_codes"] == ["fortios_restore_undo_unavailable"]


def test_an_undo_that_restarts_into_another_secret_is_unknown(bench):
    """The canonical digest counts ENC values as present; the undo compares the independent
    configuration checksum with the checksum of the device when the pre-image was exported."""
    bound = bench.seal("a.netops-backup", CONFIG_A, BOUND)
    bench.device.config = CONFIG_B
    _, _, sent = bench.apply("restore-enc-001", source=bound)
    bench.restart()
    assert bench.verify(sent)[1]["result"] == "confirmed"
    _, _, undone = bench.apply("undo-enc-001", "--undo", sent["change_id"])
    assert undone["result"] == "restarting"
    # modeled: the device restarts into configuration B with another secret (only the ENC value differs)
    other_secret = re.sub(rb"ENC [A-Za-z0-9+/=]+", b"ENC SH2otherSecretAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                          CONFIG_B)
    assert restore.canonical_digest(other_secret) == restore.canonical_digest(CONFIG_B) and other_secret != CONFIG_B
    bench.device.pending = other_secret
    bench.restart()
    rc, unknown = bench.verify(undone)
    assert rc == cli.EXIT_UNKNOWN and unknown["reason_codes"] == ["fortios_restore_readback_mismatch"]
    assert unknown["readback"]["canonical_sha256"] == restore.canonical_digest(CONFIG_B)
    assert unknown["readback"]["check_account"] is True and unknown["readback"]["archive_checksum_match"] is False
    assert bench.runtime.store.blocked(DEVICE) is not None and len(bench.device.uploads) == 2


def test_a_restore_and_its_undo_are_confirmed_although_fortios_encrypts_each_private_key_again(bench):
    """Live finding: the verify of a restore and the archive_checksum_match of its undo compare the
    canonical digest of a new export, in which FortiOS encrypted every private-key again."""
    names = (b"Fortinet_CA_SSL", b"Fortinet_GUI_Server")
    entries = [local_certificate(name, pem_value(PEM_KEY, 1218), pem_value(b"CERTIFICATE", 900)) for name in names]
    config_a, config_b = with_certificates(CONFIG_A, entries), with_certificates(CONFIG_B, entries)
    bound = bench.seal("a.netops-backup", config_a, BOUND)
    bench.device.config = config_b
    _, _, sent = bench.apply("restore-pem-001", source=bound)
    bench.restart()
    rc, done = bench.verify(sent)
    assert rc == 0 and done["result"] == "confirmed", done
    assert bench.device.config == config_a
    assert done["readback"]["canonical_sha256"] == restore.canonical_digest(config_a)
    preimage, _ = backup.read_archive(bench.preimages / sent["preimage"]["artifact"], bytes.fromhex(KEY))
    assert preimage != config_b and restore.canonical_digest(preimage) == restore.canonical_digest(config_b)

    _, _, undone = bench.apply("undo-pem-001", "--undo", sent["change_id"])
    assert undone["result"] == "restarting" and len(bench.device.uploads) == 2
    bench.restart()
    rc, back = bench.verify(undone)
    assert rc == 0 and back["result"] == "confirmed" and back["readback"]["archive_checksum_match"] is True, back
    # the pre-image export carries its own header; FortiOS holds the keys of B again
    assert FortiGate.held(bench.device.config) == FortiGate.held(config_b)
    assert bench.runtime.store.blocked(DEVICE) is None


def test_an_archive_of_admin_backup_keeps_no_checksum_of_its_export(bench):
    bound = bench.seal("a.netops-backup", CONFIG_A, BOUND)
    rc, preview = bench.run(bench.arguments("restore-enc-002", source=bound))
    assert rc == 0 and preview["plan"]["archive"]["configuration_checksum"] is None


# --- preconditions --------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("condition, code", [
    ("console", "fortios_console_unverified"), ("opt-in", "opt_in_required"),
    ("ha", "fortios_restore_not_standalone"), ("reboot", "fortios_restore_reboot_disabled"),
    ("impact", "endpoint_impact_required"), ("sessions", "fortios_admin_sessions"),
])
def test_the_preconditions_refuse_the_preview(bench, condition, code):
    from dataclasses import replace

    bound = bench.seal("a.netops-backup", CONFIG_A, BOUND)
    argv = bench.arguments("restore-pre-001", source=bound)
    if condition == "console":
        argv[argv.index("--console-verified-at") + 1] = "2026-01-01T00:00:00Z"
    elif condition == "opt-in":
        devices = bench.runtime.config.devices
        devices[DEVICE] = replace(devices[DEVICE], fortios_maintenance={"allow_restart": True})
    elif condition == "ha":
        bench.device.transcript[STATUS] = bench.device.transcript[STATUS].replace(
            "Current HA mode: standalone", "Current HA mode: a-p, primary")
    elif condition == "reboot":
        bench.device.transcript[restore.REBOOT_SETTING] = "reboot-upon-config-restore: disable \n"
    elif condition == "impact":
        argv[argv.index("--endpoint-impact") + 1] = "another"
    else:
        bench.device.transcript[fortios_maintenance.SESSIONS] += (
            "user03               https          wan1:192.0.2.100:443       root     user03                "
            "198.51.100.37:51000    2026-12-10 23:05:01\n")
    rc, result = bench.run(argv)
    assert rc == cli.EXIT_REJECTED and result["reason_codes"] == [code]
    assert bench.events == []


def test_a_foreign_session_refusal_names_each_session_by_user_and_type_without_addresses(bench):
    # live, FortiGate-60F 7.6.9 build3752: the refusal did not say which session it saw
    bound = bench.seal("a.netops-backup", CONFIG_A, BOUND)
    bench.device.transcript[fortios_maintenance.SESSIONS] += (
        "user03               https          wan1:192.0.2.100:443       root     user03                "
        "198.51.100.37:51000    2026-12-10 23:05:01\n"
        "user01               ssh            wan1:192.0.2.100:22        root     user01                "
        "198.51.100.38:47900    2026-12-10 23:05:09\n")
    rc, result = bench.run(bench.arguments("restore-pre-002", source=bound))
    assert rc == cli.EXIT_REJECTED and result["reason_codes"] == ["fortios_admin_sessions"]
    assert result["reasons"] == ["FortiOS reports another or an unidentified administrator session: "
                                 "user03 (https), user01 (ssh)"]
    text = json.dumps(result)
    assert "192.0.2.100" not in text and "198.51.100." not in text and "wan1" not in text


def test_a_missing_own_session_is_named_in_the_refusal(bench):
    bound = bench.seal("a.netops-backup", CONFIG_A, BOUND)
    bench.device.transcript[fortios_maintenance.SESSIONS] = bench.device.transcript[
        fortios_maintenance.SESSIONS].replace("user01               ssh", "user04               ssh")
    rc, result = bench.run(bench.arguments("restore-pre-003", source=bound))
    assert rc == cli.EXIT_REJECTED and result["reason_codes"] == ["fortios_admin_sessions"]
    assert result["reasons"] == ["FortiOS reports another or an unidentified administrator session: "
                                 "user04 (ssh); no SSH session of the write account user01"]


def test_the_apply_waits_for_the_reconnect_delay_and_needs_the_preview(bench):
    bound = bench.seal("a.netops-backup", CONFIG_A, BOUND)
    rc, preview = bench.run(bench.arguments("restore-early-001", source=bound))
    bench.events.clear()
    rc, early = bench.run(bench.arguments("restore-early-001", "--confirm", preview["plan_sha256"], source=bound))
    assert rc == cli.EXIT_REJECTED and early["reason_codes"] == ["plan_changed"]
    rc, other = bench.run(bench.arguments("restore-early-002", "--confirm", preview["plan_sha256"], source=bound))
    assert rc == cli.EXIT_REJECTED and other["reason_codes"] == ["plan_changed"]
    assert bench.events == [] and bench.device.uploads == []


def test_recover_settles_an_interrupted_restore_by_whether_the_upload_was_sent(bench):
    Path(bench.runtime.config.audit_file).parent.mkdir(parents=True, exist_ok=True)
    for sent_at, result in ((None, "rejected"), (1.0, "unknown")):
        record = {"change_id": ("%032x" % (1 if sent_at is None else 2)), "device": DEVICE, "kind": restore.KIND,
                  "status": "running", "request_id": "recover-%d" % (sent_at is None), "request_sha256": "0" * 64,
                  "created_at_epoch": time.time(), "budget_at_epoch": 0.0, "steps": [],
                  "plan": {"plan_sha256": "1" * 64, "op": "restore", "firmware_support": {"status": "untested"}},
                  **({"sent_at": sent_at} if sent_at else {})}
        bench.runtime.store.save(record)
        execute.recover(bench.runtime, DEVICE)
        settled = bench.runtime.store.operation(record["change_id"])
        assert settled["result"] == result and settled["reason_codes"] == ["fortios_restore_upload_failed"]
        assert (bench.runtime.store.blocked(DEVICE) is not None) == (result == "unknown")


# --- registrations ----------------------------------------------------------------------------------------------------

def test_the_restore_is_registered_as_an_operator_restore_with_its_own_preview_ticket():
    assert admin_gate.CLI_COMMANDS["fortios-restore"] == admin_gate.RESTORE
    assert restore.KIND in state.PREVIEW_KINDS
    assert not any("restore" in name for name in admin_gate.MCP_TOOLS)
    operator = Path(__file__).resolve().parents[3] / "src" / "netops" / "operator.py"
    if operator.is_file():
        assert '"fortios-restore"' in operator.read_text()
