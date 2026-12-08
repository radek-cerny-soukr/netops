"""AF34-r2: the findings of the review of AF3/AF4 (ref/LEGATUS-af34.md), each reproduced on the real path first.

The path is the one of test_af34_secrets: execute (preview, apply, undo, recover) -> engine and secret_object -> the
production access.DeviceAccess -> the OpenSSH test client (fortinet_ssh_fixture) -> the simulated device
(fake_fortios_af34). The vault values come from the vault of the test (access.vault.load), never from a patched
SecretBundle.load.
"""
from __future__ import annotations

import itertools
import secrets
import traceback

import pytest
from fake_fortios_af34 import GROUP, LOCAL, PHASE1, SNMP, VAP, FakeFortiOSAF34
from test_af34_secrets import (GATEWAY, PHASE1_CHANGES, PSK, VAULT, WRAPPED, Crash, ask, created, everything,  # noqa: F401
                               lab, no_canary, steps)
from test_fortios_tables_registry import runtime_for  # noqa: F401 (fixture)

from netops_admin import access, execute, fortios_redact, fortios_secrets, profiles

VAP_CHANGES = {"ssid": "AF3-TEST", "security": "wpa2-only-personal", "passphrase-ref": "WIFI_PSK_AF34"}
LOCAL_CHANGES = {"type": "password", "passwd-ref": "USER_PW_AF34"}
SNMP_CHANGES = {"status": "disable", "security-level": "auth-priv", "auth-proto": "sha256", "priv-proto": "aes256",
                "auth-pwd-ref": "SNMP_AUTH_AF34", "priv-pwd-ref": "SNMP_PRIV_AF34"}
# (table, key, create changes, a non-secret attribute, the vault entry of the table)
SECRET_TABLES = [
    (PHASE1, GATEWAY, PHASE1_CHANGES, "comments", "VPN_PSK_AF34"),
    (VAP, "af34-vap", VAP_CHANGES, "ssid", "WIFI_PSK_AF34"),
    (LOCAL, "af34-user", LOCAL_CHANGES, "type", "USER_PW_AF34"),
    (SNMP, "af34-snmp", SNMP_CHANGES, "notify-hosts", "SNMP_AUTH_AF34"),
]
ALL_TABLES = SECRET_TABLES + [(GROUP, "af34-group", {"member": ["af34-user"]}, "member", "VPN_PSK_AF34")]


def _profile(table):
    return profiles.load_profiles()[("fortios", table)]


def _bundle_spec(runtime, held, table, changes):
    """The bundle and the prompt spec of a create of ``table`` as secret_object.execute_create builds them, the
    values read from the vault of the test (SecretBundle.load, access.secret_value)."""
    refs = {attribute.writes: (changes[name], attribute) for name, attribute in _profile(table).attributes.items()
            if attribute.type == "secret-ref" and name in changes}
    bundle = fortios_secrets.SecretBundle.load(held, refs)
    spec = fortios_secrets.SecretSpec(execute._adapter("fortios").prompt_spec(runtime.lab.device.hostname), bundle)
    return bundle, spec


def _plain_attributes(runtime, table, key, value):
    """The attributes of the object on the simulated device that hold ``value`` in clear text (names only)."""
    item = runtime.lab.device.tables[table].objects.get(key)
    return sorted(name for name, stored in ((item or {}).get("attrs") or {}).items() if value in str(stored))


# ------------------------------------------------------------------------------------------- B1


@pytest.mark.parametrize(("table", "key", "changes", "attribute", "entry"), ALL_TABLES)
@pytest.mark.parametrize("form", ["<vault-secret:{entry}>", "AF3 <vault-secret:{entry}", "vault-secret:{entry}",
                                  "<VAULT-SECRET:{entry}>"])
def test_b1_a_placeholder_in_a_non_secret_attribute_is_refused_by_the_plan(lab, tmp_path, table, key, changes,
                                                                           attribute, entry, form):
    """B1: a placeholder or a part of one in a non-secret attribute is refused by the plan before any session writes,
    in all five tables, every attribute by canonical_changes with secret_ref_unusable (before the fix by its pattern,
    without a reason code). Since W13 this holds for the free text comments of a gateway too (the only attribute whose
    pattern admits "<", ">" and ":"): redaction masks only the value of a secret class (§83), so the word "secret" of a
    free text is no secret and no longer refuses the plan with fortios_redacted_in_plan; the vault check names the
    real reason, a placeholder outside a secret-ref attribute."""
    runtime = lab()
    text = form.format(entry=entry)
    bad = dict(changes, **{attribute: [text] if attribute == "member" else text})
    preview = execute.preview(runtime, "lab", ask(table, key, "create", bad))
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["secret_ref_unusable"], preview
    assert any("attribute %s holds a vault placeholder" % attribute in reason for reason in preview["reasons"]), preview
    assert not runtime.lab.device.applied_blocks
    no_canary(runtime, tmp_path, preview)


def test_b1_an_update_of_the_comments_with_a_placeholder_is_refused(lab, tmp_path):
    runtime = lab()
    _preview, record = created(runtime)
    assert record["result"] == "confirmed", steps(record)
    preview = execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, "update",
                                                  {"comments": "<vault-secret:VPN_PSK_AF34>"}))
    # a placeholder is no secret value (§83): the vault check refuses it, not the redaction rule (since W13)
    assert preview["result"] == "rejected" and preview["reason_codes"] == ["secret_ref_unusable"], preview
    assert any("attribute comments holds a vault placeholder" in reason for reason in preview["reasons"]), preview
    assert len(runtime.lab.device.applied_blocks) == 1 and _plain_attributes(runtime, PHASE1, GATEWAY, PSK) == []
    no_canary(runtime, tmp_path, preview)


@pytest.mark.parametrize(("table", "key", "changes", "attribute", "entry"), SECRET_TABLES)
@pytest.mark.parametrize("where", ["attribute", "key", "attribute-other-case", "value"])
def test_b1_the_transport_resolves_only_the_line_of_the_secret_attribute(lab, tmp_path, table, key, changes,
                                                                        attribute, entry, where):
    """B1 in the transport (access._fortinet_apply, the production DeviceAccess and the OpenSSH test client): a block
    whose non-secret line or edit line carries a placeholder, or the vault value itself, is refused whole with
    secret_ref_unusable and nothing is sent; the same block without it writes the value only into the secret
    attribute. Before the fix the injected line was resolved and the value written in clear text (the message of the
    assertion names the attributes, never the value)."""
    runtime = lab()
    lines = fortios_secrets.render(_profile(table), "create", key, changes, ())
    value = VAULT[entry]
    injected = {"attribute": '        set %s "<vault-secret:%s>"' % (attribute, entry),
                "attribute-other-case": '        set %s "<Vault-Secret:%s>"' % (attribute, entry),
                "value": '        set %s "%s"' % (attribute, value)}
    bad = list(lines)
    if where == "key":
        bad[1] = '    edit "<vault-secret:%s>"' % entry
    else:
        bad.insert(len(bad) - 2, injected[where])
    held = runtime.access_factory(runtime.config.devices["lab"])
    with access.operation(held):
        _bundle, spec = _bundle_spec(runtime, held, table, changes)
        try:
            held.apply(bad, spec)
            refused = None
        except access.AccessError as exc:
            refused = exc
    written = _plain_attributes(runtime, table, key, value) + _plain_attributes(
        runtime, table, "<vault-secret:%s>" % entry, value)
    assert refused is not None, "the block was written; attributes with the vault value in clear text: %s" % written
    assert "secret_ref_unusable" in str(refused) and refused.accepted_lines == 0
    assert not runtime.lab.device.applied_blocks and written == []
    no_canary(runtime, tmp_path, str(refused), repr(refused))
    # the same block without the injected line: the value goes only into the secret attribute (encrypted there)
    second = tmp_path / "clean"
    clean = lab(path=second)
    held = clean.access_factory(clean.config.devices["lab"])
    with access.operation(held):
        _bundle, spec = _bundle_spec(clean, held, table, changes)
        assert held.apply(lines, spec) == len(lines)
    device = clean.lab.device
    secret = [attr.writes for attr in _profile(table).attributes.values() if attr.type == "secret-ref"]
    assert device.plain[(table, key, secret[0])] == VAULT[changes[[name for name, attr in _profile(table).attributes
                                                                   .items() if attr.writes == secret[0]][0]]]
    assert _plain_attributes(clean, table, key, value) == []  # stored as ENC, no other attribute holds it
    no_canary(clean, second)


def test_b1_a_non_secret_line_that_holds_the_vault_value_is_never_sent(lab, tmp_path):
    """Apply checks the same literal-value rule before journaling, even with the hash of a clean preview."""
    runtime = lab()
    request = ask(PHASE1, GATEWAY, "create", PHASE1_CHANGES)
    preview = execute.preview(runtime, "lab", request)
    assert preview["result"] == "ready"
    unsafe = ask(PHASE1, GATEWAY, "create", dict(PHASE1_CHANGES, comments=PSK))
    with pytest.raises(execute.Rejected) as exc:
        execute.apply(runtime, "lab", unsafe, expected_plan_sha256=preview["plan_sha256"])
    assert exc.value.reason_codes == ["secret_ref_unusable"]
    assert not runtime.store.records()
    assert not runtime.lab.device.applied_blocks
    no_canary(runtime, tmp_path, *_exception_texts(exc.value))


# ------------------------------------------------------------------------------------------- B2


def _exception_texts(exc) -> list:
    """Every text an exception gives: str, repr, args, the formatted traceback with its chain, cause and context."""
    texts = [str(exc), repr(exc), repr(exc.args), "".join(traceback.format_exception(exc))]
    for linked in (exc.__cause__, exc.__context__):
        if linked is not None:
            texts += [str(linked), repr(linked), "".join(traceback.format_exception(linked))]
    return texts


@pytest.mark.parametrize(("mode", "wrapped", "after"), [
    ("eof", False, "finish"), ("eof", True, "finish"), ("stall", True, "finish"), ("eof-after-echo", True, "finish"),
    ("eof", True, "crash"), ("stall", False, "crash")])
def test_b2_a_session_cut_while_the_line_with_the_value_is_echoed_shows_no_value(lab, tmp_path, monkeypatch, mode,
                                                                                wrapped, after):
    """B2: the session ends (EOF), or the device falls silent until the line timeout, in the middle of the echo of the
    line that carries the vault value (or right after its whole echo); the device never gets the line. The canary is
    searched in the exception the access raised (str, repr, args, traceback with its chain), in the result, the
    journal, the audit and the answers the accesses kept; with "crash" the process dies right after the transport
    error (the record stays running) and recover settles it by reading only."""
    runtime = lab()
    entry = "WRAP_AF34" if wrapped else "VPN_PSK_AF34"
    changes = dict(PHASE1_CHANGES, **{"psksecret-ref": entry})
    if wrapped:
        (runtime.lab.directory / "echo-wrap").write_text("60")
    (runtime.lab.directory / "cut-line").write_text("set psksecret|" + mode)
    if mode == "stall":
        monkeypatch.setattr(access, "LINE_TIMEOUT_SECONDS", 3.0)  # the line timeout of the dialog, not 30 s
    raised = []
    real = access.DeviceAccess.apply

    def spy(self, steps_, spec):
        try:
            return real(self, steps_, spec)
        except BaseException as exc:
            raised.append(exc)
            if after == "crash":
                raise Crash() from None
            raise

    monkeypatch.setattr(access.DeviceAccess, "apply", spy)
    preview = execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, "create", changes))
    assert preview["result"] == "ready", preview
    record = None
    try:
        record = execute.apply(runtime, "lab", ask(PHASE1, GATEWAY, "create", changes),
                               expected_plan_sha256=preview["plan_sha256"])
    except Crash:
        assert after == "crash"
    assert len(raised) == 1 and isinstance(raised[0], access.AccessError), raised
    assert "interactive session failed" in str(raised[0])
    assert not runtime.lab.device.applied_blocks  # the device never got the line
    settled = execute.recover(runtime, "lab")
    if after == "finish":
        assert record["result"] == "unknown" and "change_failed" in steps(record), steps(record)
        assert settled == [] and runtime.store.blocked("lab")["change_id"] == record["change_id"]
    else:
        assert [(item["result"], item["reason_codes"]) for item in settled] == [
            ("rejected", ["interrupted_before_mutation"])]
    texts = _exception_texts(raised[0])
    no_canary(runtime, tmp_path, preview, record, settled, *texts)
    if wrapped:
        text = everything(runtime, tmp_path, preview, record, settled, *texts)
        assert not any(WRAPPED[index:index + 16] in text for index in range(0, 128 - 16))


# ------------------------------------------------------------------------------------------- N2: L-AF3-2


def _bundle(value=PSK):
    attribute = _profile(PHASE1).attributes["psksecret-ref"]
    return fortios_secrets.SecretBundle({"psksecret": ("VPN_PSK_AF34", attribute)}, {"VPN_PSK_AF34": value})


@pytest.mark.parametrize("form", [
    "{a}\x1b[K{b}",                       # an ANSI erase inside the value
    "\x1b[1m{a}\x1b[0m{b}",               # ANSI colour around a part
    "{a}\r{b}",                           # a carriage return without a line end (a redraw)
    "{a}x\x08{b}",                        # a backspace overstrike
    "{a} \x08\r\n{b}",                    # the wrap of the FG-60F terminal (space, backspace, CRLF)
    "{a}\x1b[K \x08\r\n\x1b[0m{b}\r",     # all of them at once
])
def test_n2_hide_normalizes_cr_ansi_and_backspace_before_it_looks_for_the_value(form):
    """L-AF3-2 (_normalized): the comparison runs on a copy without CR, LF, ANSI sequences and backspaces; every line
    that holds a part of a value found so becomes <redacted-secret> as a whole; other lines stay as they are."""
    bundle = _bundle()
    text = "\n".join(["before line", "        set psk " + form.format(a=PSK[:11], b=PSK[11:]), "after line"])
    hidden = bundle.hide(text)
    rows = hidden.split("\n")
    assert rows[0] == "before line" and rows[-1] == "after line"
    assert all(row == fortios_redact.SECRET for row in rows[1:-1]), rows
    assert PSK[:11] not in hidden and PSK[11:] not in hidden
    assert fortios_secrets._normalized(form.format(a="ab", b="cd")) == "abcd"


def test_n2_hide_names_the_attribute_and_enc_words_and_keeps_the_rest():
    bundle = _bundle()
    text = "\n".join(['        set psksecret ENC c2VjcmV0', "        set comments \"x\"", "Command fail. Return code -651",
                      "        set proposal aes256-sha256"])
    rows = bundle.hide(text).split("\n")
    assert rows[0] == fortios_redact.SECRET and rows[1:] == text.split("\n")[1:]


@pytest.mark.parametrize("noise", [("7", False), ("5", True)])
def test_n2_an_echo_with_ansi_cr_and_backspace_noise_is_hidden_on_the_real_path(lab, tmp_path, noise):
    """L-AF3-2 on the real path: the terminal puts ANSI sequences, bare CRs and backspace overstrikes into the echo of
    the line with the 128-character value (and wraps it, second case); every answer is cleaned before it is kept."""
    step, wrap = noise
    runtime = lab()
    (runtime.lab.directory / "echo-noise").write_text(step + "|set psksecret")
    if wrap:
        (runtime.lab.directory / "echo-wrap").write_text("60")
    changes = dict(PHASE1_CHANGES, **{"psksecret-ref": "WRAP_AF34"})
    preview, record = created(runtime, changes=changes)
    assert record["result"] == "confirmed", steps(record)
    answers = "\n".join(answer for item in runtime.accesses for answer in item.last_answers)
    assert fortios_redact.SECRET in answers
    flat = fortios_secrets._normalized(answers)
    for size in (8, 16):
        assert not any(WRAPPED[index:index + size] in flat for index in range(0, 128 - size))
    no_canary(runtime, tmp_path, preview, record)


# ------------------------------------------------------------------------------------------- N2: L-AF3-3


@pytest.mark.parametrize("value", ["<vault-secret:VPN_PSK_AF34>-CANARY-1", "<redacted-secret>-CANARY-2",
                                   "Af34-<Vault-Secret:CANARY-3", "Af34-CANARY-4-<redacted-x>"])
def test_n2_a_vault_value_that_leaves_a_placeholder_or_a_redacted_text_is_never_sent(lab, tmp_path, value):
    """L-AF3-3 without a patched SecretBundle.load: the vault of the test holds a value that passes the profile (the
    alphabet admits "<", ">" and ":") but leaves a placeholder (or a part of one) or a <redacted-*> text in the resolved
    line: secret_ref_unusable, nothing is sent, the value nowhere."""
    runtime = lab(entries=dict(VAULT, VPN_PSK_AF34=value))
    preview, record = created(runtime)
    assert record["result"] == "rejected" and record["reason_codes"] == ["secret_ref_unusable"], steps(record)
    assert "change_start" in steps(record) and not runtime.lab.device.applied_blocks
    assert all(not item.last_answers for item in runtime.accesses)  # not even the first line was sent
    no_canary(runtime, tmp_path, preview, record)


# ------------------------------------------------------------------------------------------- B3 + N1

_FOREIGN = "ENC Zm9yZWlnbi1rZXktb2YtYW5vdGhlci1hZG1pbg=="


def _foreign_gateway(runtime):
    """Another administrator creates a gateway of the same name with the same managed attributes and another key
    (FortiOS: the tunnel interface comes with it)."""
    device = runtime.lab.device
    attrs = {name: value for name, value in PHASE1_CHANGES.items() if name != "psksecret-ref"}
    attrs["psksecret"] = _FOREIGN
    device.tables[PHASE1].objects[GATEWAY] = {"attrs": attrs, "children": {}}
    device.derived[GATEWAY] = {"type": "tunnel", "interface": "port2"}
    runtime.lab.store(device)


def test_b3_a_gateway_created_by_another_administrator_after_the_last_full_read_is_never_overwritten(lab, tmp_path,
                                                                                                   monkeypatch):
    """N1 / B3 (create): edit is an upsert. Another administrator creates a gateway of the same name with the same
    managed attributes right after the whole configuration was read before the write (the window of the read, the
    parse and the checks). Before the fix the edit overwrote it (its key too) and the create was confirmed: NetOps
    then owned a foreign object. The target is read once more right before the edit: rejected
    fortios_derived_object_conflict, nothing written, the foreign key unchanged."""
    from netops_admin import secret_object

    runtime = lab()
    armed = []
    real_snapshot = access.DeviceAccess.snapshot
    real_create = secret_object.execute_create

    def snapshot(self):
        text = real_snapshot(self)
        if armed:
            armed.clear()
            _foreign_gateway(runtime)  # right after the read that execute_create checks
        return text

    def execute_create(*args):
        armed.append(True)
        return real_create(*args)

    monkeypatch.setattr(access.DeviceAccess, "snapshot", snapshot)
    monkeypatch.setattr(execute.secret_object, "execute_create", execute_create)
    preview, record = created(runtime)
    device = runtime.lab.device
    stored = device.tables[PHASE1].objects[GATEWAY]["attrs"]["psksecret"]
    assert record["result"] == "rejected" and record["reason_codes"] == ["fortios_derived_object_conflict"], (
        record["result"], steps(record), "foreign key overwritten: %s" % (stored != _FOREIGN))
    assert not device.applied_blocks and stored == _FOREIGN
    assert "change_start" in steps(record) and "derived_object_conflict" in steps(record)
    no_canary(runtime, tmp_path, preview, record)


@pytest.mark.parametrize("change", ["replaced", "deleted"])
def test_b3_an_object_replaced_after_the_last_full_read_is_not_deleted(lab, tmp_path, monkeypatch, change):
    """B3 (undo): delete names the object only. Another administrator replaces the gateway by one of the same name with
    another key (or deletes it) right after the whole configuration was read before the delete. Before the fix the
    delete removed the foreign object and the undo reported removed. The identity is read once more right before
    the delete: rejected secret_object_changed (replaced) or secret_object_changed (gone), nothing written."""
    from netops_admin import secret_object

    runtime = lab()
    _preview, record = created(runtime)
    ready = execute.preview_undo(runtime, record["change_id"], "remove", issue=True)
    assert ready["result"] == "ready", ready
    real = secret_object.remove_plan
    calls = []

    def remove_plan(*args, **kwargs):
        plan = real(*args, **kwargs)
        calls.append(plan)
        if len(calls) == 2:  # the read in _execute_remove, right before the delete
            device = runtime.lab.device
            if change == "replaced":
                device.reencrypt(PHASE1, GATEWAY, "psksecret")  # deleted and created again with another key
            else:
                del device.tables[PHASE1].objects[GATEWAY]
                del device.derived[GATEWAY]
            runtime.lab.store(device)
        return plan

    monkeypatch.setattr(secret_object, "remove_plan", remove_plan)
    attempt = execute.undo(runtime, record["change_id"], "remove", ready["plan_sha256"])
    device = runtime.lab.device
    assert attempt["result"] == "rejected" and attempt["reason_codes"] == ["secret_object_changed"], (
        attempt["result"], steps(attempt), "present after: %s" % (GATEWAY in device.tables[PHASE1].objects))
    assert "change_start" not in steps(attempt) and len(device.applied_blocks) == 1
    assert (GATEWAY in device.tables[PHASE1].objects) == (change == "replaced")
    assert runtime.store.blocked("lab") is None
    no_canary(runtime, tmp_path, ready, attempt)


# ------------------------------------------------------------------------------------------- N2: L-AF4-1 references

_WTP_PROFILE = ['config wireless-controller wtp-profile', '    edit "af34-prof"', '        config radio-1',
                '            set vap-all manual', '            set vaps "af34-vap"', '        end', '    next', 'end']
_WTP_OVERRIDE = ['config wireless-controller wtp', '    edit "FP231FTF00000001"', '        set wtp-profile "other"',
                 '        config radio-1', '            set override-vaps enable',
                 '            set vaps "guest" "af34-vap"', '        end', '    next', 'end']
_VDOM = ['config vdom', '    edit "v2"', '        config system zone', '            edit "z2"',
         '                set interface "af34-gw"', '            next', '        end', '    next', 'end']
_SNMP_NAMED = ['config system replacemsg-group', '    edit "af34-rmg"', '        set comment "af34-snmp"', '    next', 'end']


def _referenced(device, where):
    if where == "group":
        device.tables[GROUP].objects["af34-g"] = {"attrs": {"member": "af34-user"}, "children": {}}
    elif where == "admin":
        device.admin_group = "af34-user"  # system admin: remote-group "af34-user"
    elif where == "policy":
        device.policies["9"] = {"srcintf": "port1", "dstintf": "port2", "srcaddr": "all", "dstaddr": "all",
                                "action": "accept", "schedule": "always", "service": "HTTP", "users": "af34-user"}
    else:
        device.snapshot_extra = {"wtp-profile": _WTP_PROFILE, "wtp-override": _WTP_OVERRIDE, "vdom": _VDOM,
                                 "snmp": _SNMP_NAMED}[where]


@pytest.mark.parametrize(("table", "key", "changes", "where", "code"), [
    (LOCAL, "af34-user", LOCAL_CHANGES, "group", "secret_object_active"),
    (LOCAL, "af34-user", LOCAL_CHANGES, "admin", "secret_object_active"),
    (LOCAL, "af34-user", LOCAL_CHANGES, "policy", "secret_object_active"),
    (SNMP, "af34-snmp", SNMP_CHANGES, "snmp", "secret_object_active"),
    (VAP, "af34-vap", VAP_CHANGES, "wtp-profile", "fortios_derived_object_in_use"),
    (VAP, "af34-vap", VAP_CHANGES, "wtp-override", "fortios_derived_object_in_use"),
    # a snapshot with VDOM sections is refused as a whole before the scan (the profiles evaluate one VDOM)
    (PHASE1, GATEWAY, PHASE1_CHANGES, "vdom", "unspecified_refusal"),
])
def test_n2_a_reference_anywhere_stops_the_removal(lab, table, key, changes, where, code):
    """L-AF4-1: the name of the object (or of its interface) as a whole token in any attribute outside its own edit,
    in any section, nested section or VDOM of the public snapshot: a user local in a group, named by an administrator
    (remote-group) or by a policy (users); an SNMP user named anywhere (FortiOS has no measured reference to it, the
    scan is generic); a VAP in a WTP profile or a WTP override. A gateway interface in a zone of another VDOM: the
    snapshot with VDOM sections is refused as a whole before the scan ("vdom sections that this profile does not
    evaluate"), so nothing is removed either."""
    runtime = lab()
    _preview, record = created(runtime, table, key, changes)
    assert record["result"] == "confirmed", steps(record)
    device = runtime.lab.device
    _referenced(device, where)
    runtime.lab.store(device)
    refused = execute.preview_undo(runtime, record["change_id"], "remove", issue=True)
    assert refused["result"] == "rejected" and refused["reason_codes"] == [code], refused
    if where == "vdom":
        assert "vdom sections" in refused["reasons"][0], refused
    assert len(runtime.lab.device.applied_blocks) == 1


# ------------------------------------------------------------------------------------------- N2:


@pytest.mark.parametrize(("changes", "code"), [
    ({"remote-gw": "192.0.2.1"}, "port_protected"),       # the management address of the device
    ({"remote-gw": "198.51.100.15"}, "port_protected"),   # the address of the check account
    ({"interface": "wan1"}, "port_protected"),            # a protected interface (protected_exposure)
])
def test_n2_a_gateway_on_the_management_path_is_refused(lab, changes, code):
    runtime = lab()
    preview = execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, "create", dict(PHASE1_CHANGES, **changes)))
    assert preview["result"] == "rejected" and preview["reason_codes"] == [code], preview
    assert not runtime.lab.device.applied_blocks


@pytest.mark.parametrize("case", ["phase2", "wtp-profile", "wtp-override"])
def test_n2_a_create_whose_name_is_already_used_is_refused(lab, case):
    """Design A 3.3: a gateway is created only without a Phase 2 (a Phase 2 that already names it would bring the
    tunnel up at once) and a VAP only unassigned (a WTP profile or override that already names it would broadcast
    it at once): the create is refused before any write, the name is in use."""
    device = FakeFortiOSAF34()
    if case == "phase2":
        device.add_phase2("af34-p2", GATEWAY)
        table, key, changes = PHASE1, GATEWAY, PHASE1_CHANGES
    else:
        _referenced(device, case)
        table, key, changes = VAP, "af34-vap", VAP_CHANGES
    runtime = lab(device)
    preview = execute.preview(runtime, "lab", ask(table, key, "create", changes))
    assert preview["result"] == "rejected" and "already used" in preview["reasons"][0], preview
    assert not runtime.lab.device.applied_blocks


# ------------------------------------------------------------------------------------------- N4


def test_n4_a_second_create_of_the_same_key_gets_the_versions_of_its_updates(lab, monkeypatch):
    """N4: create -> removed by hand outside NetOps -> a new create of the same key -> update. The version of the
    update belongs to the second create (the object on the device), never to the first one. The change ids rise
    (the journal lists records by change id), so before the fix the first create was found first and took it."""
    counter = itertools.count(1)
    real = secrets.token_hex
    monkeypatch.setattr(secrets, "token_hex", lambda nbytes=None: "%032x" % next(counter) if nbytes == 16 else
                        real(nbytes))
    runtime = lab()
    _preview, first = created(runtime)
    assert first["result"] == "confirmed", steps(first)
    device = runtime.lab.device
    del device.tables[PHASE1].objects[GATEWAY]  # removed by hand outside NetOps
    del device.derived[GATEWAY]
    runtime.lab.store(device)
    _preview, second = created(runtime)
    assert second["result"] == "confirmed", steps(second)
    assert first["change_id"] < second["change_id"]
    preview = execute.preview(runtime, "lab", ask(PHASE1, GATEWAY, "update", {"comments": "AF3 second gateway"}))
    updated = execute.apply(runtime, "lab", ask(PHASE1, GATEWAY, "update", {"comments": "AF3 second gateway"}),
                            expected_plan_sha256=preview["plan_sha256"])
    assert updated["result"] == "confirmed", steps(updated)
    versions = {record["change_id"]: [item["change_id"] for item in runtime.store.operation(
        record["change_id"])["identity"]["versions"]] for record in (first, second)}
    assert versions == {first["change_id"]: [first["change_id"]],
                        second["change_id"]: [second["change_id"], updated["change_id"]]}, versions
    ready = execute.preview_undo(runtime, second["change_id"], "remove", issue=True)
    assert ready["result"] == "ready", ready
    stale = execute.preview_undo(runtime, first["change_id"], "remove")
    assert stale["result"] == "rejected" and stale["reason_codes"] == ["secret_object_changed"], stale
