"""Fortinet in the device access of the Admin: the held sessions of an operation, their reads and writes, and the
schema access.

The Admin's access (netops_admin.access.DeviceAccess) keeps the accounts and the operation; its methods call these
functions with itself as `access`. What belongs to the role comes from the Admin host or as an argument. A refusal is an
error of netops_core.api (the Admin converts it); an error of the access itself passes unchanged.
"""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
from functools import partial
import re
import time

from netops_core import hostkey, platforms, schema, session, session_steps, ssh, vault
from netops_core.api import (
    ADMIN_CONFIGURATION_INVALID, ANSWER_UNREADABLE, AccessError, AuditSessionLost, Rejected,
)
from netops_core.domain import Role
from netops_core.host import current_host
from netops_core.session_steps import LINE_TIMEOUT_SECONDS, _answer, _line_seconds, _where, _without_secret

from ..audit import collect_adc as _adc, fortiadc_audit
from ..disclosure import fortios_redact
from ..plan import fortios, fortios_write_scope, schema_runtime
from . import access as _read, apply as _apply, exec_fortiadc
from .schema_access import _enter, _fortios_missing, _fortios_show, _leave, _scope_transition

FORTINET = ("fortios", "fortiadc")
OWN_SESSION_REFUSED = "Fortinet interactive SSH needs the operation session"
AUDIT_SESSION_LOST = str(AuditSessionLost())
# The full FortiADC configuration export for the auditor rules, read with the write account in
# the session of the operation. A login runs only when the operation has none yet (preview, doctor), within
# LOGIN_TIMEOUT_SECONDS; the identity and the export then share SNAPSHOT_TIMEOUT_SECONDS and FORTIADC_AUDIT_BYTES
# (counted from the bytes the transport received) with the pager and idle limits of fortiadc_audit.
FORTIADC_AUDIT_UNREADABLE = "fortiadc_audit_unreadable"
FORTIADC_AUDIT_BYTES = fortiadc_audit.MAX_BYTES


class SessionState:
    """The Fortinet attributes of a device access before its first operation."""

    _fortinet_shells = None
    _fortinet_public = None
    fortios_redaction_values = ()
    _fortios_snapshot_seconds = 0


def _admin():
    return current_host(Role.ADMIN)


def as_api(access):
    """The access as the plugin's readers take it: its refusals are errors of netops_core.api."""
    return _admin().execute.as_api(access)


def fortiadc_audit_rejected(failure: str) -> Rejected:
    """The refusal of an unreadable FortiADC audit export; ``failure`` is a fixed class or integrity reason."""
    return Rejected(["the FortiADC configuration export for the auditor rules could not be read completely (%s)"
                     % failure], reason_codes=[FORTIADC_AUDIT_UNREADABLE],
                    reason_details=[{"code": FORTIADC_AUDIT_UNREADABLE, "class": failure}])


def fortios_version_record(status):
    try:
        model, version, build = platforms.version_record(status)
    except platforms.VersionRecordError:
        return None
    if not model.startswith(platforms.PRODUCT_HARDWARE["fortios"]):
        return None
    return model, version, build


def keep_redaction_values(access):
    """The credentials of the access are masked in every FortiOS answer."""
    if access.device.platform == "fortios":
        access.fortios_redaction_values = fortios_redact.known_values(
            (access.credential.use(), access.check_credential.use()))


@contextmanager
def operation(access):
    """The sessions of one operation: one per account, closed at its end."""
    with fortios.parsed_texts(), ExitStack() as stack:
        access._fortinet_stack = stack
        access._fortinet_shells = {}
        access._fortinet_login_times = {}
        access._fortinet_public = {}
        try:
            yield access
        finally:
            access._fortinet_shells = None
            access._fortinet_public = None


def snapshot(access):
    if access.device.platform == "fortios":
        return _fortios_snapshot(access)
    # the Auditor collector has no FortiADC steps: Admin composes the four sections it plans against
    try:
        with access.operation():
            return exec_fortiadc.snapshot(as_api(access))
    except (Rejected, AuditSessionLost):
        raise
    except Exception as exc:
        raise AccessError("snapshot collection failed: %s" % exc) from None


def query_read(access, credential, address, command, limit, any_status):
    with access._fortinet(credential, address) as shell:
        return _read.query_read(access.device.platform, shell, command, limit,
                                profile_read=as_api(access)._profile_read,
                                writer=credential is access.credential, any_status=any_status)


def query_answer(access, command, result, any_status, raw):
    return _read.query_answer(
        access.device.platform, access.device.name, command, result, is_show=_fortios_show,
        configuration=_admin().configuration, key=access.secret_tag_key,
        forbidden=access.fortios_redaction_values, any_status=any_status, raw=raw)


@contextmanager
def interactive_reader(access, spec, check):
    """The read function of one held session whose prompt carries the device name."""
    host = _admin()
    if check:
        reader = access._fortinet(access.check_credential, access.device.check_address or access.device.address)
    else:
        reader = access._fortinet(access.credential)
    with reader as shell:
        access._verify_fortinet_hostname(shell, spec)

        def read(command):
            return _read.interactive_read(
                access.device.platform, access.device.name, shell, command, spec,
                line_seconds=_line_seconds, read_seconds=access.read_seconds, is_show=_fortios_show,
                configuration=host.configuration, key=access.secret_tag_key,
                forbidden=access.fortios_redaction_values)

        yield read


def _public_fortios(access, answer):
    return _read.public_fortios(_admin(), access, answer)


def _is_fortinet(access):
    device = getattr(access, "device", None)
    return getattr(device, "platform", None) in FORTINET


@contextmanager
def _fortinet(access, credential, address=None, *, login_seconds):
    with access.operation():
        audited_writer = access.device.platform == "fortiadc" and credential is access.credential
        # Keep failed attempts and closed sessions in the map until operation exit.
        if credential.login not in access._fortinet_shells:
            access._fortinet_shells[credential.login] = None
            began = time.monotonic()
            try:
                shell = access._fortinet_stack.enter_context(session.fortinet_session(
                    access.device, credential, address=address, connect_timeout_seconds=login_seconds,
                ))
            except hostkey.HostKeyError as exc:
                raise AccessError("host key check failed: %s" % exc) from None
            except (session.SessionError, ssh.SshError, OSError) as exc:
                if audited_writer:
                    raise AuditSessionLost(_adc.fortiadc_failure(exc, True)) from None
                raise
            access._fortinet_shells[credential.login] = shell
            access._fortinet_login_times[credential.login] = (began, time.monotonic())
        shell = access._fortinet_shells[credential.login]
        yield _read.require_shell(shell, audited_writer=audited_writer)


def fortios_login_times(access):
    return dict(access._fortinet_login_times)


def fortios_rescue(access, rescue, *, login_seconds):
    credential = vault.load(access.device.vault, names=[rescue["credential"]]).credential(rescue["credential"])
    return _fortios_path(access, credential, _read.require_rescue(credential.login, rescue), login_seconds)


def fortios_managed_path(access, address, *, check=False, login_seconds):
    credential = access.check_credential if check else access.credential
    return _fortios_path(access, credential, address, login_seconds)


@contextmanager
def _fortios_path(access, credential, address, login_seconds):
    began = time.monotonic()
    with session.fortinet_session(access.device, credential, address=address,
                                  connect_timeout_seconds=login_seconds) as shell:
        opened = (began, time.monotonic())
        _read.verify_fortios_path(_admin(), as_api(access), shell)
        yield opened


def space_fortios_login(access, *, check=False, fresh=False, deadline=None):
    credential = access.check_credential if check else access.credential
    if not fresh and credential.login in (access._fortinet_shells or {}):
        return
    now = time.monotonic()
    wait = _read.fortios_login_wait(now, getattr(access, "_fortinet_login_times", {}), deadline)
    if wait:
        time.sleep(wait)


def fresh_fortios_query(access, command, *, check=False, allow_missing=False, login_seconds):
    credential, address = (access.check_credential, access.device.check_address or access.device.address) if check else (
        access.credential, access.device.address)
    with session.fortinet_session(access.device, credential, address=address,
                                  connect_timeout_seconds=login_seconds) as shell:
        return _read.fresh_fortios_query(_admin(), as_api(access), shell, command,
                                          allow_missing=allow_missing)


def renew_lost_session(access) -> bool:
    """Forget the held write session of this operation when it was lost (closed), so the next command of the
    operation logs in again. Only the removal of the own safeguard objects after an interrupted installation
    calls it (the API user, its access profile and key of the webhook safeguard): that removal names its objects
    and reads them back, so it may run on a new session; a lost write itself is never continued."""
    if not access.write_session_lost():
        return False
    del access._fortinet_shells[access.credential.login]
    return True


def write_session_lost(access) -> bool:
    if access._fortinet_shells is None:
        return False
    shell = access._fortinet_shells.get(access.credential.login)
    return shell is not None and shell._closed


def fortiadc_session_logins(access):
    return tuple(login for login, shell in (access._fortinet_shells or {}).items()
                 if shell is not None and not shell._closed)


def fortiadc_audit_read(access, *, login_seconds, plugin_call):
    """One validated read of the FortiADC configuration export with the write account.

    Returns ``fortiadc_audit.Audited`` with its live context. The read uses the write session of the operation;
    it logs in only when the operation has not tried to yet (preview, doctor). A lost write session (closed, or
    its login failed earlier in the operation) raises AuditSessionLost without a new login. A failed first
    login, a refused, limited or malformed read with the session still open raise Rejected with
    fortiadc_audit_unreadable and a fixed class, never device text."""
    if access.device.platform != "fortiadc":
        raise AccessError("the FortiADC audit export is read only from a FortiADC")
    with access.operation():
        login = access.credential.login
        if login not in access._fortinet_shells:
            # Keep the failed attempt in the map, as _fortinet does: the operation never logs in twice.
            access._fortinet_shells[login] = None
            try:
                shell = access._fortinet_stack.enter_context(session.fortinet_session(
                    access.device, access.credential, connect_timeout_seconds=login_seconds,
                ))
            except (hostkey.HostKeyError, session.SessionError, ssh.SshError, OSError) as exc:
                raise fortiadc_audit_rejected(_adc.fortiadc_failure(exc, True)) from None
            access._fortinet_shells[login] = shell
        shell = access._fortinet_shells[login]
        return plugin_call("access.fortiadc_audit_read", "fortiadc",
                           dict(access=as_api(access), shell=shell, login=login),
                           target=access.device.name, device=access.device, session=shell)


def snapshot_for_audit(access):
    """Return the public snapshot and its audit input from one FortiOS show."""
    return _fortios_snapshot(access, for_audit=True)


def _fortios_snapshot(access, for_audit=False):
    began = time.monotonic()
    result = _read.fortios_snapshot(_admin(), as_api(access), for_audit)
    access._fortios_snapshot_seconds = time.monotonic() - began
    return result


@contextmanager
def _fortios_context(access, shell, domain):
    with _read.fortios_context(shell, domain):
        yield


def _scoped_show(access, shell, command):
    return _read.scoped_show(as_api(access), shell, command)


def _require_vdom(access, shell, domain):
    return _read.require_vdom(as_api(access), shell, domain)


def _vdom_snapshot(access, shell):
    return _read.vdom_snapshot(_admin(), as_api(access), shell)


def _profile_read(access, shell, command, limit, keep_refusal):
    return _read.profile_read(as_api(access), shell, command, limit, keep_refusal)


def _fortinet_read(access, shell, command, seconds, *, keep_refusal=False, capture_max_bytes=None):
    return _read.fortinet_read(access.device.platform, shell, command, seconds, keep_refusal=keep_refusal,
                               capture_max_bytes=capture_max_bytes)


def _verify_fortinet_hostname(access, shell, spec):
    return _apply.verify_fortinet_hostname(shell, spec)


def _writer(access):
    return access._fortinet(access.credential)


def fortios_maintenance_command(access, command, *, question=None, required=False, sent=None, seconds=30):
    return _apply.fortios_maintenance_command(partial(_writer, access), command, question=question, required=required,
                                              sent=sent, seconds=seconds)


def _fortinet_password(access, shell, command, seconds, *, typed=None, required=False):
    return _apply.fortinet_password(shell, access.credential.use, command, seconds, typed=typed, required=required)


def _fortinet_apply(access, steps, spec):
    def begin_answers(answers):
        access.last_answers = answers

    tools = _apply.LineTools(session_steps._step, _enter, _leave, _where, _without_secret, _answer,
                             _line_seconds, _scope_transition)
    reader = as_api(access)
    return _apply.fortinet_apply(partial(_writer, access), reader, steps, spec, tools=tools,
                                 begin_answers=begin_answers, require_vdom=reader._require_vdom)


def fortiadc_confirm_action(access, command, spec):
    return _apply.fortiadc_confirm_action(partial(_writer, access), as_api(access), command, spec)


def fortiadc_ha_query(access, command):
    return _apply.fortiadc_ha_query(partial(_writer, access), access.device.platform, command)


def fortiadc_reboot_return(access, sleep):
    from socket import create_connection

    def release():
        shell = access._fortinet_shells.pop(access.credential.login, None)
        if shell is not None:
            shell.close()

    return _apply.fortiadc_reboot_return(access.device, release if access._fortinet_shells is not None else None,
                                        sleep, create_connection)


def _abort_block(access, shell, original, spec):
    return _apply.abort_block(shell, original, spec, _line_seconds)


def generate_api_key(access, command: str, spec) -> str:
    """Return only the validated key line expected by the webhook installer."""
    if getattr(access.credential, "kind", None) != "password":
        raise AccessError("the API key needs a password write credential")
    if not _admin().access.HOSTNAME.fullmatch(
            spec.anchor.decode("ascii", "replace").strip().rstrip(".")):
        raise AccessError("the device hostname is not usable as a prompt anchor")
    if _is_fortinet(access):
        return _apply.generate_api_key(partial(_writer, access), access.credential.use, command, spec)
    try:
        with access._session() as shell:
            access._login(shell, spec)
            shell.send(command)
            index, asked = shell.expect([_admin().access.PASSWORD_PROMPT, spec.anchor], LINE_TIMEOUT_SECONDS)
            if index != 0:
                raise AccessError("the device did not ask for the administrator password")
            shell.send(access.credential.use())
            _index, answer = shell.expect([spec.anchor], LINE_TIMEOUT_SECONDS)
            shell.expect(list(spec.ends), LINE_TIMEOUT_SECONDS)
    except session.SessionError as exc:
        raise AccessError("interactive session failed while generating the API key: %s" % exc) from None
    return fortios.api_key((asked + answer).decode("utf-8", "replace"), response=True)


class SchemaAccess:
    def __init__(self,base,device):
        self.base=base;self.device=device;self.credential=base.credential;self.check_credential=base.check_credential
        self.lib,_=schema_runtime.policy(device)
        status=base.query("get system status")
        try:identity=platforms.version_record(status)
        except platforms.VersionRecordError:identity=None
        names=re.findall(r"(?m)^Hostname:\s+([A-Za-z0-9][A-Za-z0-9_.-]{0,63})\s*$",status)
        if identity is None or len(names)!=1:raise Rejected(["schema live identity cannot be established"],
                                                            reason_codes=[ANSWER_UNREADABLE])
        try:self.lib.require_identity(*identity)
        except ValueError:raise Rejected(["schema live identity differs from the measured library"],
                                         reason_codes=[ADMIN_CONFIGURATION_INVALID]) from None
        self.hostname=names[0]
        # A composed schema read has no #config-version header; the verified identity names its model
        # and firmware (the measured volatile values of fortios_redact.VOLATILE are left out of secret_digest only for
        # that model and firmware)
        self.firmware=fortios_redact.firmware_identity(identity[0],identity[1],identity[2])
        self.spec=schema_runtime.exec_fortios.prompt_spec(self.hostname)

    @property
    def fortios_redaction_values(self):
        # the known values of the DeviceAccess this schema session reads through: every schema read and readback
        # (schema_runtime, exec_fortios) masks and digests with the same values as the base read
        return self.base.fortios_redaction_values

    def _public_fortios(self, answer, *, prompt_hostname=None):
        return fortios_redact.public_text(answer, self.base.secret_tag_key, getattr(self, "firmware", None),
                                          prompt_hostname=prompt_hostname, forbidden=self.fortios_redaction_values,
                                          configuration=_admin().configuration)

    def _require_vdom(self,domain):
        if domain not in self.device.schema["vdoms"]:
            raise Rejected(["schema live VDOM is outside the declared binding"],
                           reason_codes=[ADMIN_CONFIGURATION_INVALID])
        try:
            # the VDOM inventory is parsed from the public answer only
            answer=self._context(None,fortios_write_scope.INVENTORY)
            table=fortios_write_scope.inventory(self._body(answer))
        except Exception:
            raise Rejected(["schema live VDOM inventory cannot be established"],
                           reason_codes=[ANSWER_UNREADABLE]) from None
        if table is None or domain not in table.entries:
            raise Rejected(["schema live VDOM does not exist"], reason_codes=[ADMIN_CONFIGURATION_INVALID])

    def _context(self, domain, command, check=False, allow_not_found=False, raw=False):
        """The answer of one command in the global or VDOM context. A show answer passes the input boundary
        unless ``raw`` - only the composition of a whole snapshot (redacted once as a
        whole, so the tags carry the full paths) and the own safeguard check read it raw."""
        answer=self._context_raw(domain, command, check, allow_not_found)
        if raw or not _fortios_show(command):
            return answer
        return self._public_fortios(answer, prompt_hostname=getattr(self, "hostname", None))

    def _context_raw(self, domain, command, check=False, allow_not_found=False):
        if domain is not None:
            self._require_vdom(domain)
        credential = self.check_credential if check else self.credential
        address = self.device.check_address or self.device.address if check else self.device.address
        try:
            with self.base._fortinet(credential, address) as shell:
                self.base._verify_fortinet_hostname(shell, self.spec)
                home = shell.context
                current = []
                if check and domain is not None:
                    status = self.base.check_query("get system status")
                    current = re.findall(r"(?m)^Current virtual domain:[ \t]+(\S+)[ \t]*$", status)
                direct = domain is not None and current == [domain] and home in (None, domain)
                if direct:
                    return self._read_scope(shell, command, allow_not_found)
                context = "global" if domain is None else "vdom"
                if home == context:
                    shell.close()
                    raise Rejected(["schema live session is already in the requested CLI context"],
                                   reason_codes=[ANSWER_UNREADABLE])
                self._navigate(shell, "config " + context, context)
                try:
                    if domain is not None:
                        self._navigate(shell, "edit " + schema.quoted(domain), domain)
                    return self._read_scope(shell, command, allow_not_found)
                finally:
                    if not shell._closed:
                        self._navigate(shell, "end", home)
        except session.SessionError as exc:
            raise Rejected(["schema live read failed: %s" % exc], reason_codes=[ANSWER_UNREADABLE]) from None

    def _navigate(self, shell, command, expected):
        result = shell.run(command, timeout_seconds=60, idle_timeout_seconds=60)
        if (result.rc or result.continuation or result.context != expected
                or fortios.cli_error("\n" + result.stdout.decode("utf-8", "replace")) is not None):
            shell.close()
            raise Rejected(["schema live CLI context could not be verified"], reason_codes=[ANSWER_UNREADABLE])

    def _read_scope(self, shell, command, allow_not_found):
        result = self.base._fortinet_read(shell, command, 180 if command == "show" else 60,
                                         keep_refusal=allow_not_found, capture_max_bytes=schema_runtime.MAX_BYTES)
        text = fortios_redact.decode_config(result.stdout)
        if (result.rc or fortios.cli_error("\n" + text)) and not (allow_not_found and _fortios_missing(text)):
            raise Rejected(["schema live read context was refused"], reason_codes=[ANSWER_UNREADABLE])
        return text

    def snapshot(self, check=False):
        with self.base.operation():
            return self._snapshot(check)

    @property
    def secret_tag_key(self):
        return self.base.secret_tag_key

    def raw_snapshot(self):
        """The unredacted composed snapshot of the write account, only for the audit gate of exec_fortios.audit_source.
        It stays in memory and is excluded from plan hashes."""
        with self.base.operation():
            return self._snapshot(False, raw=True)

    def snapshot_for_audit(self):
        with self.base.operation():
            return self._snapshot(False, for_audit=True)

    def _snapshot(self, check, raw=False, for_audit=False):
        fortios.forget_parsed()
        outputs={}
        for domain in [None]+self.device.schema["vdoms"]:
            outputs[domain]=self._body(self._context(domain,"show",check,raw=True))
        text="config global\n"+outputs[None]+"end\nconfig vdom\n"
        for domain in self.device.schema["vdoms"]:
            text+="edit "+schema.quoted(domain)+"\n"+outputs[domain]+"next\n"
        text+="end\n"
        # the live schema snapshot composed of the global and VDOM show passes the boundary too
        composed=text
        text=self._public_fortios(text)
        tree=schema_runtime._shared(text)
        schema_runtime.scoped_fortios.views(self.lib,tree)
        if for_audit:
            return text, composed
        return composed if raw else text

    def observe(self, plan):
        with self.base.operation():
            return self._observe(plan)

    def _observe(self, plan):
        domains=list(dict.fromkeys(step["operation"]["scope"] for step in plan["schema_plan"]["operations"]))
        text="config global\n"
        if None in domains:
            text+=self._body(self._context(None,"show",True,raw=True))
        text+="end\nconfig vdom\n"
        for domain in domains:
            if domain is not None:
                text+="edit "+schema.quoted(domain)+"\n"+self._body(self._context(domain,"show",True,raw=True))+"next\n"
        text+="end\n"
        text=self._public_fortios(text)
        tree=schema_runtime._parse(text)
        schema_runtime._generated(tree,plan,"after")
        objects=[]
        for step in schema_runtime.targets(plan["schema_plan"]):
            _,_,node=schema_runtime.schema_plan._locate(tree,self.lib,step["operation"])
            objects.append(schema_runtime.schema_plan._digest(schema_runtime.schema_plan._state(node) if node is not None else None))
        return {"objects":objects}

    def _body(self, answer, required=True):
        # Check the whole reply before cutting out its blocks. Keep the original values internally so the composed
        # snapshot can bind them to their global or VDOM paths.
        lines=[]
        fortios_redact.redact(answer, normalized_lines=lines, prompt_hostname=getattr(self,"hostname",None),
                              forbidden=self.fortios_redaction_values,
                              configuration=_admin().configuration)
        start=next((i for i,x in enumerate(lines) if re.match(r"[ \t]*config[ \t]+",x)),None)
        end=max((i for i,x in enumerate(lines) if x.strip()=="end"),default=-1)
        if start is not None and end>=start:
            return "\n".join(lines[start:end+1])+"\n"
        if required:
            raise Rejected(["schema live snapshot boundaries are missing"], reason_codes=[ANSWER_UNREADABLE])
        return answer

    def query(self,command,raw=False):
        allow_missing=re.fullmatch(r"show system automation-(?:action|trigger|stitch) "+re.escape(schema_runtime.fortios.SAFEGUARD_PREFIX)+r"[0-9a-f]{12}-[ats]",command) is not None
        answer=self._context(None,command,allow_not_found=allow_missing,raw=True)
        if not _fortios_show(command):
            return answer
        body=self._body(answer, required=False)
        if raw:
            return body
        return self._public_fortios(body)

    def raw_query(self,command):
        """The unredacted answer for the own safeguard check of exec_fortios (DeviceAccess.raw_query)."""
        return self.query(command,raw=True)

    def apply(self,lines,spec):
        return self.base.apply(lines,spec)
