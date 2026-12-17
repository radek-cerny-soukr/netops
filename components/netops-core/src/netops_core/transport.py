"""SSH host verification and command execution shared by role adapters."""

from dataclasses import dataclass
import errno
import socket
import subprocess

from . import transport_session as core_session

from . import hostkey, ssh


@dataclass(frozen=True, slots=True)
class SshProfile:
    """The adapter selects the key source and per-device SSH policy."""

    require_enrolled_key: bool
    legacy_ssh: str | None = None
    separate_client_log: bool = False
    suppress_login_banner: bool = False


@dataclass(frozen=True, slots=True, init=False)
class SshTarget:
    """Verify once per target. Each command supplies its own account and budget."""

    host: str
    port: int
    host_key_line: str
    profile: SshProfile

    def __init__(
        self, host: str, port: int, pin: str, profile: SshProfile, *,
        public_key: str | None = None, timeout_seconds=ssh.DEFAULT_TIMEOUT_SECONDS,
        capture_max_bytes=hostkey.KEYSCAN_CAPTURE_MAX_BYTES, keyscan=None,
    ):
        if profile.require_enrolled_key:
            line = hostkey.pinned_line(host, port, pin, public_key)
        else:
            line = hostkey.scan(
                host, port, pin, timeout_seconds, capture_max_bytes=capture_max_bytes,
                run=keyscan, legacy=profile.legacy_ssh,
            )
        object.__setattr__(self, "host", host)
        object.__setattr__(self, "port", port)
        object.__setattr__(self, "host_key_line", line)
        object.__setattr__(self, "profile", profile)

    def run_command(self, login, credential, command: str, **options) -> ssh.Result:
        """Forward execution limits, streaming, session and cancellation unchanged."""
        return ssh.run_command(
            self.host, self.port, login, credential, self.host_key_line, command,
            legacy_ssh=self.profile.legacy_ssh,
            separate_client_log=self.profile.separate_client_log,
            suppress_login_banner=self.profile.suppress_login_banner,
            **options,
        )


# Only these constants and their fixed advice may leave the transport diagnostic boundary.
TRANSPORT_ADVICE = {
    "timeout": "The target did not answer in time (no connection, or no complete answer before the deadline); "
               "check that it is up and reachable from the Helper (routing, firewall, SSH port) before changing "
               "the account or the pinned host key",
    "unreachable": "The target is not reachable from the Helper (no route, or the host is down); check its power, "
                   "address and routing before changing the account or the pinned host key",
    "dns": "The enrolled target name did not resolve; check the host name and the Helper DNS",
    "connection_refused": "The target is reachable but refused the SSH connection; check that SSH is enabled on the "
                          "enrolled port and that administrative access from the Helper is allowed (trusted hosts)",
    "host_key_unavailable": "The target answered but no SSH host key could be read; check its SSH service and key "
                            "negotiation (legacy_ssh) before changing the pinned host key",
    "host_key_mismatch": "The target offered an SSH host key that does not match the enrolled pin; verify the "
                         "device key out of band and re-enroll the pin only for an expected key change",
    "negotiation": "The Helper and the target share no SSH algorithm; set legacy_ssh for this device only if its "
                   "algorithms are intended",
    "auth": "The target refused the login (the host key was verified); check the enrolled account, its password "
            "and a possible lockout",
    "auth_method_unsupported": "The target asked for a second factor or another login prompt that the Helper does "
                               "not answer (the host key was verified); enroll an account that logs in with its "
                               "password alone",
    "disconnected": "The target closed the SSH connection; check its session limits and administrative access, "
                    "then retry",
    "output_limit": "The output exceeded the transport limit; narrow the request",
    "exit_status": "The SSH command ended with a failure exit status; no output was used",
    "transport_failure": "The SSH transport failed for an unclassified reason; check reachability and SSH access "
                         "to the target",
}
TRANSPORT_ERROR_CODES = frozenset(TRANSPORT_ADVICE)
# First match wins: an SSH client message or a fixed transport message, never returned itself.
_TRANSPORT_MARKERS = (
    ("host_key_mismatch", ("remote host identification has changed", "host key verification failed",
                           "host key is not the pinned", "did not offer the pinned")),
    ("output_limit", ("produced more than", "output limit exceeded")),
    ("auth_method_unsupported", ("unsupported non-password authentication", "ssh_auth_method_unsupported")),
    ("auth", ("permission denied", "authentication failed", "refused the credential", "too many authentication failures")),
    ("connection_refused", ("connection refused", "refused the connection")),
    # glibc and musl word these differently ("Network is unreachable", "Network unreachable").
    ("unreachable", ("no route to host", "network is unreachable", "network unreachable", "host is unreachable",
                     "host unreachable", "not reachable")),
    ("dns", ("could not resolve hostname", "name did not resolve", "name or service not known",
             "temporary failure in name resolution")),
    ("timeout", ("timed out", "timeout", "did not finish within", "did not answer")),
    ("negotiation", ("no matching", "share no algorithm", "unable to negotiate")),
    ("disconnected", ("connection reset", "connection closed", "closed by remote host", "closed the connection",
                      "broken pipe", "ended before", "end of file", "eof")),
)
# A host that answered the probe but gave no key is host_key_unavailable; these causes come first.
UNANSWERED_CAUSES = frozenset({"timeout", "unreachable", "dns", "connection_refused", "negotiation", "disconnected"})
_TRANSPORT_EXCEPTIONS = (ssh.SshError, core_session.SessionError, hostkey.HostKeyError, ConnectionError,
                         TimeoutError, socket.gaierror, socket.herror, EOFError, subprocess.TimeoutExpired)
_UNREACHABLE_ERRNOS = frozenset({errno.EHOSTUNREACH, errno.ENETUNREACH, errno.EHOSTDOWN})


def marked_cause(text, latest=False):
    """The class of a fixed message by marker order, or with latest the class named last in client text.

    A device's pre-login banner precedes the client's own failure message, so in client text the last
    marker decides and banner words cannot steer the class.
    """
    text = str(text).lower()
    found = None
    for code, markers in _TRANSPORT_MARKERS:
        position = max(text.rfind(marker) for marker in markers)
        if position >= 0 and not latest:
            return code
        if position >= 0 and (found is None or position > found[0]):
            found = (position, code)
    return found[1] if found else None


def _exception_chain(exc):
    chain, seen = [], set()
    while exc is not None and id(exc) not in seen and len(chain) < 8:
        chain.append(exc)
        seen.add(id(exc))
        exc = exc.__cause__ or (None if exc.__suppress_context__ else exc.__context__)
    return chain


def classified(error, code):
    error.transport_error_code = code
    return error


def client_verdict(error):
    """The class named by the client's closing message (final), else by the last marker of its text (said).

    A device's pre-login banner is printed before the client's own failure message, so no banner word
    can decide the class; a message built from said would repeat it, so callers never classify that.
    """
    final = getattr(error, "final", "") or ""
    if final:
        return marked_cause(final)
    return marked_cause(getattr(error, "said", "") or "", latest=True)


def _typed_cause(error):
    """The class an exception's type or errno proves; None when only its text could tell."""
    if isinstance(error, ssh.OutputLimitError):
        return "output_limit"
    if isinstance(error, core_session.SessionError):
        if error.code in {"timeout", "idle_timeout"}:
            return "timeout"
        if error.code in {"output_limit", "page_limit"}:
            return "output_limit"
        if error.code == "credential_refused":
            return "auth"
        if error.code == "auth":
            return client_verdict(error) or "auth"
        if error.code in {"host_key", "host_key_mismatch"}:
            return "host_key_mismatch"
        if error.code in {"negotiation", "ssh_negotiation"}:
            return "negotiation"
        if error.code == "disconnected":
            # Before the first prompt, Core can retain a fixed verdict from the separate client log.
            return client_verdict(error) or "disconnected"
    if isinstance(error, hostkey.HostKeyUnavailable):
        return "host_key_unavailable"
    if isinstance(error, hostkey.HostKeyError):
        return "host_key_mismatch"
    # Every resolver failure (EAI_NONAME, EAI_NODATA, EAI_FAIL, EAI_AGAIN, ...); its EAI number is no errno.
    if isinstance(error, (socket.gaierror, socket.herror)):
        return "dns"
    if isinstance(error, (TimeoutError, subprocess.TimeoutExpired)):
        return "timeout"
    if isinstance(error, ConnectionRefusedError):
        return "connection_refused"
    if isinstance(error, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError, EOFError)):
        return "disconnected"
    if isinstance(error, OSError) and error.errno in _UNREACHABLE_ERRNOS:
        return "unreachable"
    return None


def transport_error_code(exc, *, legacy_required):
    """Classify local transport exceptions by their real cause; never return exception/device text.

    A class set by the engine or proven by type wins over any text; then the client's verdict; message
    text last, and never one that repeats what the client printed.
    """
    chain = _exception_chain(exc)
    for index, error in enumerate(chain):
        code = getattr(error, "transport_error_code", None)
        if code in TRANSPORT_ERROR_CODES:
            return code
        if isinstance(error, legacy_required):
            # The wrapper only restates a refused negotiation; a verified cause beneath it decides.
            return next(filter(None, map(client_verdict, chain[index + 1:])), "negotiation")
        code = _typed_cause(error)
        if code is not None:
            return code
    for error in chain:
        code = client_verdict(error)
        if code is not None:
            return code
    for error in chain:
        if not getattr(error, "said", ""):
            code = marked_cause(type(error).__name__ + " " + str(error))
            if code is not None:
                return code
    return "transport_failure"


def transport_cause(exc, *, legacy_required):
    """The transport class of a failure that came from the SSH transport, else None (a local refusal)."""
    for error in _exception_chain(exc):
        if (getattr(error, "transport_error_code", None) in TRANSPORT_ERROR_CODES
                or isinstance(error, _TRANSPORT_EXCEPTIONS) or isinstance(error, legacy_required)
                or (isinstance(error, OSError) and error.errno in _UNREACHABLE_ERRNOS)):
            return transport_error_code(exc, legacy_required=legacy_required)
    return None


def transport_failure(code):
    """Only fixed advice is safe to return across the transport boundary."""
    return {"error_code": code, "error": TRANSPORT_ADVICE[code]}


def read_failure(exc, auth, *, legacy_required, safe_error, failure):
    """A transport failure as its class and advice; a local refusal keeps ssh_unavailable and its own text."""
    code = transport_cause(exc, legacy_required=legacy_required)
    if code is None:
        return {"error_code": "ssh_unavailable", "error": safe_error(exc, auth)}
    return failure(code, auth)


def transport_status(exc, *, legacy_required):
    code = transport_error_code(exc, legacy_required=legacy_required)
    return _status(code)


def _status(code):
    return "truncated" if code == "output_limit" else "timeout" if code == "timeout" else "transport_error"


def transport_result(profile, table, query, exc, auth, *, legacy_required, parse, failure):
    code = transport_error_code(exc, legacy_required=legacy_required)
    result = parse(profile, table, query, "", status=_status(code))
    result.update(failure(code, auth))
    return result
