"""Fortinet reads over a caller-owned, pinned connection."""

from contextlib import ExitStack, contextmanager

from netops_core import prompt as core_prompt, session as core_session, ssh as core_ssh
from netops_core.transport_read import PlannedCommands as PlannedCommands, sending, was_sent

from ..identity.dialog import DENIED_ACTION, FortinetResult
from ..identity.scope import ProductIdentityRefused
from . import fortiadc_diagnostics


class FortinetReader:
    """Reuse the endpoint, session or first failure within one operation.

    The caller supplies resolve(platform) and open_session(address, platform,
    capture_max_bytes). The latter owns pacing and budget accounting and
    returns a context manager for the connection and its lane.
    """

    def __init__(self, auth, stack, *, resolve, open_session, shell):
        self.auth = auth
        self.stack = stack
        self.resolve = resolve
        self.open_session = open_session
        self.shell = shell
        self.endpoint = self.cli = self.failure = None

    def target(self, platform):
        if self.failure is not None:
            raise self.failure
        if self.endpoint is None:
            try:
                self.endpoint = self.resolve(platform)
            except Exception as exc:
                self.failure = exc
                raise
        return self.endpoint

    def session(self, platform, *, capture_max_bytes=None):
        if self.failure is not None:
            raise self.failure
        if self.cli is None:
            try:
                address, _ = self.target(platform)
                self.cli = self.stack.enter_context(self.open_session(address, platform, capture_max_bytes))
            except Exception as exc:
                self.failure = exc
                raise
        return self.cli

    @contextmanager
    def cleanup_shell(self, platform):
        if not getattr(self.cli, "_closed", False):
            raise ValueError("the diagnostic session is still open")
        self.stack.close()
        with ExitStack() as stack:
            repair = FortinetReader(self.auth, stack, resolve=self.resolve,
                                    open_session=self.open_session, shell=self.shell)
            repair.endpoint = self.endpoint
            cli = repair.session(platform, capture_max_bytes=self.cli.max_transcript_bytes)
            yield self.shell(cli, platform, answer_refusal_raises=platform != "fortiadc")


@contextmanager
def fortinet_operation(auth, *, current, resolve, open_session, shell, finish=False):
    """The caller binds the yielded reader in its own operation context."""
    if current is not None and current.auth is auth:
        try:
            yield current
        finally:
            if finish:
                current.stack.close()
        return
    with ExitStack() as stack:
        yield FortinetReader(auth, stack, resolve=resolve, open_session=open_session, shell=shell)


def fortinet_needs_refusal_text(platform, command):
    # These catalogue families interpret specific CLI refusals. Core's run()
    # marks such a command as refused and discards its body.
    if platform == "fortiadc":
        return command in fortiadc_diagnostics.INTERFACE_EXEC_WORDS or command == "diagnose netlink neighbor6 list"
    # A managed switch without PSE ports answers its PoE summary with `switch:<serial> is not PoE capable`
    # before the refusal line (FortiOS 7.6.8); the overview reports that as not applicable.
    # The stacking status and IP source guard reads also name their reason there (FortiSwitch-324G, FortiOS 8.0.3).
    # A FortiExtender read names its cause before the refusal line, for example a missing modem ID (8.0.3).
    return command.startswith(("diagnose wireless-controller ", "diagnose switch-controller switch-info mclag ",
                               "diagnose switch-controller switch-info poe summary ",
                               "diagnose switch-controller switch-info stacking status ",
                               "diagnose switch-controller switch-info ip-source-guard violations ",
                               "get router info bgp neighbors ", "get router info6 bgp neighbors ",
                               "get extender modem-status ", "get extender sys-info "))


def fortinet_exec(reader, platform, command, stdout_consumer=None, *,
                  read_timeout, timeout_seconds, charge_command, cli_refused):
    cli = reader.session(platform)
    timeout = read_timeout(timeout_seconds)
    if stdout_consumer is None and fortinet_needs_refusal_text(platform, command):
        shell = reader.shell(cli, platform, answer_refusal_raises=False)
        text = shell.exec_text(command, timeout)
        rc = int(platform == "fortiadc" and cli_refused(platform, text))
        return FortinetResult(rc, text.encode(), "", "", "")
    options = {"timeout_seconds": timeout, "capture_max_bytes": core_ssh.CAPTURE_MAX_BYTES}
    if stdout_consumer is not None:
        limits = reader.auth.configuration_limits
        options = dict(timeout_seconds=read_timeout(limits.total_seconds),
                       idle_timeout_seconds=limits.idle_seconds, capture_max_bytes=limits.all_bytes)
    framed = stdout_consumer is not None and platform == "fortiadc"
    if framed:
        from ..disclosure.config_fortiadc import DEFAULTS_EXPORT_COMMAND

        if command == DEFAULTS_EXPORT_COMMAND:
            # Default-inclusive FortiADC exports can exceed the ordinary 128-page limit.
            # The stream also stays subject to the configured byte and time limits.
            options["max_pages"] = 512
        # Core strips terminal framing. Feed the observed start/end prompts into the
        # existing ADC normalizer after Core has established each one.
        initial = cli._last_prompt
        first = True

        def framed_consumer(data):
            nonlocal first
            if first:
                data = initial + data
                first = False
            stdout_consumer(data)
    else:
        framed_consumer = stdout_consumer
    try:
        with sending(charge_command, sent=was_sent):
            result = cli.run(command, stdout_consumer=framed_consumer, **options)
    except core_session.SessionError as exc:
        if stdout_consumer is not None and exc.code == "output_limit":
            raise core_ssh.OutputLimitError() from None
        raise
    if result.continuation:
        cli.close()
        raise core_session.SessionError("unexpected Fortinet continuation", code="terminal")
    if framed and result.rc == 0 and not first:
        try:
            stdout_consumer(cli._last_prompt + b"\n")
        except core_ssh.OutputLimitError:
            raise
        except Exception:
            raise core_ssh.OutputConsumerError() from None
    return result


def exec_read(reader, platform, command, stdout_consumer=None, *, execute, identity_probe,
              secret_forms, identity_command):
    """Execute with the pinned endpoint and normalize only FortiOS line endings."""
    address, pinned_line = reader.target(platform)
    options = {"stdout_consumer": stdout_consumer} if stdout_consumer is not None else {}
    result = execute(address, pinned_line, command, platform, **options)
    if (platform == "fortinet" and identity_probe and command == identity_command
            and getattr(result, "refusal", None) == "device_cli_error"):
        raise ProductIdentityRefused(platform, result.rc, "identity_refused")
    if stdout_consumer is not None:
        if result.stdout:
            raise ValueError("streaming transport returned unexpected accumulated output")
        return result.rc, ""
    if platform == "fortinet" and not result.stdout and getattr(result, "action_denied", False):
        # The dialog discards a refusal; the diagnostics need these fixed words to name the missing right.
        return result.rc, DENIED_ACTION
    text = result.stdout.decode("utf-8", "replace")
    if platform == "fortinet":
        # schema_read and the table parsers read this text: pattern rules could destroy CLI syntax.
        secrets = () if identity_probe else secret_forms()
        for value in secrets:
            text = text.replace(value, "<REDACTED>")
        text = text.replace("\r\n", "\n")
        for value in secrets:
            text = text.replace(value, "<REDACTED>")
    cleaned = core_prompt.cleaned(text, platform)
    if platform == "fortiadc" and command in fortiadc_diagnostics.INTERFACE_EXEC_WORDS and result.stderr:
        refusal = fortiadc_diagnostics.interface_exec_refusal(command, cleaned, result.stderr.decode("utf-8", "replace"))
        if refusal:
            cleaned = cleaned.rstrip("\r\n") + "\n" + refusal
    return result.rc, cleaned


def prompt_read(reader, platform, command, *, read_timeout, timeout_seconds):
    shell = reader.shell(reader.session(platform), platform, answer_refusal_raises=False)
    return None, shell.command(command, read_timeout(timeout_seconds))


def execute(services, platform, command, stdout_consumer, *, run):
    """Keep exec and prompt reads inside the operation that owns the connection."""
    with services.operation() as reader:
        return run(reader=reader, platform=platform, command=command, stdout_consumer=stdout_consumer,
                   read_timeout=services.read_timeout, timeout_seconds=services.timeout_seconds,
                   charge_command=services.charge_command, cli_refused=services.cli_refused)


def prompt(services, platform, command, *, run):
    with services.operation() as reader:
        return run(reader=reader, platform=platform, command=command, read_timeout=services.read_timeout,
                   timeout_seconds=services.timeout_seconds)
