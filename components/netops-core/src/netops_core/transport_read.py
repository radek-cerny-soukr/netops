"""Shared SSH read diagnostics, terminal text and command budget errors."""

from contextlib import contextmanager
import re

OPENSSH_STDERR_NOTICES = frozenset({
    "** WARNING: connection is not using a post-quantum key exchange algorithm.",
    '** This session may be vulnerable to "store now, decrypt later" attacks.',
    "** This session may be vulnerable to store-now decrypt-later attacks.",
    "** The server may need to be upgraded. See https://openssh.com/pq.html",
})
OPENSSH_KNOWN_HOST_ADDED = re.compile(
    r"Warning: Permanently added '[^'\r\n]+' \([A-Z0-9-]+\) to the list of known hosts\."
)
EMPTY_READ_STDERR_ERROR = "The device read returned unexpected SSH diagnostics without data"
NOT_CONFIGURED_STDERR_ERROR = "The device stated that the function is not configured, with unexpected SSH diagnostics"


def erase_backspaces(text: str) -> str:
    kept: list[str] = []
    for char in text:
        if char != "\b":
            kept.append(char)
        elif kept and kept[-1] != "\n":
            kept.pop()
    return "".join(kept)


def pty_body(data: bytes, command: str, prompt: bytes) -> str:
    text = erase_backspaces(data.decode("utf-8", "replace").replace("\r", ""))
    marker = prompt.decode("ascii")
    if text.endswith(marker):
        text = text[: -len(marker)]
    lines = text.split("\n")
    start, end = 0, len(lines)
    while start < end and not lines[start].strip():
        start += 1
    if start < end and lines[start].strip() == command:
        start += 1
    while start < end and not lines[start].strip():
        start += 1
    while end > start and not lines[end - 1].strip():
        end -= 1
    return "\n".join(lines[start:end])


class PlannedCostExceeded(RuntimeError):
    """A planned step would send more device commands than the proxy reserved for it; nothing more was sent."""

    def __init__(self, sent: int):
        super().__init__("the step's reserved command budget is spent")
        self.sent = sent


class PlannedCommands:
    """The device commands of one planned step: every command line or HTTPS GET is charged before it leaves.

    `charged` is the number of attempts and carries the limit. `sent` is the reported number: a command that the
    transport did not hand over is taken back from it with `unsent`, and stays charged.

    The rendered FortiOS context sequence (`config vdom`, `edit <vdom>`, `end`, `config global`, the login-context
    status and probe) counts command by command, like any read of the step."""

    def __init__(self, limit: int):
        self.limit, self.charged, self.sent, self.exceeded = limit, 0, 0, False

    def charge(self):
        """Charge one command before it is sent; answers the callable that reports it as not sent."""
        if self.charged >= self.limit:
            self.exceeded = True
            raise PlannedCostExceeded(self.sent)
        self.charged += 1
        self.sent += 1
        return self.unsent

    def unsent(self) -> None:
        self.sent -= 1


def was_sent(error) -> bool:
    """False when a transport marked its failure as `unsent`: the command did not reach the device."""
    return not getattr(error, "unsent", False)


@contextmanager
def sending(charge_command, *, sent=lambda error: False, opened=lambda: None):
    """Charge one command and hand it over in the body; a command that did not leave is not reported as sent.

    `charge_command()` raises before the body when the limit is spent, and answers the callable that takes the
    command back from the reported count (None when nothing counts it). A body that also reads the reply names in
    `sent(error)` the failures after which the command had left. A body that opens the connection of its command
    has it counted by `opened()`, unless the command did not leave."""
    unsent = charge_command() if charge_command is not None else None
    try:
        yield
    except BaseException as error:
        if sent(error):
            opened()
        elif unsent is not None:
            unsent()
        raise
    opened()


def overview_transport(operation, budget, *, bind_budget, bind_endpoint):
    """Enter the transport operation of an overview with its budget and a fresh endpoint cache bound.

    A context manager: `bind_budget(budget)` and `bind_endpoint({})` return the callables that withdraw the
    bindings; `operation()` is the role's FortiOS operation, whose reader is the value of the block."""
    @contextmanager
    def transport():
        unbind_budget = bind_budget(budget)
        unbind_endpoint = bind_endpoint({})
        try:
            with operation() as reader:
                yield reader
        finally:
            unbind_endpoint()
            unbind_budget()

    return transport()


def overview_ssh(auth, spec, scope, *, host, sequence_reader=None):
    """Return classified CLI output using the same catalogue and verified VDOM reader as triage.

    `host` carries the role's services: ssh_read_state, read_queries, is_read_sequence, render_read_sequence,
    read_from_device, output_status, capture_max, cli_refused, diagnose_refused, redact_output, triage_read and
    bind_scope(scope) (answers the callable that withdraws it)."""
    platform = auth.ssh_platform
    parameters = dict(spec.parameters)
    auth.require_tcp_port(auth.port)
    _, command, _ = host.ssh_read_state(auth, platform, spec.query, parameters, auth.read_inventory)
    query = host.read_queries[platform][spec.query]
    if sequence_reader is not None and host.is_read_sequence(platform, spec.query):
        answer = sequence_reader(host, auth, platform, spec, parameters)
    else:
        reset = host.bind_scope(scope)
        try:
            answer = host.triage_read(auth, platform, spec.query, parameters, auth.read_inventory)
        finally:
            reset()
    if not answer.get("ok"):
        return answer
    text = answer["text"]
    state = host.output_status(text, rc=answer["rc"], profile=platform, command=command,
                               truncated=len(text.encode("utf-8")) > host.capture_max)
    if state == "empty" and query.empty_allowed:
        return {**answer, "status": "empty"}
    if state != "ok":
        return {**answer, "ok": False, "reason": state}
    return {**answer, "status": "ok"}
