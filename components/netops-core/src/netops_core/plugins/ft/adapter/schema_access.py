"""FortiOS CLI frames, scope checks and schema read classification."""

from ..identity import fortios as core_fortios
from ..plan import fortios


def _scope_transition(frames, command, home, context, continuing):
    if continuing or len(frames) != 1:
        return True
    scope, _ = frames[0]
    if scope not in ("config global", "config vdom"):
        return True
    if command == scope:
        return context == scope.split()[1]
    if command == "end":
        return context == home
    if scope == "config vdom" and command.startswith("edit "):
        tokens = core_fortios.tokenize(command)
        return len(tokens) == 2 and context == tokens[1]
    return True


def _fortios_show(command) -> bool:
    """Whether a FortiOS command is a show (its answer is configuration): the first word separated by any whitespace
    (a tab, several spaces), in any case and also abbreviated as the CLI accepts it (sh, sho). Fail-closed: a command
    that is no text is treated as a show."""
    if not isinstance(command, str):
        return True
    words = command.split()
    return bool(words) and len(words[0]) >= 2 and "show".startswith(words[0].casefold())


def _fortios_missing(text):
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    return lines in ([fortios.NOT_FOUND], [fortios.NOT_FOUND, "Command fail. Return code -3"])


def _enter(frames, text):
    words = text.strip().split(None, 1)
    if words[:1] == ["config"]:
        frames.append([text.strip(), None])
    elif words[:1] == ["edit"] and frames:
        frames[-1][1] = text.strip()


def _leave(frames, text):
    word = text.strip()
    if word == "next" and frames:
        frames[-1][1] = None
    elif word == "end" and frames:
        frames.pop()
