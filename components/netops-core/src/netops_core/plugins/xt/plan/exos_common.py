"""Helpers shared by the Switch Engine (EXOS) planners; they read no module globals."""


def _lower(command):
    return tuple(token.casefold() for token in command.tokens)


class _Entry:
    def __init__(self, name):
        self.name, self.attributes, self.unsupported = name, {}, []
