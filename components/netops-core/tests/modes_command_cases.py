"""Inputs of the `netops mode` cases. The expected outputs are pinned in modes_command_expected.json; they were
produced once from the Gateway originals of 1.0.23, not by this package."""
import argparse
import contextlib
import copy
import io
import os

from netops_core.config import modes_command
from netops_core import security_modes

SET_ARGV = [
    ["set", "--admin-gate", "warn", "--reason", "lab"],
    ["set", "--admin-gate", "enforce", "--device", "fw1", "--reason", "back"],
    ["set", "--disclosure", "standard", "--reason", "x"],
    ["set", "--disclosure", "strict", "--device", "fw1", "--reason", "y"],
    ["set", "--clear", "--device", "fw1", "--reason", "gone"],
    ["set", "--clear", "--device", "nope", "--reason", "gone"],
    ["set", "--clear-axis", "disclosure", "--reason", "r"],
    ["set", "--clear-axis", "disclosure", "--device", "fw1", "--reason", "r"],
    ["set", "--clear-axis", "disclosure", "--device", "fw2", "--reason", "r"],
    ["set", "--clear-axis", "disclosure", "--device", "nope", "--reason", "r"],
    ["set", "--admin-gate", "warn", "--device", "bad name", "--reason", "r"],
]
ACCEPT_ARGV = [
    ["accept-firmware", "--platform", "fortios", "--firmware", "7.6.9 build3800", "--device", "fw1", "--reason", "a"],
    ["accept-firmware", "--platform", "fortios", "--firmware", "7.6.9 build3800", "--all-devices", "--reason", "a"],
    ["accept-firmware", "--platform", "fortios", "--firmware", "7.6.8 build1", "--revoke", "--device", "fw1", "--reason", "r"],
    ["accept-firmware", "--platform", "fortios", "--firmware", "7.6.8 build1", "--revoke", "--device", "fw9", "--reason", "r"],
    ["accept-firmware", "--platform", "fortios", "--firmware", "7.6.8 build1", "--revoke", "--device", "fw2", "--reason", "r"],
    ["accept-firmware", "--platform", "fortios", "--firmware", "7.4.1", "--revoke", "--all-devices", "--reason", "r"],
    ["accept-firmware", "--platform", "fortios", "--firmware", "7.4.1", "--revoke", "--reason", "r"],
    ["accept-firmware", "--platform", "fortiadc", "--firmware", "1", "--revoke", "--all-devices", "--reason", "r"],
    ["accept-firmware", "--platform", "fortios", "--firmware", "1", "--device", "a", "--device", "a", "--reason", "r"],
    ["accept-firmware", "--platform", "Fortios", "--firmware", "1", "--device", "a", "--reason", "r"],
    ["accept-firmware", "--platform", "fortios", "--firmware", " 1", "--device", "a", "--reason", "r"],
]
PARSE_ARGV = SET_ARGV[:2] + ACCEPT_ARGV[:2] + [
    ["show"],
    ["set", "--clear", "--reason", "x"],
    ["set", "--admin-gate", "warn"],
    ["set", "--admin-gate", "off", "--reason", "x"],
    ["set", "--reason", "x"],
    ["set", "--disclosure", "standard", "--clear-axis", "disclosure"],
    ["accept-firmware", "--platform", "fortios", "--firmware", "7.6.9", "--reason", "x"],
    ["accept-firmware", "--platform", "fortios", "--firmware", "7.6.9", "--device", "a", "--all-devices", "--reason", "x"],
    ["accept-firmware", "--platform", "fortios", "--firmware", "7.6.9", "--revoke", "--device", "a", "--all-devices",
     "--reason", "x"],
    ["accept-firmware", "--platform", "fortios", "--firmware", "7.6.9", "--revoke", "--reason", "x"],
    [],
]
DOCUMENTS = [
    {},
    {"admin_gate": "warn"},
    {"disclosure": "standard", "devices": {"fw1": {"disclosure": "standard", "reason": "q"},
                                           "fw2": {"admin_gate": "warn", "disclosure": "strict", "reason": "w"}},
     "admin_gate_accept": [
         {"platform": "fortios", "firmware": "7.6.8 build1", "reason": "z", "accepted": "2026-01-01T00:00:00Z",
          "devices": ["fw1", "fw2"]},
         {"platform": "fortios", "firmware": "7.4.1", "reason": "z", "accepted": "2026-01-01T00:00:00Z",
          "all_devices": True}]},
    # The only acceptance of the document, for one device: revoking that device removes the acceptance and the key.
    {"admin_gate_accept": [{"platform": "fortios", "firmware": "7.6.8 build1", "reason": "z",
                            "accepted": "2026-01-01T00:00:00Z", "devices": ["fw1"]}]},
    # The only acceptance of the document, for every device of the platform.
    {"admin_gate_accept": [{"platform": "fortios", "firmware": "7.4.1", "reason": "z",
                            "accepted": "2026-01-01T00:00:00Z", "all_devices": True}]},
]
NOW = "2026-12-16T01:02:03Z"
HELPER = {"devices": [{"name": "fw1", "platform": "fortios"}, {"name": "sw1", "platform": "cisco_ios"},
                      {"name": 5}, "x", {"name": "adc", "platform": "fortiadc"}]}
AUDITOR = {"devices": [{"name": "fw1", "platform": None}, {"name": "fw3", "platform": "fortios"}]}
ADMIN = {"devices": {"fw1": {"platform": "fortios", "firmware": "v7.6.8"},
                     "sw1": {"platform": "fortios", "firmware": "v1"},
                     "adc": {"platform": "fortiadc", "firmware": 7},
                     "fw4": {"platform": "fortios", "firmware": "v7.4.9"},
                     "odd": "text"}}
INVENTORY_DOCS = [(None, None, None), (HELPER, None, None), (None, AUDITOR, None), (None, None, ADMIN),
                  (HELPER, AUDITOR, ADMIN), ({"devices": "x"}, [], {"devices": []}), ({"devices": {}}, None, {"devices": {}}),
                  (None, None, {"devices": {}})]
CONFIGS = [
    {"document": None, "sha256": None, "error": None, "present": False},
    {"document": {"admin_gate": "warn"}, "sha256": "a" * 64, "error": None, "present": True},
    {"document": DOCUMENTS[2], "sha256": "b" * 64, "error": None, "present": True},
    {"document": None, "sha256": "c" * 64, "error": "the file is not valid JSON", "present": True},
    {"document": {"devices": {"ghost": {"admin_gate": "warn", "reason": "r"}}, "admin_gate_accept": [
        {"platform": "fortios", "firmware": "7.6.8 build1", "reason": "z", "accepted": "t", "devices": ["fw1", "ghost2"]}]},
     "sha256": "d" * 64, "error": None, "present": True},
]
RECORDS = [None, {"config_sha256_after": "b" * 64, "source": "cli"}, {"config_sha256_after": "z" * 64, "source": "cli"}]
SHOW_CASES = [(0, 0, 0), (1, 1, 0), (2, 4, 1), (2, 3, 2), (3, 0, 0), (3, 4, 1), (4, 4, 1), (4, 7, 0), (4, 5, 0), (1, 2, 1)]
RECORD = {"changes": [{"scope": "instance", "axis": "admin_gate", "before": "enforce", "after": "warn"}],
          "config_sha256_after": "e" * 64}


PLATFORM_EXAMPLE = "fortios"  # what the role passes: the example of the --platform help


def parser(impl=modes_command):
    top = argparse.ArgumentParser(prog="netops")
    # The originals (and the pins) take no example; the module takes the one of the role.
    extra = (PLATFORM_EXAMPLE,) if impl is modes_command else ()
    impl.add_parser(top.add_subparsers(dest="command"), *extra)
    return top


def _mode_parser(top):
    return next(action for action in top._actions if isinstance(action, argparse._SubParsersAction)).choices["mode"]


def parse(argv, impl=modes_command):
    """The parsed arguments after check_arguments, or the usage error text and exit status."""
    top = parser(impl)
    err = io.StringIO()
    out = io.StringIO()
    # The usage text of an argparse error wraps at the terminal width; the pins were taken at 80 columns.
    with _columns(USAGE_COLUMNS):
        try:
            with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
                args = top.parse_args(["mode", *argv])
                impl.check_arguments(_mode_parser(top), args)
        except SystemExit as stop:
            return None, {"exit": stop.code, "stderr": err.getvalue()}
    return args, None


def arguments_result(argv, impl=modes_command):
    args, error = parse(argv, impl)
    return error if error else {"args": vars(args)}


USAGE_COLUMNS = "80"
HELP_COLUMNS = "100"


@contextlib.contextmanager
def _columns(width):
    """argparse wraps at COLUMNS: fix the width so that a pinned text does not depend on the terminal."""
    old = os.environ.get("COLUMNS")
    os.environ["COLUMNS"] = width
    try:
        yield
    finally:
        if old is None:
            del os.environ["COLUMNS"]
        else:
            os.environ["COLUMNS"] = old


def help_text(*path, impl=modes_command):
    top = parser(impl)
    out = io.StringIO()
    with _columns(HELP_COLUMNS), contextlib.redirect_stdout(out):
        try:
            top.parse_args(["mode", *path, "--help"])
        except SystemExit:
            pass
    return out.getvalue()


def apply_update(update, command, document):
    """The document produced by an update of a request, or the error that it raised."""
    value = copy.deepcopy(document)
    try:
        return {"command": command, "document": update(value)}
    except (security_modes.ConfigError, ValueError) as error:
        return {"command": command, "error": [type(error).__name__, str(error)]}


def request_result(kind, argv):
    """Per document of DOCUMENTS: the pinned shape of the request of the K module."""
    args, error = parse(argv)
    assert error is None, error
    try:
        update, command = (modes_command.set_request if kind == "set" else modes_command.accept_request)(args)
    except (security_modes.ConfigError, ValueError) as error:
        return {"error": [type(error).__name__, str(error)]}
    return [apply_update(update, command, document) for document in DOCUMENTS]
