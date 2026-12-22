"""Readbacks used by the operator's Switch Engine (EXOS) audit intent."""
import re

from netops_core.port_protection import EXOS_PORT

from ..identity import exos_config


SAVED = "saved configuration"
POE = "PoE admin state"
_SELECTED = re.compile(r"Config Selected:[ \t]*([A-Za-z0-9][A-Za-z0-9_-]{0,31})\.cfg[ \t]*")
_POE_PORT = re.compile(rf"Port ({EXOS_PORT})[ \t]*")
_POE_STATE = re.compile(r"Configured Admin State:[ \t]*(enabled|disabled)[ \t]*")


def selected_config(text):
    """Only a single, CLI-safe Config Selected field can name the saved baseline."""
    lines = [line for line in text.split("\n") if line.lstrip().startswith("Config Selected:")]
    match = _SELECTED.fullmatch(lines[0]) if len(lines) == 1 and text.endswith("\n") else None
    return match[1] if match else None


def saved_diff(text, config):
    """Return whether the native comparison found changes, or None for an invalid frame. The answer is the counted
    form (exos_config.counted_comparison_command): without its matching last line Total lines: N (an empty one-shot
    answer of X440-G2 above about 8 KB, a cut answer, a firmware without the filter) it is invalid, never no change."""
    try:
        return bool(exos_config.difference_lines(exos_config.counted_body(text), config + ".cfg"))
    except ValueError:
        return None


def poe_admin_state(text, port):
    """Return the configured state for the requested port only."""
    lines = [line.strip(" \t") for line in text.split("\n") if line.strip(" \t")]
    if not lines or not text.endswith("\n") or not re.fullmatch(r"Detection[ \t]*:[ \t]*\S.*", lines[-1]):
        return None
    header = _POE_PORT.fullmatch(lines[0])
    states = [line for line in lines if line.startswith("Configured Admin State:")]
    if (header is None or header[1] != port or len(states) != 1
            or any(_POE_PORT.fullmatch(line) for line in lines[1:])):
        return None
    state = _POE_STATE.fullmatch(states[0])
    return state[1] == "enabled" if state else None


def poe_section(port):
    return f"{POE} {port}"


def poe_ports(intent):
    return {port: settings["poe_enabled"] for port, settings in intent.get("ports", {}).items()
            if "poe_enabled" in settings}
