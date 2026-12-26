"""The reviewed Linux command templates of the Helper read policy."""

import re
import shlex

from ..identity import system

# The answers of `system_support` in the order of its command: the system commands, then the network manager.
SYSTEM_SUPPORT_KEYS = (*system.COMMANDS, "manager")


def _marked(key, command):
    """The command between its two marker lines; the second one names its exit status."""
    return "printf 'netops:%s\\n'; %s 2>/dev/null; printf '\\nnetops:%s:%%s\\n' \"$?\"" % (key, command, key)


# One fixed command without sudo. The manager read runs in its own shell: its `exit 4` must not end the others.
SYSTEM_SUPPORT = "; ".join((
    "LC_ALL=C", "export LC_ALL", *(_marked(key, command) for key, command in system.COMMANDS.items()),
    _marked("manager", "sh -c " + shlex.quote(system.MANAGER_READ))))
# The catalogue holds a format template: the braces of the command are literal text.
SYSTEM_SUPPORT_TEMPLATE = SYSTEM_SUPPORT.replace("{", "{{").replace("}", "}}")

_LINUX_COMMANDS = frozenset({
    "hostname",
    "uname -a",
    "uptime",
    "df -h",
    "free -m",
    "ip -brief link",
    "ip -s -d -j link show",
    "ip -brief address",
    "ip route show",
    "ss -lntup",
    "systemctl --no-pager --state=running --type=service",
    "ip -brief address show dev {interface}",
    "ip -details link show dev {interface}",
    "systemctl --no-pager --full status {service}",
    "journalctl --no-pager -u {service} --since -1h",
    "ip neigh show",
    "/usr/sbin/bridge fdb show",
    SYSTEM_SUPPORT_TEMPLATE,
})


def fixed_command(platform, command):
    """Whether the command is a whole reviewed Linux command; a `RuntimeError` for another one of the platform."""
    if platform == "linux":
        # Exact membership; the fixed shell text of system_support is one whole reviewed command.
        if command not in _LINUX_COMMANDS:
            raise RuntimeError("Linux query is outside the reviewed templates")
        return True
    return False


# journalctl reports missing rights only on stderr (systemd 252 to 260): the hint when the account sees at most its own
# messages, with exit status 0 and "-- No entries --" for a persistent journal; the second line with exit status 1 when
# it may open no file (a volatile journal, the default of Raspberry Pi OS).
_JOURNAL_DENIED = re.compile(
    r"(?m)^[ \t]*(?:Hint: You are currently not seeing messages from other users and the system\."
    r"|No journal files were opened due to insufficient permissions\.)")
JOURNAL_DENIED_ERROR = (
    "The account may not read the system journal, so no result was read; add it to the group systemd-journal "
    "(usermod -aG systemd-journal ACCOUNT), which applies from its next login")


def journal_denied(command, stderr):
    """Whether journalctl says that the account does not see the messages of the system."""
    return command.startswith("journalctl ") and _JOURNAL_DENIED.search(stderr) is not None
