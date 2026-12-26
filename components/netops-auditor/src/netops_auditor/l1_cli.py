"""Token and indentation parser shared by IOS, NX-OS and EOS."""
from __future__ import annotations

import re
from netops_core.domain_schema import SSHStep
from netops_core.formats import Command, Configuration, ParseError, SECTIONS, TOKEN, family, parse

RUNNING = "show running-config"
SNMP_USERS = SSHStep("show snmp user", section="snmp users")


def ios_full_privilege(privilege, view):
    """Recognize a privilege 15 IOS session in root view or privilege-level context."""
    return bool(
        re.search(r"(?m)^Current privilege level is 15[ \t]*$", privilege)
        and re.search(r"""(?mi)^Current view is ['"]?root['"]?[ \t]*$|^No view is active[ \t]*!""", view)
    )
