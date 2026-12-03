"""IOS and IOS XE access-port security and IBNS 1.0 authentication."""
import re

from netops_admin.errors import Rejected

TABLE = "port-authentication"
REAUTH = "port-reauthentication"
PLATFORMS = ("ios", "iosxe")
SESSION_ID = re.compile(r"[0-9A-Fa-f]{24}")
SESSION_HEADER = re.compile(r"Interface\s+MAC Address\s+Method\s+Domain\s+Status\s+(?P<flags>Fg\s+)?Session ID")
SESSION_ROW = re.compile(
    r"(?P<port>\S+)\s+(?P<mac>[0-9a-f]{4}(?:\.[0-9a-f]{4}){2})\s+"
    r"(?P<method>mab|dot1x|N/A)\s+(?:DATA|VOICE|UNKNOWN)\s+"
    r"(?P<status>Authz Success|Authz Failed|Authc Success|Authc Failed|Auth|Unauth|Running)\s+"
    r"(?:(?P<flags>[A-Z]+)\s+)?(?P<id>[0-9a-f]{24})", re.I
)
SESSION_COUNT = re.compile(r"(?:Total (?:number of )?[Ss]essions:|Session count =)\s*([0-9]+)")
SESSION_FOOTER = re.compile(
    r"(?:Key to Session Events Blocked Status Flags:|[A-Z]\s+-\s+.+|Runnable methods list:|"
    r"Handle\s+Priority\s+Name|[0-9]+\s+[0-9]+\s+\S+)"
)
IBNS_MODE = "authentication display config-mode"
AUTH_ATTRIBUTES = ("dot1x", "mab", "port-control")


def verify_legacy(access):
    from netops_admin import cisco_port_settings

    answer = cisco_port_settings._read(access.query, "iosxe", IBNS_MODE)
    if answer.strip() not in ("legacy", "Current configuration mode is legacy"):
        raise Rejected(["the IOS XE port requires a verified legacy IBNS display mode"],
                       reason_codes=["action_unsupported"])


def settings():
    from netops_admin.cisco_port_settings import Setting, choices, toggle

    return {
        "maximum": Setting("switchport port-security maximum", "no switchport port-security maximum",
                           pattern=re.compile(r"[1-9][0-9]{0,3}")),
        "violation": choices("switchport port-security violation", "protect", "restrict"),
        "port-security": toggle("switchport port-security", negative=False),
        "dot1x": choices("dot1x pae", "authenticator"),
        "mab": toggle("mab", negative=False),
        "port-control": choices("authentication port-control", "auto"),
    }


def order(before, after):
    security = ["maximum", "violation", "port-security"]
    auth = ["port-control", "mab", "dot1x"]
    if "port-security" in after:
        security.reverse()
    if "port-control" in after:
        auth.reverse()
    # Disable the previous policy before enabling the other one.
    return security + auth if "port-control" in after else auth + security


def validate(snapshot, port, before, after):
    lines = snapshot.interface_lines(port)
    if any(line.startswith(("access-session ", "service-policy type control subscriber ",
                            "source template ", "authentication event ", "authentication order ",
                            "authentication priority ", "authentication host-mode ",
                            "authentication violation ", "dot1x port-control ")) for line in lines):
        raise Rejected(["the interface has a client authentication policy outside this profile"],
                       reason_codes=["action_unsupported"])
    for state in (before, after):
        if ({"maximum", "violation"} & state.keys()) and "port-security" not in state:
            raise Rejected(["port-security settings require port-security on the same interface"],
                           reason_codes=["action_unsupported"])
        has_methods = bool({"dot1x", "mab"} & state.keys())
        if has_methods != ("port-control" in state) or (has_methods and "port-security" in state):
            raise Rejected(["use port security or an automatic authentication policy with a method"],
                           reason_codes=["action_unsupported"])
        if has_methods and ("aaa new-model" not in snapshot.lines or
                            "dot1x system-auth-control" not in snapshot.lines or
                            not any(line.startswith("aaa authentication dot1x default group ")
                                    for line in snapshot.lines)):
            raise Rejected(["the global 802.1X and AAA prerequisites are not configured"],
                           reason_codes=["action_unsupported"])


def target(key, changes):
    from netops_admin import ios

    if changes or not ios.ETHERNET.fullmatch(key):
        raise Rejected(["reauthentication takes one physical interface and empty changes"],
                       reason_codes=["clear_scope_unverified"])
    return ios.ClearTarget(REAUTH, key, "show authentication sessions interface " + key, "", port=key)


def sessions(text, port):
    from netops_admin import cisco_port_settings, ios

    if cisco_port_settings.INCOMPLETE.search(text):
        raise ios.clear_unreadable()
    rows = [line.strip() for line in text.splitlines() if line.strip()]
    if rows in (["No sessions match supplied criteria."], ["No sessions currently exist."]):
        return {"entries": [], "other_entries": []}
    if rows and rows[0].startswith("Interface:"):
        found = _detailed_sessions(rows, port)
        return {"entries": found, "other_entries": []}
    if not rows or not (header := SESSION_HEADER.fullmatch(rows.pop(0))):
        raise ios.clear_unreadable()
    has_flags = header["flags"] is not None
    found, total = [], None
    footer = False
    for line in rows:
        if has_flags and line in ("Key to Session Events Blocked Status Flags:", "Runnable methods list:"):
            footer = True
        if footer:
            if not SESSION_FOOTER.fullmatch(line):
                raise ios.clear_unreadable()
            continue
        if total is not None:
            raise ios.clear_unreadable()
        if match := SESSION_COUNT.fullmatch(line):
            total = int(match[1])
            continue
        if re.fullmatch(r"[- ]+", line):
            continue
        row = SESSION_ROW.fullmatch(line)
        if not row or ios.clear_interface(row["port"]) != port:
            raise ios.clear_unreadable()
        method, status = row["method"].lower(), row["status"].lower()
        authorized = (method != "n/a" and not row["flags"] and
                      (status == "authz success" or (has_flags and status == "auth")))
        found.append({"session": row["id"].upper(), "mac": row["mac"].lower(),
                      "method": None if method == "n/a" else method, "authorized": authorized})
    if (total is not None and total != len(found)) or len({row["session"] for row in found}) != len(found):
        raise ios.clear_unreadable()
    return {"entries": found, "other_entries": []}


def _detailed_sessions(rows, port):
    from netops_admin import ios

    blocks = []
    for row in rows:
        if row.startswith("Interface:"):
            blocks.append([])
        blocks[-1].append(row)
    found = []
    for block in blocks:
        fields = {}
        for row in block:
            field, sep, value = row.partition(":")
            if sep and field in ("Interface", "MAC Address", "Common Session ID", "Status"):
                if field in fields:
                    raise ios.clear_unreadable()
                fields[field] = value.strip()
        methods = [match[1].lower() for row in block if (match := re.fullmatch(
            r"(dot1x|mab)\s+(?:Authc )?Success", row, re.I))]
        ident, mac = fields.get("Common Session ID", ""), fields.get("MAC Address", "")
        if (ios.clear_interface(fields.get("Interface", "")) != port or not SESSION_ID.fullmatch(ident)
                or not ios.CLEAR_MAC.fullmatch(mac) or len(methods) > 1):
            raise ios.clear_unreadable()
        found.append({"session": ident.upper(), "mac": mac.lower(), "method": methods[0] if methods else None,
                      "authorized": len(methods) == 1 and fields.get("Status") in ("Authorized", "Authz Success")})
    if len({row["session"] for row in found}) != len(found):
        raise ios.clear_unreadable()
    return found


def clear_command(before):
    entries = before.get("entries", [])
    if len(entries) != 1 or not entries[0]["authorized"] or not SESSION_ID.fullmatch(entries[0]["session"]):
        raise Rejected(["reauthentication needs exactly one authorized 802.1X or MAB session"],
                       reason_codes=["clear_scope_unverified"])
    return "clear authentication sessions session-id " + entries[0]["session"]
