"""Family-neutral Wi-Fi read helpers (Core part, pure functions).

Holds only the general conversions (line splitting, integers, MAC, local time, yes/no), the common
result shape, the log-description classifier and the query dispatch. The FortiOS grammar (WTP
headers, key names, the `execute log display` text) lives in netops_core.plugins.ft.read.wifi.

Every parser returns {"records": [...], "unparsed": [line numbers]}: a line the parser does not
recognise is reported, never guessed. Device text is untrusted data; values are only matched and
converted, never evaluated. Faithful move of the pure part of the Helper wifi_parse module; the
role keeps the services (`parse_wtp_status`, `event_record`) and passes them in where needed.
"""

from __future__ import annotations

from datetime import datetime
import re
from typing import Any, Callable

MAX_UNPARSED_REPORTED = 20
_MAC = r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}"
_MAC_RE = re.compile(_MAC)


def _lines(text: str) -> list[str]:
    return [line.rstrip() for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n")]


def _result(records: list[dict[str, Any]], unparsed: list[int], *, source: str | None = None,
            **extra: Any) -> dict[str, Any]:
    result = {"records": records, "unparsed": unparsed[:MAX_UNPARSED_REPORTED], "unparsed_count": len(unparsed), **extra}
    if source is not None:
        raw_lines = source.replace("\r\n", "\n").replace("\r", "\n").split("\n")
        result["unparsed_lines_text"] = [raw_lines[number - 1] for number in sorted(set(unparsed))]
    return result


def _split(line: str) -> tuple[int, str, str] | None:
    """`    key : value` -> (indent, key, value); the key never contains a colon."""
    indent = len(line) - len(line.lstrip(" "))
    key, separator, value = line[indent:].partition(":")
    key = key.rstrip(" ")
    if not separator or not key or "\n" in value:
        return None
    return indent, key, value.strip()


def _int(value: str) -> int:
    if re.fullmatch(r"-?\d{1,18}", value) is None:
        raise ValueError(value)
    return int(value)


def _local_time(value: str) -> str:
    return datetime.strptime(" ".join(value.split()), "%a %b %d %H:%M:%S %Y").isoformat()


def _none_if(value: str, *empty: str) -> str | None:
    return None if value in empty else value


def _yes_no(value: str) -> bool:
    if value not in ("yes", "no"):
        raise ValueError(value)
    return value == "yes"


def classify_logdesc(logdesc: str, reason: str = "", status: str = "", action: str = "") -> str:
    """Event class from the log description; only descriptions measured on the device are certain."""
    text = " ".join((logdesc, reason, status, action)).lower()
    if text.startswith("rogue ap") or "rogue" in text:
        return "rogue_ap"
    error = any(word in text for word in ("fail", "reject", "denied", "timeout", "no server response", "invalid", "unable", "error")) or status.lower() in {"failed", "failure", "deny"}
    if "dhcp" in text:
        return "client_error" if error or re.search(r"\bnak\b", text) else "client_dhcp"
    if not any(word in text for word in ("client", "station", "auth", "handshake")):
        return "other"
    if any(word in text for word in ("disassociat", "deauthenticat", "disconnect", "left", "removed", "deleted")):
        return "client_disconnect"
    if error:
        return "client_error"
    if "roam" in text:
        return "client_roam"
    if any(word in text for word in ("associat", "authenticat", "connected", "joined", "ip address", "added", "handshake succeeded", "handshake successful", "handshake completed")):
        return "client_connect"
    return "client_other"


def summarize(query: str, text: str, parsers: dict[str, Callable[[str], dict[str, Any]]]) -> dict[str, Any]:
    """Parse `text` with the parser registered for `query`; the role composes `parsers` (PARSERS in 1.0.23)."""
    return parsers[query](text)
