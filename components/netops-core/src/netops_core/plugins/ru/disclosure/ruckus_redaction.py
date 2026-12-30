"""Exact labels for secret values in Ruckus CLI listings."""

import re


SECRET_LINE = re.compile(
    r"(?im)^([ \t]*(?:Passphrase|SAE-Passphrase|Key(?:[ \t]*[1-4])?|PSK|Guest[ \t]+Friendly[ \t]+Key"
    r"|(?:Mesh|WPA)[ \t]+Passphrase|WEP[ \t]+Key"
    r"|RADIUS[ \t]+(?:Key|Secret)|(?:(?:Shared|Backup)[ \t]+)?Secret"
    # ZoneFlex `get encryption` (7055, Solo 104.0.0.0.1347): RADIUS servers of an 802.1X WLAN, WEP key 1
    r"|(?:Auth|Acct)\(P\)[ \t]+Secret"
    r"|(?:RO|RW|SNMPv2[ \t]+(?:RO|RW)|Trap[ \t]+Server)[ \t]+Community|Token"
    r"|SNMPv3[ \t]+(?:RO|RW|Trap)[ \t]+(?:Auth|Privacy)[ \t]+Key"
    r"|Authentication[ \t]+Pass[ \t]+Phrase|Privacy[ \t]+Phrase|(?:Admin[ \t]+)?Password)"
    r"[ \t]*[=:][ \t]*)([^ \t\r\n][^\r\n]*?)[ \t]*(?=\r?$)"
)

# The same labels inside the text of an Unleashed event, where they need not start the line. The value has no known end
# there, so the rest of the line goes with it; the time and the text before the label stay.
_EVENT_SECRET = re.compile(
    r"(?im)\b(password|passphrase|r[ow] community|shared secret)\b([ \t]*[:=][ \t]*)(\S[^\r\n]*)"
)


def redact_event_secrets(text: str) -> str:
    return _EVENT_SECRET.sub(r"\1\2<REDACTED>", text)


def redact_log(output: str, platform: str) -> str:
    """The Unleashed part of the role's device log redaction."""
    if platform == "ruckus_unleashed":
        output = redact_event_secrets(output)
    return output


_CLIENT_EVENTS = "Last 300 Events/Activities"


def redact_client_events(text: str) -> str:
    """The same rule for the events that `show current-active-clients all` prints after the clients; the clients stay."""
    clients, heading, events = text.partition(_CLIENT_EVENTS)
    return clients + heading + redact_event_secrets(events)


# The guest field reports a feature state on some releases and a key on others.
SECRET_STATE = re.compile(
    r"(?i)[ \t]*Guest[ \t]+Friendly[ \t]+Key[ \t]*=[ \t]*(?:Enabled|Disabled)"
)


def redact_read(query, output, *, is_log):
    if query == "clients":
        return redact_client_events(output)
    return redact_event_secrets(output) if is_log("ruckus_unleashed", query) else output
