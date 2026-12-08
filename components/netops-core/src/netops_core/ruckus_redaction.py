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

# The guest field reports a feature state on some releases and a key on others.
SECRET_STATE = re.compile(
    r"(?i)[ \t]*Guest[ \t]+Friendly[ \t]+Key[ \t]*=[ \t]*(?:Enabled|Disabled)"
)
