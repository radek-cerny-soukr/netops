"""Real device captures that belong to a catalogue query of the Cisco and Arista profiles.

A capture belongs to the query whose name is the longest token prefix of its file name, after the device and
account words in front of it (``iosv-ro-clock.out``, ``interface_details_gi01.txt``, ``bgp_summary_vrf_admin.out``).
``hides`` tells whether the standard read hides anything of a capture (a value of a secret class), using the
redaction steps that the engine applies to the output of these profiles.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path
import re

REAL = Path(__file__).resolve().parents[1] / "fixtures" / "real"
PROFILE_DIRS = {
    "cisco_ios": ("cisco_ios",),
    "cisco_xe": ("cisco_xe", "cisco_ios_xe", "c9800_wireless_controller"),
    "cisco_nxos": ("cisco_nxos", "lab_endpoints_20261110/nxos"),
    "arista_eos": ("arista_eos",),
}
SUFFIXES = (".txt", ".out")
# Device and account words in front of the query name of a file name.
LEADING = frozenset({
    "iosv", "iosvl2", "iol", "xe", "l2", "ro", "admin", "router", "switch", "nxos", "nexus", "nexus9300v", "peer",
    "a", "b", "single", "pair", "eos", "ceos",
})
FHRP = frozenset({"hsrp_detail", "vrrp_detail", "vrrpv3_detail"})
SA_KEYS = frozenset({"ikev1_sa", "ikev2_sa", "ipsec_sa"})
_ERROR = re.compile(r"(?im)^(?:%\s*(?:invalid|incomplete|ambiguous|unrecognized)|invalid (?:input|command)|"
                    r"error:|.*\b(?:permission|authorization) denied\b)")


def _tokens(text: str) -> list[str]:
    return [token for token in re.split(r"[-_.]", text) if token]


def captures(profile: str, names) -> dict[str, list[Path]]:
    """Capture files per query name of ``names`` (only names that have one)."""
    queries = sorted(((name, _tokens(name)) for name in names), key=lambda item: -len(item[1]))
    found: dict[str, list[Path]] = {}
    for directory in PROFILE_DIRS[profile]:
        base = REAL / directory
        for path in sorted(base.rglob("*")) if base.is_dir() else ():
            if path.suffix not in SUFFIXES or not path.is_file() or path.is_symlink():
                continue
            tokens = _tokens(path.stem)
            while tokens and tokens[0] in LEADING:
                tokens.pop(0)
            for name, wanted in queries:
                if tokens[:len(wanted)] == wanted:
                    found.setdefault(name, []).append(path)
                    break
    return found


def usable(text: str) -> bool:
    """A capture with output of the command (not empty, not a refusal or a syntax error of the device)."""
    return bool(text.strip()) and not _ERROR.search(text)


@lru_cache(maxsize=None)
def _management_names() -> tuple[frozenset, frozenset]:
    from netops_core.plugins.cs.read.query_catalog import cisco
    return frozenset(cisco.IOS_MANAGEMENT_QUERIES), frozenset(cisco.NXOS_MANAGEMENT_QUERIES)


def hides(profile: str, query: str, text: str) -> bool:
    """True when the standard read of this output hides something: the response chain or a platform step."""
    from netops_core.plugins.cs.read import hcfg
    from netops_helper import sanitize
    from netops_core.plugins.cs.read.fhrp import xe_redact_fhrp
    from netops_core.plugins.cs.read.sanitize_cisco_mgmt import redact_access_session_redirect
    if sanitize.redact_response(text, ()) != text:
        return True
    ios_names, nxos_names = _management_names()
    if profile in ("cisco_ios", "cisco_xe") and query in ios_names:
        return sanitize._cisco_mgmt().redact_ios_management(query, text, classic_ios=profile == "cisco_ios")[0] != text
    if profile == "cisco_nxos" and query in nxos_names:
        return sanitize._cisco_mgmt().nxos_management_output(query, text)[0] != text
    if profile == "arista_eos":
        return sanitize.eos_management_status(query, text) != text
    if query in FHRP and profile != "arista_eos":
        return xe_redact_fhrp(text) != text
    if profile == "cisco_xe" and query == "authentication_sessions_interface":
        return redact_access_session_redirect(text) != text
    if query in SA_KEYS:
        return hcfg.sanitize__redact_cisco_sa_keys(text) != text
    return False
