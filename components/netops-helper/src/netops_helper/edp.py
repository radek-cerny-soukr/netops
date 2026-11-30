"""Parse measured EXOS EDP settings and the vendor's documented neighbor-table format."""

from __future__ import annotations

import re

_PORT = r"(?:[1-9][0-9]*(?::[1-9][0-9]*){0,2}|mgmt)"
_HEADER = re.compile(r"Port\s+Neighbor\s+Neighbor-ID\s+Remote\s+Age\s+Num")
_COLUMNS = re.compile(r"Port\s+Vlans")
_ROW = re.compile(rf"({_PORT})\s+(\S(?:.*?\S)?)\s+00:00:(?:[0-9a-fA-F]{{2}}:){{5}}[0-9a-fA-F]{{2}}"
                  rf"\s+({_PORT})\s+[0-9]+\s+[0-9]+")
_SETTINGS = re.compile(r"EDP (?:advert|holddown)-interval\s*:\s*[0-9]+ seconds")


def parse(text):
    """Return normalized observations and a reason when neighbor coverage is unproven."""
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    if (len(lines) >= 3 and all(_SETTINGS.fullmatch(line) for line in lines[:2])
            and lines[2].startswith("EDP enabled on ports")
            and ":" in lines[2]):
        ports = " ".join([lines[2].split(":", 1)[1], *lines[3:]]).split()
        if all(re.fullmatch(_PORT, port) for port in ports):
            # The enrolled 'show edp' prints settings on these versions, even
            # when adjacency coverage requires the separate 'show edp ports' form.
            return [], "source_limit"
    if (len(lines) < 4 or not _HEADER.fullmatch(lines[0]) or not _COLUMNS.fullmatch(lines[1])
            or not re.fullmatch(r"=+", lines[2]) or not re.fullmatch(r"=+", lines[-1])):
        return [], "unparsed"
    rows = []
    for line in lines[3:-1]:
        match = _ROW.fullmatch(line)
        if match is None:
            return [], "unparsed"
        rows.append({"local_port": match[1], "neighbor": match[2], "neighbor_port": match[3]})
    return rows, None
