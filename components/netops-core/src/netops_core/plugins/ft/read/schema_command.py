"""FortiOS schema read commands and display lines for redacted snapshots."""

import json


def read_command(root):
    """Use only the root of a validated schema path."""
    return "show full-configuration " + root


def attribute_line(name, parts):
    return "set " + name + " " + " ".join(json.dumps(part, ensure_ascii=False) for part in parts)
