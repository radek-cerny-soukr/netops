"""Configuration host for the synthetic FortiOS examples only.

The field policy consumes the real plugin inventories. The host handles the single
Authorization example and leaves assignment masking to the plugin.
"""
from dataclasses import dataclass
import re

from netops_core import credential_attributes


@dataclass(frozen=True)
class FullConfigPolicy:
    platform: str
    public_fields: frozenset
    public_edit_sections: frozenset
    opaque_sections: frozenset
    header_keys: frozenset
    allow_vdom: bool
    secret_fields: frozenset
    unverified_fields: frozenset
    sibling_header_fields: frozenset
    secret_names: frozenset
    empty_public_fields: frozenset

    def secret(self, item):
        return item in self.secret_fields or (
            item[1] in self.secret_names and item not in self.public_fields and item not in self.unverified_fields)


class StreamRedactor:
    def __init__(self, forbidden, mode, *, policy):
        assert not forbidden and mode == "all"

    def _mask_text(self, text, *, cli, enc, headers):
        assert enc and not headers
        return text, False


CLI_LINE_END = re.compile(r"(\r?\n)")
HEADER_NAME_CHARS = "[A-Za-z-]"
HTTP_AUTH_SCHEME = re.compile(r"([A-Za-z]+ +).+")
HTTP_SCHEME_HEADERS = ("authorization", "proxy-authorization")
HEADER_NAME_FIELDS = frozenset(("key", "name", "header", "header-name", "http-header-name"))
HEADER_VALUE_FIELDS = frozenset(("value", "content", "header-value", "http-header-value"))
MARKER_TEXT = re.compile(r"<REDACTED:credential#[1-9][0-9]*>")
PRIVATE_PEM = re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")


def credential_attribute(field, values):
    return credential_attributes.attribute_masked(field, list(values), fortinet=True)


def credential_header(name):
    return name.lower() in HTTP_SCHEME_HEADERS


def mask_credential_headers(lines, mask, *, folded=False):
    result = []
    for line in lines:
        if line.startswith("Authorization: "):
            value = line.partition(": ")[2]
            folded = not value or value.casefold() == "basic"
            if not folded:
                line = "Authorization: " + mask("Authorization", value)
        elif folded and line.startswith(" "):
            line = " " + mask(None, line.lstrip())
        else:
            folded = False
        result.append(line)
    return result, folded
