"""Bound normalized record responses before they cross the role IPC boundary.

The paging is the Core's (``netops_core.read.record_pages``); this module keeps the name the role's tools import."""
from netops_core.read.record_pages import (  # noqa: F401
    DEFAULT_BYTES, DEFAULT_LIMIT, MAX_BYTES, MAX_LIMIT, MAX_OFFSET, page, validate,
)
