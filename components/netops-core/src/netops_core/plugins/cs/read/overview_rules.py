"""Cisco identity reads in overview catalogue order."""

from .hpage import overview_model___identity_queries

IDENTITY_QUERIES = dict.fromkeys(overview_model___identity_queries(), "version")
