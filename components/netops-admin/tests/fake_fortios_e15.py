"""The E15 simulator: fake_fortios_af34 with a URL filter table and the web filter profile that uses it.

The URL filter table is an object table with numeric keys whose entries live in ``config entries`` (edit <id>);
``show`` omits an attribute at its default and quotes the URL, as the captured layout shows
(fixtures/fortios_7_6_8_e15/PROVENANCE.md). The web filter profiles, profile groups and the policies that name them
are static configuration (snapshot_extra / policies) of the test.
"""
from __future__ import annotations

from fake_fortios import quoted
from fake_fortios_af34 import FakeFortiOSAF34
from fake_fortios_tables import Table

URLFILTER = "webfilter urlfilter"
COMMUNITY = "system snmp community"
# the defaults of an entry show omits (fixtures/fortios_7_6_8_e15/urlfilter-full.txt)
URL_DEFAULTS = {"type": "simple", "action": "exempt", "status": "enable"}


def url_table():
    return Table(numeric_keys=True, children=("entries",), quoted_names=("name", "url"),
                 order=("name", "url", "type", "action", "status"), child_defaults=URL_DEFAULTS)


def profile_lines(name="e15-wf", table_id="915"):
    return ["config webfilter profile", '    edit "%s"' % name, "        config web",
            "            set urlfilter-table %s" % table_id, "        end", "    next", "end"]


class FakeFortiOSE15(FakeFortiOSAF34):
    def __init__(self):
        super().__init__()
        self.tables[URLFILTER] = url_table()
        self.tables[COMMUNITY] = Table(numeric_keys=True, children=("hosts",),
                                       defaults={"status": "enable", "query-v1-status": "enable",
                                                 "trap-v1-status": "enable"},
                                       child_defaults={"host-type": "any"})
        self.write_profile = ("super_admin", {})  # (access profile name, {group: right}) of the write account

    def table_lines(self, name, key=None):
        lines = super().table_lines(name, key)
        if name == COMMUNITY:
            prefix = "        set name "
            return [prefix + quoted(line[len(prefix):]) if line.startswith(prefix) else line for line in lines]
        return lines

    def snapshot(self):
        text = super().snapshot()
        if self.write_profile is None:
            return text
        name, groups = self.write_profile
        entry = '    edit "%s"\n        set accprofile "%s"\n    next\n' % (self.credential.login, name)
        text = text.replace('config system admin\n', 'config system admin\n' + entry, 1)
        if name != "super_admin":
            rights = "".join("        set %s %s\n" % item for item in groups.items())
            text += 'config system accprofile\n    edit "%s"\n%s    next\nend\n' % (name, rights)
        return text

    def add_url_table(self, table_id="915", entries=None, name="e15-urls"):
        children = {key: dict(attrs) for key, attrs in (entries or {}).items()}
        self.tables[URLFILTER].objects[table_id] = {"attrs": {"name": name}, "children": {"entries": children}}

    def entries(self, table_id="915"):
        return self.tables[URLFILTER].objects[table_id]["children"]["entries"]
