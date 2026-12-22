"""FortiOS IPsec Phase 1 and Phase 2 for the update tests, on the simulators of the vault-backed tables.

What the devices showed (fixtures/fortios_ipsec_update/PROVENANCE.md):

- show prints a Phase 2 selector in the order of phase2-full-7.6.9.txt and omits pfs enable, as phase2-show-7.6.9.txt
  shows next to the full configuration (auto-negotiate disable and keylifeseconds 43200 are the profile defaults);
- the DH groups follow "set pfs enable"; the simulator prints none while PFS is disabled (the update is predicted so, the
  live acceptance measures it);
- REST GET returns proposal and dhgrp as one space-separated string (rest-phase*-8.0.3.json); the REST PUT of the
  webhook changes only the attributes of its body and keeps every other one, psksecret included.

The gateway and the selector are seeded from the captured 7.6.9 objects; on 8.0.3 they stand for an existing object,
because Admin cannot create a gateway there.
"""
from __future__ import annotations

import json
import urllib.parse
from pathlib import Path

from fake_fortios_af34 import PHASE1, PHASE2, FakeFortiOSAF34, FakeFortiOSAF34Webhook, af34_tables
from fake_fortios_tables import Table

from netops_core.plugins.ft.identity import fortios as l1_fortios

FIXTURES = Path(__file__).parent / "fixtures" / "fortios_ipsec_update"
# comments follows auto-negotiate and precedes keylifeseconds in phase2-full-7.6.9.txt; FortiOS quotes it
PHASE2_ORDER = ("phase1name", "proposal", "pfs", "dhgrp", "auto-negotiate", "comments", "keylifeseconds",
                "src-subnet", "dst-subnet")
PHASE2_DEFAULTS = {"pfs": "enable", "auto-negotiate": "disable", "keylifeseconds": "43200"}
REST_TABLES = {"vpn.ipsec/phase1-interface": PHASE1, "vpn.ipsec/phase2-interface": PHASE2}
GATEWAY, SELECTOR = "host01", "host01"


def fixture(name):
    return (FIXTURES / name).read_text()


def ipsec_tables():
    tables = af34_tables()
    tables[PHASE2] = Table(defaults=PHASE2_DEFAULTS, quoted_names=("phase1name", "comments"), order=PHASE2_ORDER)
    return tables


def captured(name, table, key):
    """The attributes of one object of a captured show."""
    node = l1_fortios.parse(fixture(name)).sub[table].entries[key]
    return {attr: item.value() for attr, item in node.attrs.items()}


class IPsecMixin:
    # attributes another administrator writes to the selector right after the safeguard was installed
    foreign_change = None

    def _run(self, lines, automatic=False):
        done = super()._run(lines, automatic)
        texts = [line.strip() for line in lines if isinstance(line, str)]
        if (self.foreign_change and not automatic and "config system automation-stitch" in texts
                and not any(text.startswith("delete ") for text in texts)):
            self.tables[PHASE2].objects[self.selector]["attrs"].update(self.foreign_change)
            self.foreign_change = None
        return done

    selector = SELECTOR

    def seed(self, selector=SELECTOR):
        """The captured gateway and selector of FortiGate-60F 7.6.9 build3752 (psksecret masked in the capture); the
        selector can carry a name of its own (the capture names both host01)."""
        gateway = captured("phase1-show-7.6.9.txt", PHASE1, GATEWAY)
        gateway["psksecret"] = "fixture-psk-value"
        self.tables[PHASE1].objects[GATEWAY] = {"attrs": gateway, "children": {}}
        self.selector = selector
        self.tables[PHASE2].objects[selector] = {"attrs": captured("phase2-show-7.6.9.txt", PHASE2, SELECTOR),
                                                 "children": {}}
        self._settle()
        return self

    def table_lines(self, name, key=None):
        lines = super().table_lines(name, key)
        if name != PHASE2:
            return lines
        shown, current = [], None
        for line in lines:
            tokens = l1_fortios.tokenize(line.strip())
            if tokens[:1] == ["edit"]:
                current = self.tables[PHASE2].objects.get(tokens[1], {}).get("attrs", {})
            if tokens[:2] == ["set", "dhgrp"] and (current or {}).get("pfs") == "disable":
                continue
            shown.append(line)
        return shown

    def _admin_profiles(self, text):
        # every administrator of a FortiOS show names its access profile (log-readers-8.0.3.txt)
        return text.replace('    edit "admin-example"\n', '    edit "admin-example"\n        set accprofile "super_admin"\n', 1)


class FakeFortiOSIPsec(IPsecMixin, FakeFortiOSAF34):
    """FortiGate-60F, FortiOS 7.6.9 build3752 (cli-script safeguard)."""

    firmware = ("7.6.9", "3752")

    def __init__(self):
        super().__init__()
        self.tables = ipsec_tables()

    def snapshot(self):
        return self._admin_profiles(super().snapshot())


class FakeFortiOSIPsecWebhook(IPsecMixin, FakeFortiOSAF34Webhook):
    """The primary of the FortiGate-80F HA pair, FortiOS 8.0.3 build0253 (webhook safeguard)."""

    firmware = ("8.0.3", "0253")

    def __init__(self):
        super().__init__()
        self.tables = ipsec_tables()
        self.rest_bodies = []

    def snapshot(self):
        return self._admin_profiles(super().snapshot())

    def query(self, command):
        # the write account reads the target and its interface in the held session right before the write
        shown = self._af34_check(command) or self.tables_show(command)
        if shown is None:
            return super().query(command)
        self._write_session()
        self._connect()
        self._fire()
        return shown

    def check_query(self, command):
        shown = self._af34_check(command)
        return super().check_query(command) if shown is None else shown

    def _call(self, hook):
        host, _, path = hook.get("uri", "").partition("/")
        parts = [urllib.parse.unquote(part) for part in path.split("/")]
        table = REST_TABLES.get("/".join(parts[3:5]))
        if table is None:
            return super()._call(hook)
        token = next((h.get("value", "")[7:] for h in hook.get("headers", []) if h.get("key") == "Authorization"), "")
        user = next((u for u in self.api_users.values() if u.get("api-key") == token), None)
        allowed = (user is not None and not self.webhook_broken and hook.get("protocol") == "https"
                   and any(t.get("ipv4-trusthost") == host + " 255.255.255.255" for t in user["trusthost"])
                   and self.accprofiles.get(user.get("accprofile"), {}).get("vpngrp") == "read-write")
        if not allowed or hook.get("method") != "put" or parts[5] not in self.tables[table].objects:
            self.calls.append((hook.get("method"), path, 401 if not allowed else 404))
            return
        body = json.loads(hook.get("http-body") or "{}")
        self.rest_bodies.append(body)
        attrs = self.tables[table].objects[parts[5]]["attrs"]
        for name, value in body.items():
            if value == "":
                attrs.pop(name, None)
            else:
                attrs[name] = str(value)
        self.calls.append(("put", path, 200))
