"""Scoped Catalyst 9800 WLAN, tag and RF changes."""
from __future__ import annotations

import re

from .cisco_routing import NUMBER, Row, Scope, flag, paths, render, row
from netops_core.api import Rejected
from netops_core.host import deferred_context

WLAN = "wlc-wlan"
POLICY = "wlc-policy-profile"
MAP = "wlc-policy-wlan"
AP = "wlc-ap-tags"
RF = "wlc-rf-profile"
CHANNEL = "wlc-rf-channel"
TABLES = (WLAN, POLICY, MAP, AP, RF, CHANNEL)
NAME = r"[A-Za-z][A-Za-z0-9_-]{0,31}"
SSID = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}"
WLAN_HEADER = re.compile(r"wlan\s+(\S+)\s+([0-9]+)(?:\s+.*)?")
VLAN = rf"(?:{NUMBER}|{NAME})"
WIDTH = r"(?:20|40|80|160|best)"
POWER = r"-?[0-9]+"
TAGS = ("policy-tag", "site-tag", "rf-tag")
CHANNEL_KEY = re.compile(rf"(24ghz|5ghz):({NAME}):([1-9][0-9]{{0,2}})")


def _deny(message, code="iosxe_wlc_scope"):
    raise Rejected([message], reason_codes=[code])


def _header(key, state):
    return f"wlan {key} {state['id']} {state['ssid']}"


class WlanIdentity(Row):
    def __init__(self, key):
        stem = "wlan " + key
        super().__init__((), re.escape(stem), rf"{stem} ({NUMBER})(?: ({SSID}))?",
                         stem + " {id} {ssid}", ("id", "ssid"), replaces=False)

    def read(self, line):
        state = super().read(line)
        if state["ssid"] is None:
            state["ssid"] = self.template.split()[1]
        return state


class Channel(Row):
    def __init__(self, context, channel):
        command = rf"channel (add|remove) {channel}"
        super().__init__(context, command, command, "", ("state",), replaces=True)
        object.__setattr__(self, "_channel", channel)

    def read(self, line):
        return {"state": "allowed" if super().read(line)["state"] == "add" else "excluded"}

    def line(self, state):
        value = state.get("state")
        return f"channel {'add' if value == 'allowed' else 'remove'} {self._channel}" if value else None


def scope(platform, snapshot, table, key):
    if table == WLAN:
        identity = WlanIdentity(key)
        headers = [path[0] for path in paths(snapshot) if len(path) == 1 and identity.owns(path[0])]
        if len(headers) > 1:
            _deny("the WLAN profile name is ambiguous")
        context = (headers[0],) if headers else ()
        return Scope((identity, flag(context, "no shutdown", "enabled", remove="shutdown")) if context else (identity,), ())
    if table == POLICY:
        root = ("wireless profile policy " + key,)
        return Scope((row(root, "vlan", "vlan", VLAN, remove="no vlan"),
                      flag(root, "no shutdown", "enabled", remove="shutdown")),
                     (), root=root, drop="no " + root[0], allow_unmanaged=True)
    if table == MAP:
        tag, wlan = key.split(":")
        root = ("wireless tag policy " + tag,)
        stem = f"wlan {wlan} policy"
        return Scope((row(root, stem, "policy", NAME, remove=f"no {stem} {{policy}}"),), ())
    if table == AP:
        root = ("ap " + key,)
        return Scope(tuple(row(root, tag, tag, NAME, remove="no " + tag) for tag in TAGS),
                     (), root=root, drop="no " + root[0], allow_unmanaged=True)
    band, profile, *channel = key.split(":")
    root = (f"ap dot11 {band} rf-profile {profile}",)
    if table == CHANNEL:
        return Scope((Channel(root, channel[0]),), ())
    return Scope((row(root, "channel chan-width", "width", WIDTH, remove="no channel chan-width"),
                  row(root, "tx-power min", "min-power", POWER, remove="no tx-power min"),
                  row(root, "tx-power max", "max-power", POWER, remove="no tx-power max"),
                  flag(root, "no shutdown", "enabled", remove="shutdown")),
                 (), root=root, drop="no " + root[0], allow_unmanaged=True)


def affected(platform, snapshot, table, key, before, after):
    return set()


def _vlan_id(config, value):
    if value.isdecimal():
        candidates = [value] if 1 <= int(value) <= 4094 else []
        if candidates and value == "1":
            return "1"
        return value if candidates and any(path == ("vlan " + value,) for path in config) else None
    ids = {path[0][5:] for path in config if len(path) == 2 and re.fullmatch(r"vlan " + NUMBER, path[0])
           and path[1] == "name " + value}
    return next(iter(ids)) if len(ids) == 1 else None


def check_protected(platform, snapshot, table, key, before, after, protected, impact):
    if before is not None or table in (MAP, AP, CHANNEL) or (after or {}).get("enabled"):
        if impact != key:
            _deny("endpoint_impact must name the affected wireless object", "endpoint_impact_required")
    config = list(paths(snapshot))
    vlan_values = {state["vlan"] for state in (before, after) if state and "vlan" in state}
    policies = {state["policy"] for state in (before, after) if state and "policy" in state}
    if table == WLAN:
        policies.update(path[1].split()[3] for path in config if len(path) == 2
                        and path[0].startswith("wireless tag policy ")
                        and re.fullmatch(rf"wlan {re.escape(key)} policy {NAME}", path[1]))
    if policies & set(protected.get(POLICY, ())):
        _deny("a referenced wireless policy profile is protected", "port_protected")
    for policy in policies:
        for path in config:
            if len(path) == 2 and path[0] == "wireless profile policy " + policy and re.fullmatch(r"vlan " + VLAN, path[1]):
                vlan_values.add(path[1].split()[1])
    excluded = set(protected.get("vlan", ()))
    if excluded & (vlan_values | {_vlan_id(config, value) for value in vlan_values}):
        _deny("the wireless change reaches a protected VLAN", "port_protected")
    if table == MAP:
        tag, wlan = key.split(":")
        if tag in protected.get("wlc-policy-tag", ()) or wlan in protected.get(WLAN, ()):
            _deny("the WLAN or policy tag is protected", "port_protected")
    if table == CHANNEL and key.rsplit(":", 1)[0] in protected.get(RF, ()):
        _deny("the RF profile is protected", "port_protected")
    if table == AP:
        for state in (before, after):
            if state and any(state.get(tag) in protected.get("wlc-" + tag, ()) for tag in TAGS):
                _deny("a selected AP tag is protected", "port_protected")


def _wlan_headers(config):
    for path in config:
        if len(path) == 1 and path[0].startswith("wlan "):
            match = WLAN_HEADER.fullmatch(path[0])
            if not match:
                _deny("the WLAN configuration contains an unsupported identity")
            yield match[1], int(match[2])


def validate(platform, snapshot, table, key, before, after):
    selected = scope(platform, snapshot, table, key)
    config = list(paths(snapshot))
    if table == WLAN:
        headers = list(_wlan_headers(config))
        if before is None and (int(after["id"]) <= 16 or after.get("enabled")):
            _deny("create a disabled WLAN above ID 16, then configure its security and activate it separately")
        replacing = before is not None and (after is None or before["ssid"] != after["ssid"])
        if replacing:
            if (before.get("enabled") or (after or {}).get("enabled") or int(before["id"]) <= 16
                    or any(len(path) == 2 and path[0].startswith("wireless tag policy ")
                           and path[1].startswith("wlan " + key + " ") for path in config)
                    or any(len(path) > 1 and path[0].startswith(f"wlan {key} ") and not selected.owns(path)
                           for path in config)):
                _deny("delete or rename requires a disabled WLAN above ID 16 without bindings or unmanaged settings")
        if after is not None and any(name.casefold() == key.casefold() or wlan_id == int(after["id"])
                                     for name, wlan_id in headers if name != key):
            _deny("the WLAN name or ID is already in use")
    elif table == POLICY:
        if after and "vlan" in after and _vlan_id(config, after["vlan"]) is None:
            _deny("create the selected controller VLAN before assigning it")
        if after is None and (any(len(path) > 1 and path[:1] == selected.root and not selected.owns(path) for path in config)
                              or any(len(path) == 2 and path[0].startswith("wireless tag policy ")
                                     and path[1].endswith(" policy " + key) for path in config)):
            _deny("the policy profile is in use or contains unmanaged settings")
    elif table == MAP:
        tag, wlan = key.split(":")
        if (("wireless tag policy " + tag,) not in config
                or not any(name == wlan for name, _ in _wlan_headers(config))
                or after is not None and ("wireless profile policy " + after["policy"],) not in config):
            _deny("the mapping requires an existing explicit policy tag, WLAN and policy profile")
    elif table == AP:
        if after is None and any(len(path) > 1 and path[:1] == selected.root and not selected.owns(path) for path in config):
            _deny("the AP has settings outside the static tag profile")
        if before is None and not after:
            _deny("a static AP assignment requires at least one tag")
        for kind, value in (after or {}).items():
            tag_type = kind.removesuffix("-tag")
            if value != f"default-{kind}" and (f"wireless tag {tag_type} {value}",) not in config:
                _deny("configure the selected AP tag before assigning it")
    elif table == CHANNEL:
        band, name, channel = key.split(":")
        if (f"ap dot11 {band} rf-profile {name}",) not in config:
            _deny("create the RF profile before changing its allowed channels")
        valid = range(1, 15) if band == "24ghz" else (*range(36, 65, 4), *range(100, 145, 4), *range(149, 178, 4))
        if int(channel) not in valid:
            _deny("the channel is outside the RF profile band")
    else:
        if after is not None:
            if int(after.get("min-power", "-10")) > int(after.get("max-power", "30")):
                _deny("the minimum transmit power exceeds the maximum")
            if key.startswith("24ghz:") and after.get("width", "20") != "20":
                _deny("this profile supports only 20 MHz in the 2.4 GHz band")
        elif any(len(path) > 1 and path[:1] == selected.root and not selected.owns(path) for path in config) or any(
                len(path) == 2 and path[0].startswith("wireless tag rf ")
                and path[1].endswith(" rf-profile " + key.split(":")[1]) for path in config):
            _deny("the RF profile is in use or contains unmanaged settings")


def _wlan_commands(key, current_header, before, after):
    commands = ["configure terminal"]
    replacing = before is not None and (after is None or before["ssid"] != after["ssid"])
    if replacing:
        commands.append("no " + current_header)
    if after is not None:
        commands.append(_header(key, after) if before is None or replacing else "wlan " + key)
        if bool(after.get("enabled")) != bool((before or {}).get("enabled")):
            commands.append("no shutdown" if after.get("enabled") else "shutdown")
    return [*commands, "end"]


def commands(platform, snapshot, table, key, before, after):
    selected = scope(platform, snapshot, table, key)
    if table != WLAN:
        return render(platform, selected, before, after), render(platform, selected, after, before)
    current = next((path[0] for path in paths(snapshot) if len(path) == 1
                    and selected.rows[0].owns(path[0])), "")
    desired = (_header(key, after) if after is not None and (before is None or after["ssid"] != before["ssid"])
               else current)
    return _wlan_commands(key, current, before, after), _wlan_commands(key, desired, after, before)


def predict(snapshot, plan):
    if plan["table"] != WLAN:
        return None
    key = plan["key"]
    before, after = (plan["predicted"][phase] for phase in ("before", "after"))
    lines = list(snapshot.source_lines)
    identity = WlanIdentity(key)
    start = next((i for i, line in enumerate(lines) if line == line.lstrip() and identity.owns(line)), None)
    if start is None:
        end = next(i for i, line in enumerate(lines) if line == "end")
        lines[end:end] = [_header(key, after), *([" no shutdown"] if after.get("enabled") else []), "!"]
    else:
        end = next(i for i in range(start + 1, len(lines)) if lines[i] and not lines[i][0].isspace())
        if after is None:
            del lines[start:end]
        else:
            if before["ssid"] != after["ssid"]:
                lines[start] = _header(key, after)
            if bool(before.get("enabled")) != bool(after.get("enabled")):
                children = [line for line in lines[start + 1:end] if line.strip() not in ("shutdown", "no shutdown")]
                lines[start + 1:end] = children + ([" no shutdown"] if after.get("enabled") else [])
    return "\n".join(lines) + "\n"


def _allowed_channels(access, band, name):
    from ..adapter.cisco_restore import read

    output = read(access, f"show ap rf-profile name {name} detail")
    rows = re.findall(r"(?im)^[ \t]*(?:Allowed|DCA) Channel List[ \t]*:[ \t]*"
                      r"([0-9]+(?:,[ \t]*[0-9]+)*)[ \t]*$", output)
    identities = re.findall(r"(?im)^[ \t]*RF Profile Name[ \t]*:[ \t]*(\S+)[ \t]*$", output)
    bands = re.findall(r"(?im)^[ \t]*Band[ \t]*:[ \t]*(2\.4|5)[ \t]*GHz[ \t]*$", output)
    if len(rows) != 1 or identities != [name] or bands != ["2.4" if band == "24ghz" else "5"]:
        _deny("the RF profile did not return a complete allowed channel list", "cisco_read_unreadable")
    channels = [value.strip() for value in rows[0].split(",")]
    if len(set(channels)) != len(channels):
        _deny("the RF profile reported duplicate channels", "cisco_read_unreadable")
    return set(channels)


class _ChannelAccess:
    """Include the selected channel's effective state in an Admin snapshot."""

    __slots__ = ("_base", "_key", "_firmware", "_context")

    def __init__(self, base, device, key):
        object.__setattr__(self, "_base", base)
        object.__setattr__(self, "_key", key)
        object.__setattr__(self, "_firmware", device.firmware)
        object.__setattr__(self, "_context", deferred_context())

    def __getattr__(self, name):
        return getattr(self._base, name)

    def __setattr__(self, name, value):
        # The timed safeguard installs its line and read-budget callbacks on the transport.
        setattr(self._base, name, value)

    def snapshot(self):
        # Only the effective-channel read belongs to the plugin. Transport
        # methods and safeguard callbacks still belong to the original access.
        with self._context():
            return self._snapshot()

    def _snapshot(self):
        from . import ios

        text = self._base.snapshot()
        snapshot = ios.load(text, self._firmware)
        band, name, channel = CHANNEL_KEY.fullmatch(self._key).groups()
        header = f"ap dot11 {band} rf-profile {name}"
        if sum(block.header == header for block in snapshot.blocks) != 1:
            _deny("the selected RF profile is absent or ambiguous")
        allowed = _allowed_channels(self._base, band, name)
        state = "allowed" if channel in allowed else "excluded"
        selected = scope("iosxe", snapshot, CHANNEL, self._key)
        configured = selected.state(paths(snapshot))
        if configured is not None:
            if configured != {"state": state}:
                _deny("the configured and effective RF channel state differ", "cisco_read_unreadable")
            return text
        # Some releases omit default channels from running-config. Project only
        # the selected channel; all other config still participates in drift checks.
        command = selected.rows[0].line({"state": state})
        framed, count = re.subn(rf"(?m)^{re.escape(header)}[ \t]*\r?$",
                               lambda match: match[0].rstrip("\r") + "\n " + command, text)
        if count != 1:
            _deny("the selected RF profile is incomplete", "cisco_read_unreadable")
        return framed


def channel_access(access, device, table, key):
    if device.platform == "iosxe" and table == CHANNEL:
        if not CHANNEL_KEY.fullmatch(key):
            _deny("an RF channel key needs band, profile name and channel")
        return _ChannelAccess(access, device, key)
    return access


def live_checks(access, device, plan, *, observe=False):
    from . import ios
    from ..adapter.cisco_restore import read

    table, key = plan["table"], plan["key"]
    if not observe:
        if not ios.C9800_VERSION_LINE.search(read(access, "show version")):
            _deny("the write account did not identify a Catalyst 9800 controller")
        if table == AP:
            output = read(access, "show ap tag summary")
            if not re.search(rf"(?im)^[^\n]*[ \t]{re.escape(key)}(?:[ \t]|$)", output):
                _deny("the AP MAC is absent from the controller tag table")
    if table == CHANNEL:
        band, name, channel = key.split(":")
        allowed = _allowed_channels(access, band, name)
        if channel in allowed:
            state = "allowed"
            if not observe and len(allowed) <= 1:
                _deny("the last allowed RF channel cannot be removed")
        else:
            state = "excluded"
        if observe:
            return {"state": state}
        if (plan["predicted"]["before"] or {}).get("state") != state:
            _deny("the configured and effective RF channel state differ", "cisco_read_unreadable")
    return None if observe else ["The device reports Catalyst 9800 controller identity."]
