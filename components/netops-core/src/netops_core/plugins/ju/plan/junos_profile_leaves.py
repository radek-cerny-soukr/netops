"""Scoped single-value Junos configuration leaves used by the Junos Admin profiles."""

from dataclasses import dataclass, field
import re

from netops_core.api import Rejected

NAME = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}"
PORT = r"(?:ge|xe|et|mge)-[0-9]+/[0-9]+/[0-9]+"
IFL = PORT + r"\.[0-9]+"


@dataclass(frozen=True)
class Leaf:
    path: str
    pattern: str = r"\S+"
    flag: str | None = None
    quoted: bool = False

    def read(self, tail):
        if self.flag is not None:
            return self.flag if tail == self.path else None
        value = tail.removeprefix(self.path + " ")
        if value == tail:
            return None
        if self.quoted and value.startswith('"') and value.endswith('"'):
            value = value[1:-1]
        if not re.fullmatch(self.pattern, value):
            raise ValueError
        return value


@dataclass(frozen=True)
class Object:
    root: str
    leaves: dict[str, Leaf]
    preserve: tuple[str, ...] = ()
    implicit: bool = False
    prune: tuple[str, ...] = ()
    root_pattern: re.Pattern = field(init=False, repr=False)

    def __post_init__(self):
        pattern = re.escape(self.root).replace("%s", r"(\S+)")
        object.__setattr__(self, "root_pattern", re.compile(pattern + r"(?: (.*))?"))

    @staticmethod
    def _format(template, key):
        return template % tuple(key.split("@")[:template.count("%s")])

    def path(self, key):
        return self._format(self.root, key)

    def removal(self, lines, key):
        """Remove an empty ancestor only when this object is its sole configured child."""
        root = self.path(key)
        path = root
        for template in self.prune:
            parent = self._format(template, key)
            if any(row.partition(" ")[2].startswith(parent + " ")
                   and not (row.partition(" ")[2] == root or row.partition(" ")[2].startswith(root + " "))
                   for row in lines):
                break
            path = parent
        return path

    def rows(self, lines):
        for row in lines:
            verb, _, path = row.partition(" ")
            match = self.root_pattern.fullmatch(path)
            if match:
                *key, tail = match.groups()
                yield row, verb, "@".join(key), tail or ""

    def entries(self, lines):
        from .junos import Entry

        entries = {}
        for _row, verb, key, tail in self.rows(lines):
            entry = entries.setdefault(key, Entry(key))
            try:
                if verb != "set":
                    raise ValueError
                if any(tail == path or tail.startswith(path + " ") for path in self.preserve):
                    continue
                for name, leaf in self.leaves.items():
                    value = leaf.read(tail)
                    if value is not None:
                        if name in entry.attributes:
                            raise ValueError
                        entry.attributes[name] = value
                        break
                else:
                    raise ValueError
            except ValueError:
                # The text of an unmanaged leaf may hold credentials.
                entry.unsupported.append("unmanaged or ambiguous statement")
        return entries

    def own(self, lines, key):
        return {row for row, verb, owner, tail in self.rows(lines) if owner == key and verb == "set"
                and any(tail == leaf.path or tail.startswith(leaf.path + " ") for leaf in self.leaves.values())}

    def edits(self, key, before, after, *, lines=()):
        path = self.path(key)
        if before is not None and after is None and not self.preserve and not self.implicit:
            return ["delete " + self.removal(lines, key)]
        old, new = before or {}, after or {}
        edits = []
        for name, leaf in self.leaves.items():
            previous, value = old.get(name), new.get(name)
            if previous == value:
                continue
            if leaf.flag is not None:
                verb = "set" if value == leaf.flag else "delete"
                edits.append(f"{verb} {path} {leaf.path}")
                continue
            if previous is not None:
                suffix = ""
                if leaf.path in ("interface", "input ingress interface"):
                    suffix = " " + previous
                elif leaf.quoted:
                    suffix = f' "{previous}"'
                edits.append(f"delete {path} {leaf.path}{suffix}")
            if value is not None:
                rendered = f'"{value}"' if leaf.quoted else value
                edits.append(f"set {path} {leaf.path} {rendered}")
        return edits

    def guard_scope(self, snapshot, key, *, creating=False, verified_group_application=None):
        path = self.path(key)
        if creating and any("set " + self._format(parent, key) in snapshot.lines for parent in self.prune):
            refuse("an explicit empty parent must be preserved and is outside this create profile")
        for row in snapshot.lines:
            verb, _, configured = row.partition(" ")
            words = configured.split()
            if verb != "set" and (path == configured or path.startswith(configured + " ")
                                  or configured.startswith(path + " ")):
                refuse("the object or its hierarchy is inactive or protected")
            if configured == "logical-systems" or configured.startswith("logical-systems "):
                refuse("logical-system configuration is present")
            if "apply-groups" in words or "apply-groups-except" in words:
                # A group on the path (or above it) can provide unlisted leaves.
                if row == verified_group_application:
                    continue
                group_pos = next(i for i, word in enumerate(words) if word in ("apply-groups", "apply-groups-except"))
                parent = " ".join(words[:group_pos])
                if not parent or path == parent or path.startswith(parent + " ") or parent.startswith(path + " "):
                    if not parent and configured.startswith("apply-groups "):
                        groups = words[1:]
                        if not any(other.startswith(f"set groups {group} {path.split()[0]} ")
                                   for group in groups for other in snapshot.lines):
                            continue
                    refuse("the object may inherit statements from a configuration group")


def refuse(message, code="junos_profile_scope"):
    raise Rejected([message], reason_codes=[code])


def require_impact(key, impact, undo, *, required):
    if (impact is not None and impact != key) or (required and not undo and impact != key):
        refuse("endpoint_impact must name " + key, "endpoint_impact_required")
