"""Identity and authorization evidence from Fabric Engine ACLI reads."""

from __future__ import annotations

import re
from dataclasses import dataclass

from . import tested

PLATFORM = "fabric_engine"
SYS_INFO = "show sys-info | include SysDescr"
SOFTWARE = "show software"
CLI_INFO = "show cli info"
BOOT_FLAGS = "show boot config flags | include enhancedsecure"

_VERSION = r"[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+"
_SYS_DESCR = re.compile(
    r"\s*SysDescr\s*:\s*(?P<product>[A-Za-z0-9][-A-Za-z0-9 ._+]{0,100})"
    r"\s+\(v?(?P<version>" + _VERSION + r")\)"
    r"(?:[ \t]+(?:HW Base|BoxType):[ \t]+[A-Za-z0-9][-A-Za-z0-9 ._+]{0,100})?\s*", re.I
)
_FAMILY = re.compile(r"^VSP(?:[0-9]|\b)|(?:^|[- ])(?:VOSS|Fabric[ -]?Engine)$", re.I)
_FAMILY_SUFFIX = re.compile(r"[- ](?:VOSS|Fabric[ -]?Engine)$", re.I)
_IMAGE = r"(?P<image>[A-Za-z][A-Za-z0-9-]*\.(?P<version>" + _VERSION + r")\.[A-Za-z0-9.-]+)"
_RELEASE = re.compile(
    r"\s*(?:(?P<label>Active|Running|Current) (?:Image|Release)\s*:\s*)?" + _IMAGE
    + r"(?P<tags>(?:\s+\((?:Active|Running|Current|Primary|Backup|Signed|Unsigned) Release\))*)\s*", re.I
)
_ACTIVE = re.compile(r"\((?:Active|Running|Current) Release\)", re.I)
_CLI_ROLE = re.compile(r"\s*(?:access[ -]?level|user[ -]?role)\s*:\s*([A-Za-z0-9-]+)\s*", re.I)
_ESM_FLAG = re.compile(r"\s*flags\s+enhancedsecure-mode\s+(\S+)\s*", re.I)
_PRINTED_LOGIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,19}")

_CLASSIC_SCOPES = {
    "ro": (),
    "l1": ("physical-port",),
    "l2": ("layer-2",),
    "l3": ("layer-2", "layer-3"),
    "rw": ("configuration",),
    "rwa": ("configuration", "security"),
}
_ESM_ROLES = frozenset(("admin", "priv", "operator", "security", "auditor"))
_ALL_ROLES = _CLASSIC_SCOPES.keys() | _ESM_ROLES


@dataclass(frozen=True)
class Identity:
    model: str
    version: str
    build: str | None

    def firmware_support(self) -> dict:
        return tested.support(PLATFORM, self.build, tested.FABRIC_ENGINE_CORE_BUILDS, model=self.model)


@dataclass(frozen=True)
class Capabilities:
    role: str | None
    security_mode: str
    read: bool | None
    write: bool | None
    write_scopes: tuple[str, ...] = ()


def _lines(output):
    if isinstance(output, bytes):
        output = output.decode("utf-8", errors="replace")
    return output.splitlines() if isinstance(output, str) else ()


def identity(sys_info, software=None) -> Identity | None:
    """Identify the platform from SysDescr and resolve its active build when supported by the evidence."""
    records = [line for line in _lines(sys_info) if re.match(r"\s*SysDescr\s*:", line, re.I)]
    if len(records) != 1 or (description := _SYS_DESCR.fullmatch(records[0])) is None:
        return None
    product, version = description.group("product", "version")
    product = product.strip()
    if not _FAMILY.search(product):
        return None
    model = _FAMILY_SUFFIX.sub("", product)
    if not model or model.casefold() in ("voss", "vsp", "fabric engine", "fabricengine"):
        return None

    images, active = set(), set()
    for line in _lines(software):
        release = _RELEASE.fullmatch(line)
        if release is None:
            continue
        if release["version"] == version:
            images.add(release["image"])
        if release["label"] or _ACTIVE.search(release["tags"]):
            active.add((release["image"], release["version"]))
    build = None
    if len(active) == 1:
        image, active_version = next(iter(active))
        if active_version == version:
            build = image
    elif not active and len(images) == 1:
        build = next(iter(images))
    return Identity(model, version, build)


def account_query(login) -> str:
    """Select the local account without admitting CLI delimiters into the query."""
    if not isinstance(login, str) or _PRINTED_LOGIN.fullmatch(login) is None:
        raise ValueError("the Fabric Engine local account name is not supported")
    return "show cli username " + login


def capabilities(cli_info, boot_flags, *, login=None, accounts=None) -> Capabilities:
    """Report role-derived capability. Per-command access requires a successful read in its own mode."""
    flags = [match[1].casefold() for line in _lines(boot_flags) if (match := _ESM_FLAG.fullmatch(line))]
    security_mode = {"false": "classic", "jitc": "jitc", "non-jitc": "non-jitc",
                     "true": "enhanced"}.get(flags[0], "unknown") if len(flags) == 1 else "unknown"

    roles = [match[1].casefold() for line in _lines(cli_info) if (match := _CLI_ROLE.fullmatch(line))]
    account_roles = []
    if isinstance(login, str) and _PRINTED_LOGIN.fullmatch(login):
        for line in _lines(accounts):
            cells = line.split()
            if len(cells) >= 2 and cells[0] == login:
                account_roles.append(cells[1].casefold())
    evidence = set(roles + account_roles)
    role = next(iter(evidence)) if len(evidence) == 1 and len(roles) <= 1 and len(account_roles) <= 1 else None
    if role not in _ALL_ROLES:
        role = None
    if security_mode == "classic" and role in _CLASSIC_SCOPES:
        scopes = _CLASSIC_SCOPES[role]
        return Capabilities(role, security_mode, read=True, write=bool(scopes), write_scopes=scopes)
    return Capabilities(role, security_mode, read=None, write=None)
