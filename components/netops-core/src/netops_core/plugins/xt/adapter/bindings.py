"""Admin declaration of the Extreme plugin (Switch Engine and Fabric Engine).

`admin(os)` gives the Admin capabilities of one OS in catalogue order:
the Admin `disclosure` entry, `secret_syntax`, then one PROFILE `table:op` per
operation of the plan layer's profiles (profiles by file name, operations in profile order). On Fabric Engine a
profile of a pair table gives STEP_ADAPTER entries `pair:<table>:<op>` instead. The profiles of this plugin have no
undo-only verbs and plan no batch, so neither `undo:...` nor `batch:update` is declared. The Helper and Auditor
entries come from read/bindings.py and audit/bindings.py.

A handler calls the Admin entry point through the Admin host (``resources.services.host``, the members in
ADMIN_HOST_MEMBERS) or a module of this plugin. It tells request types apart by class name (REQUEST_KINDS)
and takes the Admin runtime from the request. Admin checks the device and journal before the handler runs.
Each handler names its targets in `target`.

The plugin is in the fixed plugin list, and its declaration reads this module for the Admin role. Importing it or
building the declaration loads no layer module and needs no host: the profiles are read as files of the plan layer,
and a module of this plugin is imported only when a handler calls it.
"""

from dataclasses import dataclass
import importlib
import json
from pathlib import Path
from types import MappingProxyType

from netops_core.api import Capability, CapabilityKind as Kind, MissingOperation, PluginResources
from netops_core.domain import Operation, Role, Variant
from netops_core.platforms import MANIFEST
from netops_core.profile_request import Request

# The operating systems of the Admin declaration (canonical OS names).
SYSTEMS = ("exos", "fabric_engine")
# The profiles of the plan layer, read as files (reading them imports no layer module).
PROFILES = Path(__file__).resolve().parents[1] / "plan" / "profiles"
# The Fabric Engine tables whose changes run on both peers of a pair (the pair_tables of the Admin catalogue).
PAIR_TABLES = frozenset({"smlt", "virtual-ist"})

# The Admin host members the handlers call, "<group>.<member>": the module and attribute names of the Admin entry
# points.
ADMIN_HOST_MEMBERS = ("engine.build_plan_with_operation", "execute.preview", "execute.apply", "execute.undo",
                      "execute.preview_undo", "public_output.response")
PLAN, PREVIEW, APPLY, UNDO, PREVIEW_UNDO, RESPONSE = ADMIN_HOST_MEMBERS

# The Admin request types a handler accepts (class names in netops_admin.operation_host) and whether the handler reads the
# Admin runtime from the request.
REQUEST_KINDS = MappingProxyType({
    "Plan": False,
    "Preview": True,
    "Apply": True,
    "Pair": True,
    "Undo": True,
    "Disclosure": False,
    "Grammar": False,
})

FABRIC_ENGINE_PAIR = "netops_core.plugins.xt.plan.fabric_engine_pair"
SECRET_SYNTAX_EXOS = "netops_core.plugins.xt.disclosure.secret_syntax_exos"
VOSS = "netops_core.plugins.xt.disclosure.voss"


def _fabric_engine_pair():
    return importlib.import_module("netops_core.plugins.xt.plan.fabric_engine_pair")


def _secret_syntax_exos():
    return importlib.import_module("netops_core.plugins.xt.disclosure.secret_syntax_exos")


def _voss():
    return importlib.import_module("netops_core.plugins.xt.disclosure.voss")


# The modules of this plugin a handler reaches, each loaded by its own literal import.
MODULES = MappingProxyType({
    FABRIC_ENGINE_PAIR: _fabric_engine_pair,
    SECRET_SYNTAX_EXOS: _secret_syntax_exos,
    VOSS: _voss,
})
# The secret grammar module of each OS (the grammar the Admin uses for it).
GRAMMARS = MappingProxyType({"exos": SECRET_SYNTAX_EXOS, "fabric_engine": VOSS})

# Layer names used for both direct grammar lookups and the save adapters' attributes.
GRAMMAR_LAYERS = MappingProxyType({os: module.removeprefix("netops_core.plugins.xt.")
                                   for os, module in GRAMMARS.items()})
SAVE_GRAMMARS = MappingProxyType({
    "adapter.exos_save": ("exos_syntax", GRAMMAR_LAYERS["exos"]),
    "adapter.fabric_engine_save": ("voss", GRAMMAR_LAYERS["fabric_engine"]),
})


@dataclass(frozen=True, slots=True)
class Target:
    """What a handler calls: an Admin host member, or a module of this plugin and its function (None: the module
    itself is the result)."""

    member: str | None
    module: str | None
    function: str | None
    table: str | None
    op: str | None
    variant: str


def _member(host, path):
    """The Admin host member at "<group>.<member>", read when the handler calls it."""
    group, _, name = path.partition(".")
    value = getattr(getattr(host, group, None), name, None)
    if value is None:
        raise AttributeError(f"the Admin host has no member {path}")
    return value


@dataclass(frozen=True, slots=True)
class Handler:
    """The handler of one Admin capability. `target` maps each accepted request type to its targets; for Undo the
    first target runs with apply and the second gives the preview."""

    operation: Operation
    key: str
    table: str | None
    op: str | None
    target: MappingProxyType

    def refuse(self, request):
        error = MissingOperation(self.operation)
        error.args = (f"Admin operation {self.operation.os} {self.operation.name} refuses the "
                      f"{type(request).__name__} request",)
        raise error

    def matches(self, request):
        return isinstance(request, Request) and (request.table, request.op) == (self.table, self.op)

    def call(self, resources, target, *args, **options):
        # The host is read only here, after the request passed its checks.
        return _member(resources.services.host, target.member)(*args, **options)

    def __call__(self, resources, request):
        kind = type(request).__name__
        if not isinstance(resources, PluginResources) or kind not in REQUEST_KINDS or kind not in self.target:
            self.refuse(request)
        targets = self.target[kind]
        if kind == "Grammar":
            return MODULES[targets[0].module]()
        if kind == "Disclosure":
            return self.call(resources, targets[0], request.document)
        if kind == "Plan":
            if not isinstance(request.snapshot, bytes) or not self.matches(request.request):
                self.refuse(request)
            options = dict(request.options)
            if "platform" in options:
                self.refuse(request)
            return self.call(resources, targets[0], self.key, request.snapshot, request.request, **options)
        if kind == "Undo":
            if request.apply:
                return self.call(resources, targets[0], request.runtime, request.change_id, request.reason,
                                 expected_plan_sha256=request.expected_plan_sha256, allow_lab=request.allow_lab,
                                 endpoint_impact=request.endpoint_impact)
            return self.call(resources, targets[1], request.runtime, request.change_id, request.reason,
                             issue=request.issue, allow_lab=request.allow_lab, endpoint_impact=request.endpoint_impact)
        if kind == "Pair":
            requests = request.requests
            if (not isinstance(requests, tuple) or len(requests) != 2 or not all(map(self.matches, requests))
                    or requests[0].device != resources.target):
                self.refuse(request)
            operate = getattr(MODULES[targets[0].module](), targets[0].function)
            return operate(request.runtime, requests, apply=request.apply, expected=request.expected_plan_sha256)
        if not self.matches(request.request):
            self.refuse(request)
        if kind == "Preview":
            return self.call(resources, targets[0], request.runtime, resources.target, request.request,
                             allow_lab=request.allow_lab)
        return self.call(resources, targets[0], request.runtime, resources.target, request.request,
                         expected_plan_sha256=request.expected_plan_sha256, allow_lab=request.allow_lab)


def _profiles(key):
    """(table, ops) of each profile of the plan layer for one Admin platform key, by file name."""
    for path in sorted(PROFILES.glob("*.json"), key=lambda item: item.name):
        document = json.loads(path.read_text(encoding="utf-8"))
        if document["platform"] == key:
            yield document["table"], tuple(document["ops"])


def admin(os):
    """The Admin capabilities of one OS: `disclosure`, `secret_syntax`, then the profile and pair operations."""
    key = MANIFEST[os].admin
    variant = Variant().name

    def capability(kind, name, table, op, targets):
        handler = Handler(Operation(Role.ADMIN, os, name), key, table, op, MappingProxyType(targets))
        return Capability(Role.ADMIN, kind, name, handler=handler)

    def host(member, table=None, op=None):
        return Target(member, None, None, table, op, variant)

    yield capability(Kind.DISCLOSURE, "disclosure", None, None, {"Disclosure": (host(RESPONSE),)})
    yield capability(Kind.DISCLOSURE, "secret_syntax", None, None,
                     {"Grammar": (Target(None, GRAMMARS[os], None, None, None, variant),)})
    for table, ops in _profiles(key):
        pair = os == "fabric_engine" and table in PAIR_TABLES
        for op in ops:
            undo = (host(UNDO, table, op), host(PREVIEW_UNDO, table, op))
            if pair:
                operate = Target(None, FABRIC_ENGINE_PAIR, "operate", table, op, variant)
                yield capability(Kind.STEP_ADAPTER, f"pair:{table}:{op}", table, op,
                                 {"Pair": (operate,), "Undo": undo})
            else:
                yield capability(Kind.PROFILE, f"{table}:{op}", table, op,
                                 {"Plan": (host(PLAN, table, op),), "Preview": (host(PREVIEW, table, op),),
                                  "Apply": (host(APPLY, table, op),), "Undo": undo})
