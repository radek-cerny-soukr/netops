from __future__ import annotations

from contextlib import ExitStack
import copy
import hashlib
import json
import re

from netops_core import __version__, schema
from netops_core.api import (
    ADMIN_CONFIGURATION_INVALID, ANSWER_UNREADABLE, DEVICE_STATE_CHANGED, OBJECT_PROTECTED, OPERATION_UNFINISHED,
    OUTSIDE_PROFILE, Rejected, STATE_UNREADABLE, StateUnreadable, VALUE_INVALID,
)
from netops_core.host import AdminHost
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from netops_core.rules import RuleEngine

from ..adapter import exec_fortios
from ..audit import schema_checks, scoped_fortios
from ..disclosure import fortios_redact
from ..identity import fortios as core_fortios
from . import fortios, prediction, schema_plan, schema_policy
from .schema_request import Transaction

FORMAT = "netops-admin-schema-live/1"
MAX_BYTES = 16 * 1024 * 1024
GUARD_TABLES = {"action":"system automation-action","trigger":"system automation-trigger","stitch":"system automation-stitch"}

def is_plan(plan):
    return isinstance(plan,dict) and plan.get("format")==FORMAT

def library(plan):
    try:
        return schema.load(plan["schema_binding"]["library"],plan["schema_binding"]["schema_sha256"])
    except (ValueError,OSError,KeyError,TypeError):
        raise Rejected(["the exact schema library for this transaction is unavailable"],
                       reason_codes=[ADMIN_CONFIGURATION_INVALID]) from None

def policy(device):
    binding=device.schema
    if device.platform!="fortios" or not isinstance(binding,dict):
        raise Rejected(["schema transactions require a configured operator binding"],
                       reason_codes=[ADMIN_CONFIGURATION_INVALID])
    try:
        lib=schema.load(binding["library"],binding["schema_sha256"])
        cal=schema_policy.load(lib,binding["calibration"],binding["calibration_sha256"])
    except (ValueError,OSError,KeyError,TypeError):
        raise Rejected(["the pinned schema transaction policy is unavailable"],
                       reason_codes=[ADMIN_CONFIGURATION_INVALID]) from None
    firmware="%s build%s" % (lib.identity[1],lib.identity[2])
    if device.firmware!=firmware:
        raise Rejected(["the configured firmware does not match the exact schema build"],
                       reason_codes=[ADMIN_CONFIGURATION_INVALID])
    return lib,cal

def _parse(text):
    if not isinstance(text,str) or len(text.encode())>MAX_BYTES:
        raise Rejected(["schema transaction snapshot exceeds its limit"], reason_codes=[ANSWER_UNREADABLE])
    try:
        return core_fortios.parse(text)
    except core_fortios.ParseError:
        raise Rejected(["schema transaction snapshot is incomplete or malformed"],
                       reason_codes=[ANSWER_UNREADABLE]) from None

def _shared(text):
    """The tree of a whole snapshot, parsed once in an operation until the next read (fortios.parsed_text). Only for
    reading; a caller that changes it takes a copy."""
    if not isinstance(text,str) or len(text.encode())>MAX_BYTES:
        raise Rejected(["schema transaction snapshot exceeds its limit"], reason_codes=[ANSWER_UNREADABLE])
    try:
        return fortios.shared_tree(text)
    except core_fortios.ParseError:
        raise Rejected(["schema transaction snapshot is incomplete or malformed"], reason_codes=[ANSWER_UNREADABLE]) from None

def _text(tree, *, host: AdminHost):
    return "\n".join(prediction.fortios_text(tree))+"\n"

def _clean(tree,plan):
    tree=fortios.own_tree(tree)
    global_node=tree.section("global")
    if global_node is None:
        raise Rejected(["schema transaction snapshot lacks a global wrapper"], reason_codes=[ANSWER_UNREADABLE])
    change=plan.get("safeguard_id")
    if change:
        for kind,name in fortios.safeguard_names(change).items():
            path=GUARD_TABLES[kind]
            table=global_node.section(path)
            if table is not None:
                table.entries.pop(name,None)
                if not table.entries and not table.attrs and not table.sub and path not in plan["guard_tables_before"]:
                    global_node.sub.pop(path,None)
    return tree

def _valid_inner(inner):
    if not isinstance(inner,dict) or inner.get("format")!=schema_plan.FORMAT:
        return False
    unsigned={k:v for k,v in inner.items() if k!="plan_sha256"}
    return inner.get("plan_sha256")==schema_plan._digest(unsigned)

def _target_key(operation):
    return json.dumps([operation["path"],operation["scope"],operation["owners"]],separators=(",",":"))

def targets(inner):
    result={}
    for step in inner["operations"]:
        operation=step["operation"]
        key=_target_key(operation)
        if key not in result:
            result[key]={"operation":operation,"before_state":step["before_state"],"before_sha256":step["before_sha256"]}
        result[key].update(after_state=step["after_state"],after_sha256=step["after_sha256"])
    return list(result.values())

def predictions(inner):
    return {side:{"objects":[step[side+"_sha256"] for step in targets(inner)]} for side in ("before","after")}

def read_plan(plan, *, host: AdminHost):
    fields={"format","admin_version","platform","firmware","table","op","key","device","request_id",
            "request_sha256","reason_characters","user_request_characters","snapshot_sha256",
            "prechecks","commands","inverse","predicted","rollback_evidence","plan_sha256","safeguard_id",
            "schema_binding","schema_plan","guard_tables_before","budget_changes","generated_bindings"}
    host.errors.require_current_plan(plan)
    marks={"snapshot_input","secret_digest"}
    keys=set(plan)-{"security_modes"} if isinstance(plan,dict) else set()
    if isinstance(plan,dict) and "security_modes" in plan and not host.gate.valid_plan_field(plan["security_modes"]):
        raise Rejected(["schema live transaction security modes are invalid"], reason_codes=[STATE_UNREADABLE])
    marked=isinstance(plan,dict) and keys==fields|marks
    if isinstance(plan,dict) and plan.get("format")==FORMAT and fields<keys<fields|marks:
        raise StateUnreadable(["the schema plan names a snapshot input form this Admin does not read"])
    if not isinstance(plan,dict) or (keys!=fields and not marked) or plan.get("format")!=FORMAT:
        raise Rejected(["schema live transaction plan fields are invalid"], reason_codes=[STATE_UNREADABLE])
    if not marked or plan["snapshot_input"] == "redacted-v1":
        raise host.errors.redaction_changed()
    if (plan["snapshot_input"]!=fortios_redact.SNAPSHOT_INPUT or not (plan["secret_digest"] is None or (isinstance(plan["secret_digest"],str) and re.fullmatch("[0-9a-f]{64}",plan["secret_digest"])))):
        raise StateUnreadable(["the schema plan names a snapshot input form this Admin does not read"])
    if plan["platform"]!="fortios" or plan["table"]!="schema" or plan["op"]!="update":
        raise Rejected(["schema live transaction plan identity is invalid"], reason_codes=[STATE_UNREADABLE])
    if any(not isinstance(plan[x],str) for x in ("admin_version","firmware","key","device","request_id","request_sha256","snapshot_sha256","rollback_evidence","plan_sha256")):
        raise Rejected(["schema live transaction plan text fields are invalid"], reason_codes=[STATE_UNREADABLE])
    if any(type(plan[x]) is not int or plan[x]<0 for x in ("reason_characters","user_request_characters")):
        raise Rejected(["schema live transaction plan counts are invalid"], reason_codes=[STATE_UNREADABLE])
    if plan["safeguard_id"] is not None and (not isinstance(plan["safeguard_id"],str) or not re.fullmatch("[0-9a-f]{32}",plan["safeguard_id"])):
        raise Rejected(["schema live safeguard identifier is invalid"], reason_codes=[STATE_UNREADABLE])
    if not isinstance(plan["generated_bindings"],dict) or len(plan["generated_bindings"])>32 or any(not isinstance(k,str) or not isinstance(v,dict) or set(v)!={"uuid"} or not isinstance(v["uuid"],str) or not re.fullmatch(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}",v["uuid"]) for k,v in plan["generated_bindings"].items()):
        raise Rejected(["schema generated attribute bindings are invalid"], reason_codes=[STATE_UNREADABLE])
    inner=plan["schema_plan"]
    if not _valid_inner(inner) or not isinstance(inner.get("operations"),list) or not 1<=len(inner["operations"])<=32:
        raise Rejected(["schema live transaction inner plan is invalid"], reason_codes=[STATE_UNREADABLE])
    if marked and inner.get("snapshot_input") != fortios_redact.SNAPSHOT_INPUT:
        raise host.errors.redaction_changed()
    if type(plan["budget_changes"]) is not int or plan["budget_changes"]!=len(inner["operations"]):
        raise Rejected(["schema live transaction budget count is invalid"], reason_codes=[STATE_UNREADABLE])
    if not isinstance(plan["guard_tables_before"],list) or set(plan["guard_tables_before"])-set(GUARD_TABLES.values()):
        raise Rejected(["schema live transaction safeguard table list is invalid"], reason_codes=[STATE_UNREADABLE])
    for field in ("commands","inverse"):
        if plan[field]!=inner.get(field) or not isinstance(plan[field],list) or not 1<=len(plan[field])<=512 or any(not isinstance(x,str) or "\r" in x or "\n" in x or "%%" in x for x in plan[field]):
            raise Rejected(["schema live transaction commands are invalid"], reason_codes=[STATE_UNREADABLE])
    expected=predictions(inner)
    if plan["predicted"]!=expected:
        raise Rejected(["schema live transaction prediction is invalid"], reason_codes=[STATE_UNREADABLE])
    unsigned={k:v for k,v in plan.items() if k not in ("plan_sha256","safeguard_id")}
    if plan["plan_sha256"]!=schema_plan._digest(unsigned):
        raise Rejected(["schema live transaction digest is invalid"], reason_codes=[STATE_UNREADABLE])
    return plan

def digest(plan):
    """plan_sha256 of a live transaction plan (as read_plan verifies it)."""
    return schema_plan._digest({k:v for k,v in plan.items() if k not in ("plan_sha256","safeguard_id")})

def build(device,request,text,enrolling=False, *, host: AdminHost):
    if not enrolling and any(key.casefold().startswith("netops-enroll-") for operation in request.operations for key in operation["owners"]):
        raise Rejected(["the enrollment object namespace is reserved"], reason_codes=[OBJECT_PROTECTED])
    lib,cal=policy(device)
    inner=schema_plan.build(lib,cal,text,request.operations,device.protected,host=host)
    global_node=_shared(text).section("global")
    result={"format":FORMAT,"admin_version":__version__,"platform":"fortios","firmware":device.firmware,
            "table":"schema","op":"update","key":"transaction","device":device.name,"request_id":request.request_id,
            "request_sha256":request.fingerprint(),"reason_characters":len(request.reason),
            "user_request_characters":len(request.user_request),"snapshot_sha256":inner["snapshot_sha256"],
            "prechecks":["exact schema identity, pinned calibration, typed references, protected owners and inverse verified"],
            "commands":inner["commands"],"inverse":inner["inverse"],
            "predicted":predictions(inner),
            "rollback_evidence":cal.sha256,"safeguard_id":None,"schema_binding":copy.deepcopy(device.schema),
            "schema_plan":inner,"guard_tables_before":[p for p in GUARD_TABLES.values() if global_node.section(p) is not None],
            "budget_changes":len(request.operations),"generated_bindings":{},
            "snapshot_input":fortios_redact.SNAPSHOT_INPUT,"secret_digest":getattr(text,"secret_digest",None)}
    result["plan_sha256"]=schema_plan._digest({k:v for k,v in result.items() if k!="safeguard_id"})
    return result

def snapshot_after(text,plan, *, host: AdminHost):
    lib=library(plan);tree=fortios.own_tree(_shared(text))
    for step in plan["schema_plan"]["operations"]:
        operation=step["operation"]
        container,key,node=schema_plan._locate(tree,lib,operation)
        if operation["op"]=="delete":
            container.entries.pop(key)
        else:
            if node is None:
                node=core_fortios.Node(container.path+(key,),0);container.entries[key]=node
            node.attrs={name:core_fortios.Attr(tuple(values),0) for name,values in step["after_state"].items()}
    return _text(tree,host=host)

def _generated(tree,plan,expect):
    bindings={}
    lib=library(plan)
    for index,step in enumerate(plan["schema_plan"]["operations"]):
        if not step.get("generated_on_create"):continue
        _,_,node=schema_plan._locate(tree,lib,step["operation"])
        if node is None:continue
        values={}
        for name in step["generated_on_create"]:
            value=node.value(name)
            if name!="uuid" or not isinstance(value,str) or not re.fullmatch(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}",value):
                raise Rejected(["the calibrated generated attribute has an invalid value"],
                               reason_codes=[ANSWER_UNREADABLE])
            values[name]=value
            node.attrs.pop(name,None)
        key=str(index)
        if expect=="after" and plan["generated_bindings"] and plan["generated_bindings"].get(key)!=values:
            raise Rejected(["the created object identity changed after its first readback"],
                           reason_codes=[DEVICE_STATE_CHANGED])
        bindings[key]=values
    return bindings

def observe_tree(text,plan,expect="after"):
    tree=_clean(_shared(text),plan)
    _generated(tree,plan,expect)
    return {"tree_sha256":schema_plan._digest(schema_plan._tree_state(tree))}

def bind_generated(plan,values):
    if plan["generated_bindings"] and plan["generated_bindings"]!=values:
        raise Rejected(["generated attribute bindings cannot change"], reason_codes=[DEVICE_STATE_CHANGED])
    plan["generated_bindings"]=copy.deepcopy(values)
    plan["plan_sha256"]=schema_plan._digest({k:v for k,v in plan.items() if k not in ("plan_sha256","safeguard_id")})

def verify(plan,raw,expect,offline=False, *, host: AdminHost):
    read_plan(plan,host=host)
    if expect not in ("before","after") or not isinstance(raw,bytes) or len(raw)>MAX_BYTES:
        raise Rejected(["schema transaction verification input is invalid"], reason_codes=[VALUE_INVALID])
    try:raw=fortios_redact.public_bytes(raw,configuration=host.configuration);text=raw.decode("utf-8")
    except UnicodeError:raise Rejected(["schema transaction snapshot is not UTF-8"],
                                       reason_codes=[ANSWER_UNREADABLE]) from None
    result=_verify_tree(plan,text,expect)
    observed=fortios_redact.observed_digest(raw,plan.get("safeguard_id"))
    if offline and getattr(raw,"secret_digest",None) is None:
        return dict(result,secrets="not-compared")
    if observed!=plan["secret_digest"]:
        # a changed secret is a change of the rest of the configuration
        return dict(result,result="mismatch",rest_matches=False,secrets="changed",differences=[*result["differences"],"a secret attribute of the configuration changed or could not be compared"])
    return dict(result,secrets="unchanged")

def _verify_tree(plan,text,expect):
    tree=_clean(_shared(text),plan)
    generated=_generated(tree,plan,expect)
    actual={"tree_sha256":schema_plan._digest(schema_plan._tree_state(tree))}
    matches=actual["tree_sha256"]==plan["schema_plan"]["before_tree_sha256" if expect=="before" else "predicted_tree_sha256"]
    lib=library(plan);objects=True
    for step in targets(plan["schema_plan"]):
        _,_,node=schema_plan._locate(tree,lib,step["operation"])
        if schema_plan._digest(schema_plan._state(node))!=schema_plan._digest(step[expect+"_state"] or {}) or ((node is None)!=(step[expect+"_state"] is None)):
            objects=False
    return {"result":"match" if matches else "mismatch","expect":expect,"object_matches":objects,
            "rest_matches":matches,"generated_bindings":generated,
            "differences":[] if matches else ["configuration differs from the calibrated transaction prediction"]}

# Schema transactions use only FortiOS rules. Other platforms' exceptions
# for inherent coverage gaps cannot apply to the scoped FortiOS catalog.
TABLE_RULES = {
    "firewall addrgrp": {"group-empty", "group-dangling", "group-cycle"},
    "system dhcp server/reserved-address": {"dhcp-conflict", "dhcp-subnet"},
}
UNEVALUATED = "not-evaluated:"
BASELINE = "baseline"
NOT_VISIBLE = "admin-visibility-unproven"


class Incomplete(Rejected):
    default_code = ANSWER_UNREADABLE
    audit_incomplete = True

    def __init__(self, reasons, codes, *, reason_codes=None, reason_details=None):
        super().__init__(reasons, reason_codes=reason_codes, reason_details=reason_details)
        self.summary = "%d mandatory rules: %s" % (len(codes), ", ".join(sorted(set(codes.values()))))


def unevaluated(before) -> dict:
    if not isinstance(before, dict):
        return {}
    return {value[0]: value[2] for key, value in before.items() if key.startswith(UNEVALUATED)}


def tolerated(before, rule, item) -> bool:
    from netops_core.rules import NOT_EVALUATED, SECTION_MISSING

    reason = item["reason"] or item["status"]
    if item["status"] != NOT_EVALUATED or not (
        reason == NOT_VISIBLE or reason.startswith(SECTION_MISSING + ": ")
    ):
        return False
    return before == BASELINE or unevaluated(before).get(rule) == reason


def finding_count(before) -> int:
    return len(before) - len(unevaluated(before))


def unevaluated_note(before) -> str:
    reasons = sorted(set(unevaluated(before).values()))
    if not reasons:
        return ""
    listed = ", ".join(reasons[:2]) + (" and %d more" % (len(reasons) - 2) if len(reasons) > 2 else "")
    return "; %d not evaluated before and after: %s" % (len(unevaluated(before)), listed[:100])


def summary(before) -> str:
    return "%d findings on the current configuration%s" % (finding_count(before), unevaluated_note(before))


def audit_snapshot(plan,text,policy,required_table=None,prior=None, *, engine: RuleEngine):
    from netops_core.rules import EVALUATED

    lib=library(plan);tree=_clean(_shared(text),plan)
    found,states=scoped_fortios.run(lib,tree,"netops-admin",plan["device"],policy,engine=engine)
    required=set((policy or {}).get("required_rules",[]))
    for step in plan["schema_plan"]["operations"]:
        required|=TABLE_RULES.get(step["operation"]["path"],set())
    statuses={}
    for key,(state,reason) in states.items():
        _,rule=json.loads(key)
        name=rule.removeprefix("fortios.management.") if rule.startswith("fortios.management.") else None
        statuses[key]={"status":state,"reason":reason,"required":name is None or name in required}
    catalog={key for key in statuses if not json.loads(key)[1].startswith("fortios.management.")}
    checked={key:dict(item,required=item["required"] and not (key in catalog and tolerated(prior,key,item))) for key,item in statuses.items()}
    if not engine.evaluation_complete(found,checked):
        codes={key:item["reason"] or item["status"] for key,item in checked.items() if item["required"] and item["status"]!=EVALUATED}
        raise Incomplete(["schema transaction mandatory catalog coverage is incomplete"],codes)
    refs,coverage=schema_checks.references(lib,tree,True)
    for step in plan["schema_plan"]["operations"]:
        for name in step["operation"]["changes"]:
            field=coverage["fields"].get(step["operation"]["path"]+"::"+name)
            if field and field["status"] not in ("evaluated","absent"):
                raise Rejected(["schema transaction reference evaluation is incomplete"],
                               reason_codes=[OUTSIDE_PROFILE])
    result={}
    for finding in found:
        signature=hashlib.sha256(json.dumps(dict(finding.evidence),sort_keys=True).encode()).hexdigest()
        result[finding.fingerprint()]=(finding.rule_id,finding.severity,signature)
    if prior==BASELINE:
        for key,item in sorted(statuses.items()):
            if item["required"] and key in catalog and tolerated(prior,key,item):
                result[UNEVALUATED+key]=(key,item["status"],item["reason"] or item["status"])
    for finding in refs:
        signature=schema_plan._digest(finding)
        result["reference:"+signature]=("schema.reference","high",signature)
    return result,{"catalog":statuses,"references":coverage}

def after_audit(plan,before,text,policy, *, engine: RuleEngine):
    after,coverage=audit_snapshot(plan,text,policy,None,before,engine=engine)
    blocking=sorted({value[0] for key,value in after.items() if value[1] in ("high","medium") and (key not in before or tuple(before[key])!=tuple(value))})
    return blocking,coverage

def undo_request(record,reason, *, host: AdminHost):
    plan=read_plan(record["plan"],host=host);lib=library(plan);operations=[]
    for step in reversed(plan["schema_plan"]["operations"]):
        operation=copy.deepcopy(step["operation"])
        operation["op"]={"create":"delete","delete":"create","update":"update"}[operation["op"]]
        if operation["op"]=="delete":operation["changes"]={}
        else:
            before=step["before_state"] or {}
            selected=before if operation["op"]=="create" else {name:before[name] for name in operation["changes"] if name in before}
            operation["changes"]=schema_plan._source_values(lib,operation["path"],selected)
            if operation["op"]=="update":
                operation["changes"].update({name:None for name in step["operation"]["changes"] if name not in before})
        operations.append(operation)
    final_states={_target_key(step["operation"]):step["after_sha256"] for step in targets(plan["schema_plan"])}
    undo_targets=dict.fromkeys(_target_key(operation) for operation in operations)
    expected={"objects":[final_states[key] for key in undo_targets]}
    return Transaction(record["device"],operations,reason,"undo of operation "+record["change_id"],"undo-"+record["change_id"]),expected

def Access(base,device, *, host: AdminHost):
    return host.access.SchemaAccess(base,device)


def doctor(runtime,device,report, *, host: AdminHost, engine: RuleEngine):
    with ExitStack() as stack:
        return _doctor(runtime, device, report, stack, host=host, engine=engine)


def _doctor(runtime, device, report, stack, *, host: AdminHost, engine: RuleEngine):

    def open_schema():
        base = stack.enter_context(host.access.operation(runtime.access_factory(device)))
        return Access(base, device, host=host)

    reached,context=report.attempt("schema identity and write account", open_schema)
    if not reached:
        report.skip("schema snapshot","administrator accounts","calibration","check account","audit policy","enrollment")
        return None,{}
    reached,text=report.attempt("schema snapshot",context.snapshot)
    if not reached:
        report.skip("administrator accounts","calibration","check account","audit policy","enrollment")
        return None,{}

    def accounts():
        from ..adapter.bindings import schema_execution
        observed = host.admin_accounts.observe(runtime, schema_execution(host), context, device, text)
        host.admin_accounts.check_baseline(runtime, device, observed, preview=True)
        return observed

    reached,fingerprint=report.attempt("administrator accounts", accounts)
    loaded,bound=report.attempt("calibration",lambda:policy(device))
    operations={}
    if loaded:
        lib,cal=bound
        operations={path:{domain:sorted(grant["operations"]) for domain,grant in scopes.items()}
                    for path,scopes in cal.objects.items()}
        steps=[]
        for path,scopes in sorted(cal.objects.items()):
            for domain,grant in scopes.items():
                actual_scopes=[None] if domain=="global" else grant.get("vdom_names",device.schema["vdoms"])
                for scope in actual_scopes:
                    for instance in schema.config_instances(lib,_shared(text),include_unknown=False):
                        if instance.path!=path or instance.scope!=scope:continue
                        tables=[x for x in lib.chain(path) if lib.node(x)["kind"]=="table"]
                        owners=dict(instance.owners)
                        if any(x not in owners for x in tables):continue
                        operation={"path":path,"scope":scope,"owners":[owners[x] for x in tables],"op":"update","changes":{}}
                        state=schema_plan._state(instance.node)
                        steps.append({"operation":operation,"before_state":state,"after_state":state,
                                      "before_sha256":schema_plan._digest(state),"after_sha256":schema_plan._digest(state),
                                      "generated_on_create":[]})
                        break
                    if steps:break
                if steps:break
            if steps:break
        if steps:
            plan={"schema_binding":device.schema,"schema_plan":{"operations":steps},"device":device.name,
                  "generated_bindings":{},"guard_tables_before":[],"safeguard_id":None}
            expected={"objects":[step["before_sha256"] for step in steps]}
            def check():
                if context.observe(plan)!=expected:
                    raise Rejected(["the independent account sees another object state"],
                                   reason_codes=[DEVICE_STATE_CHANGED])
            report.attempt("check account",check)
            report.attempt("audit policy",lambda:audit_snapshot(plan,text,device.audit_policy,None,BASELINE,engine=engine),
                           lambda found:summary(found[0]))
        else:
            report.add("check account","missing","no calibrated existing object is available for a read-only probe")
            report.skip("audit policy")
    else:
        report.skip("check account","audit policy")
    report.attempt("leftover safeguards",lambda:_no_guards(context))
    if reached:
        report.attempt("enrollment",lambda:host.enrollment.require(runtime,device,fingerprint,device.firmware))
    else:
        report.skip("enrollment")
    return device.firmware,operations

def _no_guards(access):
    if exec_fortios.leftovers(access):
        raise Rejected(["an unfinished schema safeguard remains"], reason_codes=[OPERATION_UNFINISHED])
