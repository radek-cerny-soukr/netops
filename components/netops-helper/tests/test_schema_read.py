from __future__ import annotations

from netops_core.plugins.ft.read.bindings import _schema_reader
from netops_helper import configuration as config_host
from netops_helper import plugin_host
from base64 import urlsafe_b64encode, b64encode
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace, ModuleType
from unittest.mock import patch

import pytest

from netops_core.schema import Library, SchemaError
from netops_core.hostkey import fingerprint_of
from netops_helper.auth import TargetAuth
from netops_helper.inventory import InventoryError
from netops_core.plugins.ft.read import schema_read as reader
from netops_helper.proxy import Proxy, ToolArgumentsError, PolicyScopeError

PIN=fingerprint_of(b64encode(b"schema-contract-host-key").decode())


def document():
    return {"format":1,"platform":"fortios","hardware":"FortiGate-VM64-KVM","os_version":"8.0.0","build":"0167",
        "config":{"firewall address":{"kind":"table","scope":"vdom","available":True,"attrs":{
            "comment":{"type":"string"},"password":{"type":"password"},"psksecret":{"type":"string"},
            "ciphertext":{"type":"string"},"fortitoken":{"type":"string"}}},
            "system sdwan":{"kind":"section","scope":"vdom","available":True,"attrs":{}},
            "system sdwan health-check":{"kind":"table","attrs":{}},
            "system sdwan health-check sla":{"kind":"table","attrs":{"latency-threshold":{"type":"integer"}}}}}


def auth(paths=None):
    data={"alias":"device-a","host":"192.0.2.10","port":22,"login":"operator","credential_kind":"password",
        "secret":"explicit-secret","host_key_fingerprint":PIN,"account_role":"read-only",
        "ssh_platform":"fortios","enabled_queries":["system_status"],"fortios_output_standard_verified":True,
        "read_inventory":{"schema_paths":paths or ["firewall address","system sdwan health-check sla"]},
        "egress":{"addresses":["192.0.2.10"],"tcp_ports":[],"udp_ports":[],"tcp_port_ranges":[],
                  "udp_port_ranges":[],"allow_icmp":False,"allow_dns":False,"tls_server_names":[]}}
    return TargetAuth.decode("device-a",urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("="))


def must_fail(function,*args,**kwargs):
    try:function(*args,**kwargs)
    except (ValueError,TypeError,InventoryError):return
    raise AssertionError("a refused schema operation succeeded")


def registry(directory):
    library=directory/"library.json";library.write_text(json.dumps(document()))
    data={"format":1,"targets":{"device-a":{"schema":"library.json","sha256":sha256(library.read_bytes()).hexdigest(),
                                             "host_key_fingerprint":PIN}}}
    path=directory/"registry.json";path.write_text(json.dumps(data))
    return path,data


def test_registry_digest_pin_and_identity():
    with tempfile.TemporaryDirectory() as temporary:
        directory=Path(temporary);path,data=registry(directory)
        library=_schema_reader(plugin_host.host())["reader"].binding(auth(),path)
        assert _schema_reader(plugin_host.host())["reader"].verify_status(library,"Version: FortiGate-VM64-KVM v8.0.0,build0167,release\nCurrent virtual domain: root\n")=="root"
        for status in ["Version: FortiGate-80F v8.0.0,build0167,release",
                       "Version: FortiGate-VM64-KVM v8.0.1,build0167,release",
                       "Version: FortiGate-VM64-KVM v8.0.0,build0168,release",
                       "unrecognized status","Version: FortiGate-VM64-KVM v8.0.0,build0167\n"*2]:
            must_fail(_schema_reader(plugin_host.host())["reader"].verify_status,library,status)
        for field,value in [("sha256","0"*64),("host_key_fingerprint","replace-me"),("schema","../library.json")]:
            mutated=json.loads(json.dumps(data));mutated["targets"]["device-a"][field]=value
            path.write_text(json.dumps(mutated));must_fail(_schema_reader(plugin_host.host())["reader"].binding,auth(),path)
        path.write_text('{"format":1,"format":1,"targets":{}}');must_fail(_schema_reader(plugin_host.host())["reader"].binding,auth(),path)


def test_vdom_parent_keys_secrets_and_no_inferred_defaults():
    text="""config vdom
 edit "VD1"
  config firewall address
   edit "one"
    set comment "explicit-secret"
    set password "not-an-auth-secret"
    set psksecret "preshared-material"
    set ciphertext ENC "opaque-material"
    set new-secret-field "unknown-material"
    set fortitoken "token-identifier"
   next
  end
  config system sdwan
   config health-check
    edit "first"
     config sla
      edit 1
       set latency-threshold 10
      next
     end
    next
    edit "second"
     config sla
      edit 1
       set latency-threshold 20
      next
     end
    next
   end
  end
 next
 edit "VD2"
  config firewall address
   edit "one"
    set comment "VD2-value"
   next
  end
 next
end
"""
    library=Library(document())
    result=_schema_reader(plugin_host.host())["reader"].snapshot(library,text,"firewall address","get","VD1",["one"],auth().secrets)
    assert len(result["objects"])==1
    rendered=json.dumps(result)
    assert all(value not in rendered for value in ("explicit-secret","not-an-auth-secret","VD2-value",
              "preshared-material","opaque-material"))
    # Only secret values are masked: an attribute outside the schema whose name is no secret name is published,
    # ENC stays in front of the masked ciphertext.
    assert "token-identifier" in rendered and "unknown-material" in rendered
    attributes=result["objects"][0]["attributes"]
    assert attributes["ciphertext"]==["ENC","<REDACTED>"] and attributes["psksecret"]==["<REDACTED>"]
    result=_schema_reader(plugin_host.host())["reader"].snapshot(library,text,"system sdwan health-check sla","show","VD1",["second","1"])
    assert result["objects"][0]["attributes"]=={"latency-threshold":["20"]}
    assert result["objects"][0]["show"]=='set latency-threshold "20"'
    assert len(_schema_reader(plugin_host.host())["reader"].snapshot(library,text,"firewall address","get",None,[])["objects"])==2
    assert "no defaults inferred" in result["value_source"]
    must_fail(_schema_reader(plugin_host.host())["reader"].snapshot,library,"config firewall address\n","firewall address","get",None,[])


def test_unwrapped_snapshot_requires_live_vdom_and_cannot_claim_root():
    library=Library(document())
    text='config firewall address\n edit "one"\n set comment "local"\n next\nend\n'
    must_fail(_schema_reader(plugin_host.host())["reader"].snapshot,library,text,"firewall address","get",None,[])
    must_fail(_schema_reader(plugin_host.host())["reader"].snapshot,library,text,"firewall address","get","root",[],current_vdom="VD2")
    report=_schema_reader(plugin_host.host())["reader"].snapshot(library,text,"firewall address","get","VD2",[],current_vdom="VD2")
    assert report["objects"][0]["vdom"]=="VD2"
    assert report["snapshot_scope"]=="current-vdom"
    status="Version: FortiGate-VM64-KVM v8.0.0,build0167,release\n"
    for body in [status,status+"Current virtual domain: root\n"*2,status+"Current virtual domain: \n"]:
        must_fail(_schema_reader(plugin_host.host())["reader"].verify_status,library,body)


def test_proxy_and_server_both_reject_unenrolled_paths_and_bad_selectors():
    library=Library(document())
    good=Proxy._validate_tool_arguments("schema_read",{"target":"device-a","path":"firewall address"})
    section=SimpleNamespace(egress={},catalog_platform=lambda:"fortinet",enabled_queries=("system_status",),
                            read_inventory={"schema_paths":("firewall address",)})
    Proxy._authorize_tool("schema_read",good,None,section)
    must_fail(Proxy._authorize_tool,"schema_read",dict(good,path="system sdwan"),None,section)
    for args in [{"target":"device-a","path":"firewall address; reboot"},
                 {"target":"device-a","path":"firewall address","view":"write"},
                 {"target":"device-a","path":"firewall address","owners":["x\nreboot"]},
                 {"target":"device-a","path":"firewall address","vdom":["VD1"]},
                 {"target":"device-a","path":"firewall address","auth_context":"caller-controlled"}]:
        must_fail(Proxy._validate_tool_arguments,"schema_read",args)
    for path,view,vdom,keys in [("system sdwan","get",None,[]),
                               ("firewall address","write",None,[]),
                               ("firewall address","get","VD1",["x\nreboot"])]:
        must_fail(reader.selectors,auth(),library,path,view,vdom,keys)


def test_engine_refuses_before_snapshot_and_paginates_without_another_connection():
    if importlib.util.find_spec("icmplib") is None:
        module=ModuleType("icmplib");module.ping=lambda *a,**kw:None;sys.modules["icmplib"]=module
    from netops_helper import engine
    with tempfile.TemporaryDirectory() as temporary:
        path,_=registry(Path(temporary));calls=[];events=[]
        text='config firewall address\n edit "one"\n set comment "'+"x"*3000+'"\n next\nend\n'
        def read(target,platform,command,**kwargs):
            calls.append(command)
            return 0,"Version: FortiGate-VM64-KVM v8.0.0,build0167,release\nCurrent virtual domain: root\n" if command=="get system status" else text
        with patch.dict(os.environ,{"NETOPS_SCHEMA_REGISTRY":str(path)}),patch.object(engine,"read_from_device",read),patch.object(engine,"record",lambda *a,**kw:events.append(kw)):
            result=engine.schema_read(auth(),"firewall address","get",None,None,0,1000)
            assert result["ok"] and result["next_offset"]
            for snapshot in (None,"0"*64):
                must_fail(engine.schema_read,auth(),"firewall address","get",None,None,result["next_offset"],1000,snapshot)
            assert calls==["get system status","show full-configuration"] and len(events)==2
            second=engine.schema_read(auth(),"firewall address","get",None,None,result["next_offset"],1000,result["content_sha256"])
            assert second["pagination_source"]=="cached" and second["content_sha256"]==result["content_sha256"]
            assert calls==["get system status","show full-configuration"]
            assert [e["status"] for e in events]==["started","ok","started","ok"]
            calls.clear()
            must_fail(engine.schema_read,auth(),"system sdwan","get",None,None,0,1000)
            assert calls==[]
        with patch.dict(os.environ,{"NETOPS_SCHEMA_REGISTRY":str(path)}),patch.object(engine,"read_from_device",lambda *a:(0,"Version: FortiGate-80F v8.0.0,build0167,release")),patch.object(engine,"record",lambda *a,**kw:None):
            must_fail(engine.schema_read,auth(),"firewall address","get",None,None,0,1000)
        with patch.dict(os.environ,{"NETOPS_SCHEMA_REGISTRY":str(path)}),patch.object(engine,"read_from_device",side_effect=RuntimeError("explicit-secret")),patch.object(engine,"record",lambda *a,**kw:None):
            try:engine.schema_read(auth(),"firewall address","get",None,None,0,1000)
            except ValueError as error:
                assert "explicit-secret" not in str(error) and "SSH schema identity read failed" in str(error)
            else:raise AssertionError("the failing transport was accepted")
        engine._SSH_PAGE_CACHE.clear()


def schema_pages(engine,path,view,max_bytes):
    pages=[engine.schema_read(auth(),path,view,None,None,0,max_bytes)]
    while not pages[-1]["complete"]:
        pages.append(engine.schema_read(auth(),path,view,None,None,pages[-1]["next_offset"],max_bytes,pages[0]["content_sha256"]))
    return pages


@pytest.mark.parametrize("view", ["get", "show"])
def test_schema_read_through_exec_preserves_password_and_quoted_labels(tmp_path, monkeypatch, view):
    from netops_helper import engine

    path, data = registry(tmp_path)
    definition = document()
    definition["config"]["system admin"] = {
        "kind": "table", "scope": "global", "available": True,
        "attrs": {"password": {"type": "password"}, "description": {"type": "string"}},
    }
    library = tmp_path / "library.json"
    library.write_text(json.dumps(definition))
    data["targets"]["device-a"]["sha256"] = sha256(library.read_bytes()).hexdigest()
    path.write_text(json.dumps(data))
    monkeypatch.setenv("NETOPS_SCHEMA_REGISTRY", str(path))
    monkeypatch.setattr(engine, "record", lambda *a, **kw: None)
    monkeypatch.setattr(engine, "_resolve_target_ipv4", lambda auth: ["192.0.2.10"])
    monkeypatch.setattr(engine, "host_key_line", lambda *a: "pinned")
    calls = []
    status = "Version: FortiGate-VM64-KVM v8.0.0,build0167,release\r\nCurrent virtual domain: root\r\n"
    config = ('config system admin\r\n edit "operator"\r\n'
              ' set password ENC synthetic-ciphertext\r\n'
              ' set description "token=abc"\r\n next\r\nend\r\n')

    from contextlib import nullcontext
    from netops_core.plugins.ft.identity.dialog import FortinetResult

    def command(command, stdout_consumer=None, **limits):
        calls.append(command)
        text = (status if command == "get system status" else config).replace("\r\n", "\n").encode()
        if stdout_consumer is not None:
            stdout_consumer(text)
            text = b""
        return FortinetResult(0, text, "", "t0", "t1")

    monkeypatch.setattr(engine.core_session, "fortinet_session",
                        lambda *a, **k: nullcontext(SimpleNamespace(run=command)))
    snapshots = []
    snapshot = reader.snapshot

    def capture_snapshot(*args, **kwargs):
        report = snapshot(*args, **kwargs)
        snapshots.append(report)
        return report

    monkeypatch.setattr(reader, "snapshot", capture_snapshot)
    result = engine.schema_read(auth(["system admin"]), "system admin", view, None, None, 0, 16000)
    assert result["ok"] is True and result["complete"] is True
    report = json.loads(result["untrusted_device_output"])
    assert len(report["objects"]) == 1
    assert snapshots[0]["objects"][0]["attributes"]["password"] == ["ENC", "<REDACTED>"]
    # The unchanged final response rules use their own marker for sensitive keys.
    assert report["objects"][0]["attributes"]["password"] == "[REDACTED]"
    assert "description" in report["objects"][0]["attributes"]
    assert calls == ["get system status", "show full-configuration"]
    assert "synthetic-ciphertext" not in result["untrusted_device_output"]
    assert "token=abc" not in result["untrusted_device_output"]


SECRET_DENSE=("config firewall address\n"+"".join(
    ' edit "obj%d"\n  set comment "%s token=synthetic-token-%d"\n  set password ENC synthetic-enc-%d\n'
    '  set psksecret "synthetic-psk-%d"\n  set fortitoken "FTK%d"\n  set ciphertext "set passwd synthetic-%d"\n next\n'
    %(i,"x"*(40+i*7),i,i,i,i,i) for i in range(12))+"end\n")


def test_engine_report_pages_form_a_structurally_redacted_json_document():
    # Engine contract; HelperBridge integration separately checks the final client response.
    from netops_helper import engine
    status="Version: FortiGate-VM64-KVM v8.0.0,build0167,release\nCurrent virtual domain: root\n"
    large=("config firewall address\n"+"".join(
        ' edit "obj%d"\n  set comment "%s"\n  set fortitoken "FTK%d"\n next\n'
        %(i,"x"*150,i) for i in range(300))+"end\n")
    with tempfile.TemporaryDirectory() as temporary:
        path,_=registry(Path(temporary))
        with patch.dict(os.environ,{"NETOPS_SCHEMA_REGISTRY":str(path)}),patch.object(engine,"record",lambda *a,**kw:None):
            for body,count in ((SECRET_DENSE,12),(large,300)):
                with patch.object(engine,"read_from_device",lambda target,platform,command,**kwargs:(0,status if command=="get system status" else body)):
                    for view in ("get","show"):
                        expected=_schema_reader(plugin_host.host())["reader"].snapshot(_schema_reader(plugin_host.host())["reader"].binding(auth(),path),body,"firewall address",view,None,[],auth().secrets,current_vdom="root")
                        encoded=engine._redact_schema_report(expected,auth()).encode()
                        for max_bytes in (1000,1777,16000,48000):
                            engine._SSH_PAGE_CACHE.clear()
                            pages=schema_pages(engine,"firewall address",view,max_bytes)
                            joined=b"".join(page["untrusted_device_output"].encode() for page in pages)
                            assert joined==encoded
                            decoded=json.loads(joined)
                            assert decoded["objects"]==json.loads(encoded)["objects"]
                            assert len(decoded["objects"])==count
                            assert len(joined)==pages[0]["total_bytes"]
                            assert sha256(joined).hexdigest()==pages[0]["content_sha256"]
                            assert all(page["content_sha256"]==pages[0]["content_sha256"] for page in pages)
                            if count==300:
                                assert len(joined)>48000 and len(pages)>1
        engine._SSH_PAGE_CACHE.clear()


def test_schema_inventory_supports_all_measured_paths_with_a_distinct_bound():
    from netops_helper.inventory import _checked_read_inventory
    paths=["system object"+str(i) for i in range(4096)]
    assert len(auth(paths).read_inventory["schema_paths"])==4096
    assert len(_checked_read_inventory("test",{"schema_paths":paths})["schema_paths"])==4096
    must_fail(auth,paths+["system extra"])
    must_fail(_checked_read_inventory,"test",{"schema_paths":paths+["system extra"]})
    must_fail(_checked_read_inventory,"test",{"services":["service"+str(i) for i in range(257)]})



def test_inline_table_keys_preserve_selection_and_redaction():
    data=document()
    data["config"]["system replacemsg auth"]={"kind":"table","scope":"global","available":True,"key":"msg-type",
        "attrs":{"msg-type":{"type":"string","max_length":28},"buffer":{"type":"string"}}}
    library=Library(data)
    text='config global\n config system replacemsg auth "login page"\n set buffer "explicit-secret"\n end\n config system replacemsg auth "other"\n set buffer "visible"\n end\nend\n'
    report=_schema_reader(plugin_host.host())["reader"].snapshot(library,text,"system replacemsg auth","get",None,["login page"],("explicit-secret",),current_vdom="root")
    assert len(report["objects"])==1
    item=report["objects"][0]
    assert item["vdom"]=="global" and item["owners"]==[["system replacemsg auth","login page"]]
    assert item["attributes"]["buffer"]==["<REDACTED>"]
    assert "explicit-secret" not in json.dumps(report)

def test_registry_refuses_malformed_reference_visibility_and_reads_without_inferring_it():
    with tempfile.TemporaryDirectory() as temporary:
        directory=Path(temporary);data=document()
        data["config"]["system sdn-connector"]={"kind":"table","scope":"global","available":True,"attrs":{
            "type":{"type":"option","options":["kubernetes","vmware"]}}}
        attrs=data["config"]["firewall address"]["attrs"]
        attrs["sdn"]={"type":"string","ref":{"tables":["system sdn-connector"]}}
        attrs["node-ip-only"]={"type":"option","options":["enable","disable"],"conditions":{"any_of":[{"reference":{
            "attribute":"sdn","table":"system sdn-connector","target_attribute":"type","equals":"kubernetes",
            "contexts":[{"source":"vdom:root","target":"global"}],
            "evidence_sha256":"c9b7df4e6734ed7dd33a0a9af3a8c3c0e945e2cfd51276570ae4d2aac85fac10"}}]}}
        library=directory/"library.json";path=directory/"registry.json"
        def bind(value):
            library.write_text(json.dumps(value))
            path.write_text(json.dumps({"format":1,"targets":{"device-a":{"schema":"library.json",
                "sha256":sha256(library.read_bytes()).hexdigest(),"host_key_fingerprint":PIN}}}))
            return _schema_reader(plugin_host.host())["reader"].binding(auth(),path)
        text='config vdom\n edit "root"\n  config firewall address\n   edit "dyn"\n    set sdn "k8s"\n    set node-ip-only enable\n   next\n  end\n next\nend\n'
        report=_schema_reader(plugin_host.host())["reader"].snapshot(bind(data),text,"firewall address","get","root",[])
        assert report["objects"][0]["attributes"]["node-ip-only"]==["enable"]
        attrs["node-ip-only"]["conditions"]["any_of"][0]["reference"]["contexts"]=[]
        must_fail(bind,data)
        attrs["node-ip-only"]["conditions"]={"any_of":[{"when":"type","equals":"dynamic","reference":{}}]}
        must_fail(bind,data)

def main():
    for function in [test_registry_digest_pin_and_identity,test_vdom_parent_keys_secrets_and_no_inferred_defaults,
                     test_unwrapped_snapshot_requires_live_vdom_and_cannot_claim_root,
                     test_proxy_and_server_both_reject_unenrolled_paths_and_bad_selectors,
                     test_engine_refuses_before_snapshot_and_paginates_without_another_connection,
                     test_engine_report_pages_form_a_structurally_redacted_json_document,
                     test_schema_inventory_supports_all_measured_paths_with_a_distinct_bound,
                     test_inline_table_keys_preserve_selection_and_redaction,
                     test_registry_refuses_malformed_reference_visibility_and_reads_without_inferring_it]:
        function()
    print("schema_read_contracts=passed")


if __name__=="__main__":
    main()


@pytest.mark.parametrize('phase', ['identity', 'snapshot'])
@pytest.mark.parametrize('refusal', ['Command fail. Return code -61', "command parse error before 'x'"])
def test_schema_rejects_cli_failure_anywhere_in_control_output(tmp_path, monkeypatch, phase, refusal):
    from netops_helper import engine
    path, _ = registry(tmp_path)
    monkeypatch.setenv('NETOPS_SCHEMA_REGISTRY', str(path))
    monkeypatch.setattr(engine, 'record', lambda *a, **kw: None)
    calls = []
    status = 'Version: FortiGate-VM64-KVM v8.0.0,build0167,release\nCurrent virtual domain: root\n'
    def read(target, platform, command, **kwargs):
        calls.append(command)
        body = status if command == 'get system status' else 'config firewall address\nend\n'
        if (command == 'get system status') == (phase == 'identity'):
            body += refusal + '\nCurrent virtual domain: root\n'
        return 0, body
    monkeypatch.setattr(engine, 'read_from_device', read)
    with pytest.raises(ValueError, match='refused'):
        engine.schema_read(auth(), 'firewall address', 'get', None, None, 0, 1000)
    assert calls == ['get system status'] + ([] if phase == 'identity' else ['show full-configuration'])


def test_a_secret_name_that_the_policy_lists_as_a_published_field_is_not_masked():
    # Like configuration.FullConfigPolicy.secret, a field that the policy publishes at
    # its path (user group / password: auto-generate|specify|disable) is no secret; elsewhere the name stays one.
    data=document()
    data["config"]["user group"]={"kind":"table","scope":"vdom","available":True,"attrs":{
        "password":{"type":"option"},"member":{"type":"string"}}}
    library=Library(data)
    text=('config user group\n edit "guests"\n  set password auto-generate\n  set member "guest-1"\n next\nend\n'
          'config firewall address\n edit "one"\n  set password "KcW6SchemaSyntheticValueQv"\n next\nend\n')
    group=_schema_reader(plugin_host.host())["reader"].snapshot(library,text,"user group","get","root",[],current_vdom="root")
    assert group["objects"][0]["attributes"]["password"]==["auto-generate"]
    address=_schema_reader(plugin_host.host())["reader"].snapshot(library,text,"firewall address","get","root",[],current_vdom="root")
    assert "KcW6SchemaSyntheticValueQv" not in json.dumps(address)


def test_free_format_and_inline_header_fields_do_not_overlap_secret_names():
    from netops_core.plugins.ft.disclosure import config_fortiadc, config_fortios

    policies = [config_fortios._policy(version, policy_type=config_host.FullConfigPolicy) for version in config_fortios._BUILDS]
    policies.append(config_fortiadc.policy_for(config_fortiadc.SUPPORTED, configuration=config_host))
    for policy in policies:
        listed = policy.unverified_fields | policy.inline_header_fields
        assert not {field for _, field in listed} & policy.secret_names, policy.identifier


def test_schema_operation_projects_captured_switch_vlans(tmp_path, monkeypatch):
    from netops_helper import engine

    fixtures = Path(__file__).parent / "fixtures"
    status = (fixtures / "fortios_80f_802_flow_status.txt").read_text()
    body = (fixtures / "real/fortinet/fortigate80f_8.0.2_build0251/captures_20261110/vlan_config.txt").read_text()
    section = "system interface"
    data = dict(document(), hardware="FortiGate-80F", os_version="8.0.2", build="0251", config={
        section: dict(kind="table", scope="vdom", available=True, attrs={"vlanid": {"type": "string"}})})
    path, index = registry(tmp_path)
    library = tmp_path / "library.json"
    library.write_text(json.dumps(data))
    index["targets"]["device-a"]["sha256"] = sha256(library.read_bytes()).hexdigest()
    path.write_text(json.dumps(index))
    monkeypatch.setenv("NETOPS_SCHEMA_REGISTRY", str(path))
    commands = []

    def read(target, platform, command, **options):
        commands.append(command)
        return 0, {"get system status": status, "show full-configuration": body}[command]

    monkeypatch.setattr(engine, "read_from_device", read)
    monkeypatch.setattr(engine, "record", lambda *a, **kw: None)
    page = engine.schema_read(auth([section]), section, "get", "root", ["voice"], 0, 16000)
    assert commands == ["get system status", "show full-configuration"]
    assert page["complete"] and page["ok"]
    report = json.loads(page["untrusted_device_output"])
    assert report["objects"] == [{"vdom": "root", "owners": [[section, "voice"]], "attributes": {"vlanid": ["4091"]}}]
