import asyncio
import json
import threading
import types
import unittest
from unittest.mock import patch

from netops_core.disclosure import sanitize_rules
from netops_helper import engine
from netops_helper.sanitize import redact

from loop_handoff import Windows, answered

# Synthetic probes are split so secret scanners do not flag them.
_PEM_BEGIN = '-----BEGIN'


class HelperRedactionContract(unittest.TestCase):
    def test_assignment_boundaries_quotes_overlaps_and_unicode(self):
        for text,expected in (
            ("password: canary","password: <REDACTED>"),
            ('"password": "canary"','"password": <REDACTED>'),
            ("xpassword: canary","xpassword: canary"),
            ("xaccess token=canary","xaccess token=<REDACTED>"),
            ('x"password": "canary"','x"password": <REDACTED>'),
            ('xpassword:"inner password:canary"','xpassword:"inner password:<REDACTED>'),
            ('password:"inner token:canary"',"password:<REDACTED>"),
            # 1.0.18: `community` is a secret label only in SNMP syntax.
            ("coMmun\u0130ty=canary","coMmun\u0130ty=canary"),
            ("snmp_coMmun\u0130ty=canary","snmp_coMmun\u0130ty=<REDACTED>"),
            ("-password: canary","-password: canary"),
            ("api-key: canary","api-key: <REDACTED>"),
            ("api access token: canary","api access token: <REDACTED>"),
            ('token : "unclosed',"token : <REDACTED>"),
            ("passwork token:","passwork token:"),
            ("community:\n \tcanary","community:\n \tcanary"),
            ("snmp community:\n \tcanary","snmp community:\n \t<REDACTED>"),
            ('"password": \'canary\'','"password": <REDACTED>'),
            ("'password':canary","'password':<REDACTED>"),
            ("password:one, token:two","password:<REDACTED>, token:<REDACTED>"),
        ):
            with self.subTest(text=text):
                self.assertEqual(redact(text),expected)

    def test_string_subclass_cannot_override_the_scanner(self):
        class Text(str):
            def __str__(self):
                return self
            def __getitem__(self,key):
                raise AssertionError("subclass index override used")
            def find(self,*args):
                raise AssertionError("subclass find override used")
            def startswith(self,*args):
                raise AssertionError("subclass prefix override used")
        self.assertEqual(redact(Text("password:canary")),"password:<REDACTED>")

    def test_ssh_read_applies_the_existing_size_cap_after_redaction(self):
        # read_inventory: TargetAuth always carries it (auth.py, default {}); 168e2a5 reads it for the VDOM scope.
        auth=types.SimpleNamespace(alias="synthetic",account_role="read-only",secrets=(),output_secrets=(),redaction_secrets=(),read_inventory={})
        pem=f"{_PEM_BEGIN} PRIVATE KEY-----\n"+"x"*2_000_001+"\n-----END PRIVATE KEY-----"
        # Identity plus the VDOM lines of a real no-VDOM status (helper fixtures real/fortios/fg60f_7.6.8_ipv6_20261114/
        # 01-version.txt lines 29-32); without them the read is refused as vdom_unverified before the cap.
        status=("Version: FortiGate-VM64-KVM v7.6.7,build3704,release\nCurrent virtual domain: root\n"
                "Max number of virtual domains: 10\nVirtual domains status: 1 in NAT mode, 0 in TP mode\n"
                "Virtual domain configuration: disable\n")
        reader=lambda body:lambda target,platform,command:(0,status if command=="get system status" else body)
        with patch.object(engine,"_ssh_read_state",
                          return_value=("fortinet","show system status",("synthetic",))), \
             patch.object(engine,"read_from_device",side_effect=reader(pem)):
            result=engine.ssh_read.__wrapped__(auth,"fortinet","system_status",None,0,16000)
        self.assertTrue(result["ok"])
        self.assertEqual(result["untrusted_device_output"],"<PRIVATE-KEY-REDACTED>")
        with patch.object(engine,"_ssh_read_state",
                          return_value=("fortinet","show system status",("synthetic",))), \
             patch.object(engine,"read_from_device",side_effect=reader("x"*2_000_001)):
            result=engine.ssh_read.__wrapped__(auth,"fortinet","system_status",None,0,16000)
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"],"SSH output exceeds the 2000000-byte safety cap")

    def test_threaded_maximum_redaction_keeps_the_loop_responsive(self):
        # Nothing is timed: the redaction runs outside the loop, the label search of both assigned
        # rules runs in bounded windows, and the loop answers while the first of them is half done.
        value="\n"*(16*1024*1024)
        middle=len(value)//sanitize_rules.LABEL_CHUNK//2
        async def run():
            loop,loop_thread,answers=asyncio.get_running_loop(),threading.get_ident(),[]
            def during(count):
                if count==middle:answers.append(answered(loop,loop_thread))
            scans=Windows(sanitize_rules.SECRET_LABEL,during)
            with patch.object(sanitize_rules,"SECRET_LABEL",scans):
                result=await asyncio.to_thread(redact,value)
            return result,scans,answers
        result,scans,answers=asyncio.run(run())
        self.assertTrue(result==value)
        print("HELPER_REDACTION_WINDOWS="+json.dumps({"bytes":len(value),"windows":len(scans.windows),
            "largest_window":max(end-start for start,end in scans.windows)}),flush=True)
        self.assertEqual(answers,[True],"the event loop must run while the text is redacted")
        # Bound the lock held by one search independently of the scanner's configuration.
        scans.check(self,len(value),256*1024,64,passes=2)


if __name__=="__main__":
    unittest.main()
