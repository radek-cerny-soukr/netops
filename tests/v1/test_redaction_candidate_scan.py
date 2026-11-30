import asyncio
import json
import threading
import unittest
from unittest.mock import patch

from netops import redaction as module

from loop_handoff import Windows, answered

def scan(text):
    operation=getattr(module,"has_candidate",module.CANDIDATE.search)
    return bool(operation(text))

class CandidateScanContract(unittest.IsolatedAsyncioTestCase):
    def test_secret_labels_crossing_window_edges(self):
        needles=("authorization","password","passphrase","secret","token","access_token","refresh_token",
                 "auth_context","private_key","snmp_community","credentials","proxy_authorization",
                 "cookie","set_cookie","x_api_key","api_key","mcp_session_id","url_query",
                 "passwd","community","-----BEGIN ","\\","API-KEY","toKen","ſecret")
        for needle in needles:
            for edge in (16384,32768,262144):
                for offset in (edge-1,edge-len(needle)+1,edge):
                    with self.subTest(needle=needle,offset=offset):
                        self.assertTrue(scan("z"*offset+needle+"z"*64))
        self.assertFalse(scan(""))
        self.assertFalse(scan("z"*524288))
    async def test_one_long_scan_keeps_the_event_loop_responsive(self):
        # Nothing is timed: a scan that held the interpreter lock for the whole text would stall the
        # status deadline. The scan runs in bounded windows and the loop answers halfway through.
        text="z"*(64*1024*1024)
        loop,loop_thread,answers=asyncio.get_running_loop(),threading.get_ident(),[]
        middle=len(text)//16384//2
        def during(count):
            if count==middle:answers.append(answered(loop,loop_thread))
        scans=Windows(module.CANDIDATE,during)
        with patch.object(module,"CANDIDATE",scans):
            found=await asyncio.to_thread(scan,text)
        self.assertFalse(found)
        print("CANDIDATE_SCAN_WINDOWS="+json.dumps({"chars":len(text),"windows":len(scans.windows),
            "largest_window":max(end-start for start,end in scans.windows),"release_go":False}),flush=True)
        self.assertEqual(answers,[True],"the event loop must run while the text is scanned")
        scans.check(self,len(text),16384,64)
