"""Stored plans must match the running Admin even when their snapshot format still matches."""
import json
from pathlib import Path

import pytest

from netops_admin import plugin_host
import netops_admin
from conftest import request_bytes
from netops_admin import engine
from netops_core.plugins.ft.disclosure import fortios_redact
from netops_admin.errors import Rejected
from netops_admin.request import parse_request

# Synthetic probes are split so secret scanners do not flag them.
_DISCORD_WEBHOOK_BASE = "".join(('discord.com', '/api/webhooks/'))

FIXTURE = Path(__file__).parent / "fixtures" / "fortios_plan_1_0_18"
KEY = b"k" * 32
HEADER = "#config-version=FGT60F-7.6.8-FW-build3744-260929:opmode=1:vdom=0:user=netops-test-rw\n"
HOOK_TOKEN = "Pr0bAdmX7qLm2Wv9Nc4Tz8Hd"
ROUTING_KEY = "e93facc04764012d7bfb002500d5d1a6"
ACTIVATION_CODE = "PRB7Q2LM9XC4VN8B"
BEFORE = ("config firewall address\n"
          "    edit \"existing-host\"\n"
          "        set subnet 192.0.2.20 255.255.255.255\n"
          "    next\n"
          "end\n"
          "config system automation-action\n"
          "    edit \"discord-ops\"\n"
          "        set action-type webhook\n"
          "        set protocol https\n"
          f"        set uri \"https://{_DISCORD_WEBHOOK_BASE}1187364520918273645/%s\"\n"
          "    next\n"
          "    edit \"pagerduty\"\n"
          "        set action-type webhook\n"
          "        set protocol https\n"
          "        set uri \"events.example.net/v2/enqueue\"\n"
          "        set http-body \"{\\\"routing_key\\\": \\\"%s\\\", \\\"event_action\\\": \\\"trigger\\\"}\"\n"
          "    next\n"
          "end\n"
          "config user fortitoken\n"
          "    edit \"FTKMOB1234567890\"\n"
          "        set activation-code \"%s\"\n"
          "    next\n"
          "end\n") % (HOOK_TOKEN, ROUTING_KEY, ACTIVATION_CODE)
# the change of the plan: an address object (request_bytes: firewall address create new-host)
REQUEST = {}
# The same values on a multi-VDOM device, in the form of a scoped backup (fortios_write_scope.project): the webhook
# inside config global, the address and the activation code inside config vdom / edit root.
VDOM = "root"
VDOM_HEADER = "#config-version=FGT60F-7.6.8-FW-build3744-260929:opmode=1:vdom=1:user=netops-test-rw\n"
VDOM_BEFORE = ("config global\n"
               "config system global\n"
               "    set vdom-mode multi-vdom\n"
               "end\n"
               "config system automation-action\n"
               "    edit \"discord-ops\"\n"
               "        set action-type webhook\n"
               "        set protocol https\n"
               f"        set uri \"https://{_DISCORD_WEBHOOK_BASE}1187364520918273645/%s\"\n"
               "    next\n"
               "end\n"
               "end\n"
               "config vdom\n"
               "edit root\n"
               "config firewall address\n"
               "    edit \"existing-host\"\n"
               "        set subnet 192.0.2.20 255.255.255.255\n"
               "    next\n"
               "end\n"
               "config user fortitoken\n"
               "    edit \"FTKMOB1234567890\"\n"
               "        set activation-code \"%s\"\n"
               "    next\n"
               "end\n"
               "next\n"
               "end\n") % (HOOK_TOKEN, ACTIVATION_CODE)
# The object of the plan holds a webhook URL with its token in its comment; the plan replaces the comment, so its
# undo restores that URL.
COMMENT_TOKEN = "Pr0bAdmC0mm3ntT0k9Xq2Lw7"
COMMENT_URL = f"https://{_DISCORD_WEBHOOK_BASE}1187364520918273646/" + COMMENT_TOKEN
COMMENT_BEFORE = BEFORE.replace("        set subnet 192.0.2.20 255.255.255.255\n",
                                "        set subnet 192.0.2.20 255.255.255.255\n"
                                "        set comment \"%s\"\n" % COMMENT_URL, 1)
COMMENT_REQUEST = {"op": "update", "key": "existing-host", "changes": {"comment": "moved to the ops channel"},
                   "reason": "the webhook moved", "user_request": "replace the comment of existing-host"}

# The journal records of Admin 1.0.18 in record-crash.json and record-unknown.json (make_fixture.py; read by
# test_admin_plan_output_1_0_18.py): an update of the subnet of the address spare-host of FakeFortiOS whose comment holds
# a Discord webhook URL with its token, a PagerDuty JSON body with its routing_key and a FortiToken activation code,
# all of which Admin 1.0.18 published.
RECORD_TOKEN = "Pr0bAdmRec0rdT0k9Xq2Lw7Z"
RECORD_ROUTING_KEY = "4c7d1e0f9a8b7c6d5e4f3a2b1c0d9e8f"
RECORD_CODE = "PRB5RECQ2LM9XC4V"
RECORD_COMMENT = (f'ops https://{_DISCORD_WEBHOOK_BASE}1187364520918273649/%s {{"routing_key": "%s"}} '
                  'activation-code %s') % (RECORD_TOKEN, RECORD_ROUTING_KEY, RECORD_CODE)
RECORD_KEY = "spare-host"
RECORD_REQUEST = {"op": "update", "key": RECORD_KEY, "changes": {"subnet": "192.0.2.41/32"},
                  "reason": "the spare host moved", "user_request": "move spare-host to 192.0.2.41",
                  "request_id": "req-record-1018-0001"}


def plan_1018(name="plan.json"):
    return json.loads((FIXTURE / name).read_text())


def public(text):
    """A live read of the current Admin: the public text with the secret digest of the key."""
    return fortios_redact.public_text(text, KEY, configuration=plugin_host.host().configuration).encode("utf-8")


def test_preview_and_verification_use_the_running_admin_version(monkeypatch):
    monkeypatch.setattr(netops_admin, "__version__", "1.0.99")
    before = public(HEADER + BEFORE)
    plan = engine.build_plan("fortios", before, parse_request(request_bytes(**REQUEST)), device="lab")
    assert plan["admin_version"] == netops_admin.__version__
    assert engine.verify(plan, before, "before")["result"] == "match"


@pytest.mark.parametrize("version", ["1.0.%d" % minor for minor in range(13, 23)])
def test_only_a_current_preview_is_valid_with_the_same_format(version):
    before = public(HEADER + BEFORE)
    current = engine.build_plan("fortios", before, parse_request(request_bytes(**REQUEST)), device="lab")
    assert engine.verify(current, before, "before")["result"] == "match"
    previous = dict(current, admin_version=version)
    previous["plan_sha256"] = engine.plan_digest(previous)
    with pytest.raises(Rejected, match="new preview"):
        engine.verify(previous, before, "before")


@pytest.mark.parametrize("name", ["plan.json", "plan-vdom.json", "plan-comment.json"])
def test_stored_plans_are_refused_without_publishing_old_values(name):
    plan = plan_1018(name)
    assert plan["snapshot_input"] == fortios_redact.SNAPSHOT_INPUT
    with pytest.raises(Rejected, match="new preview") as caught:
        engine._read_plan(plan)
    assert all(value not in str(caught.value) for value in (HOOK_TOKEN, ROUTING_KEY, ACTIVATION_CODE, COMMENT_TOKEN))
