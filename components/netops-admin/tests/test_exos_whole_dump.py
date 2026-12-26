"""Switch Engine: an incomplete dump of show configuration passes in no phase of a change; a model whose end of the dump is
not known is changed like the others, with a warning in the preview."""
from types import SimpleNamespace

import pytest

from fake_exos import FakeExos
from netops_admin import execute
from netops_admin.errors import Rejected
from test_execute_exos import clean
from test_junos_ssh_connections import wire

UNREADABLE = ["device_answer_unreadable"]
# The object under test stays visible: only the check of the end of the dump can see these faults.
FAULTS = {
    "cut": lambda text: text[:text.rindex("#\n# Module vpex configuration.")],
    "paged": lambda text: text.replace("# Module upm configuration.\n", "--More--\n# Module upm configuration.\n"),
    "refused": lambda text: text.replace("# Module upm configuration.\n#\n",
                                         "# Module upm configuration.\n#\nError: internal failure\n"),
    "half-line": lambda text: text[:-1],
}
STACK = "X440G2-12p-10G4 (Stack)"
UNKNOWN = "X465-24W"


class Lab:
    def __init__(self, tmp_path, monkeypatch):
        self.device = FakeExos()
        self.runtime, self.name, self.item, self.transport = wire(tmp_path, monkeypatch, "exos", self.device)
        self.whole, self.before = self.device.configuration, self.device.snapshot()
        self.reads = 0

    def damage(self, first, last=None, fault="cut"):
        """Damage the dumps number first to last (all later ones without last), counted from now on."""
        self.reads = 0

        def answer():
            self.reads += 1
            text = self.whole()
            if self.reads < first or last is not None and self.reads > last:
                return text
            damaged = FAULTS[fault](text)
            assert damaged != text
            return damaged

        self.device.configuration = answer

    def apply(self):
        plan = execute.preview(self.runtime, self.name, self.item)
        return lambda: execute.apply(self.runtime, self.name, self.item, expected_plan_sha256=plan["plan_sha256"])


@pytest.fixture
def lab(tmp_path, monkeypatch):
    return Lab(tmp_path, monkeypatch)


def refused_preview(lab):
    answer = execute.preview(lab.runtime, lab.name, lab.item)
    assert (answer["result"], answer.get("reason_codes")) == ("rejected", UNREADABLE)
    assert "plan_sha256" not in answer
    return answer["reasons"]


def names(record):
    return [step["step"] for step in record["steps"]]


@pytest.mark.parametrize("fault", FAULTS)
def test_the_preview_is_refused(lab, fault):
    lab.damage(1, fault=fault)
    assert refused_preview(lab) and lab.device.applied_blocks == []


@pytest.mark.parametrize("fault", FAULTS)
def test_the_change_is_refused_before_any_write(lab, fault):
    apply = lab.apply()
    lab.damage(1, fault=fault)
    with pytest.raises(Rejected) as caught:
        apply()
    assert caught.value.reason_codes == UNREADABLE and lab.device.applied_blocks == []
    assert lab.runtime.store.blocked(lab.name) is None


@pytest.mark.parametrize("fault", FAULTS)
def test_an_unreadable_postcheck_returns_the_change(lab, fault):
    apply = lab.apply()
    lab.damage(2, 2, fault=fault)
    record = apply()
    assert (record["result"], record["reason"]) == ("reverted", "snapshot incomplete"), names(record)
    assert names(record).index("postcheck_failed") < names(record).index("revert_now_done")
    assert lab.device.snapshot() == lab.before and clean(lab.device)


def test_dumps_that_stay_unreadable_leave_the_return_to_the_timer(lab):
    apply = lab.apply()
    lab.damage(2)
    record = apply()
    assert record["result"] == "unknown" and "revert_unverified" in names(record)
    # the inverse was sent, the state before is back; only its proof is missing
    assert lab.device.vlans.get("guest") is None


def test_an_unreadable_dump_without_the_safeguard_is_never_confirmed(lab):
    apply = lab.apply()
    lab.damage(4, 4)
    record = apply()
    assert lab.reads == 4 and names(record)[-1] == "removal_check_failed"
    assert record["result"] == "unknown" and lab.runtime.store.blocked(lab.name) is not None


@pytest.mark.parametrize("model", ["X440G2-12p-10G4", UNKNOWN])
@pytest.mark.parametrize("fault", FAULTS)
def test_one_unreadable_dump_after_the_save_is_read_again(lab, fault, model):
    lab.device.dump_model = model
    apply = lab.apply()
    lab.damage(5, 5, fault=fault)
    record = apply()
    assert lab.reads == 6 and names(record)[-1] == "configuration_saved"
    assert (record["result"], record["reason"]) == ("confirmed", None)
    assert lab.device.saves == 1 and lab.runtime.store.blocked(lab.name) is None


@pytest.mark.parametrize("model", ["X440G2-12p-10G4", UNKNOWN])
def test_two_unreadable_dumps_after_the_save_are_not_confirmed(lab, model):
    lab.device.dump_model = model
    apply = lab.apply()
    lab.damage(5)
    record = apply()
    assert lab.reads == 6 and names(record)[-1] == "saved_check_failed"
    assert (record["result"], record["reason"]) == ("unknown", "saved configuration unverified")
    assert lab.runtime.store.blocked(lab.name) is not None


def test_a_connection_lost_after_a_cut_dump_does_not_confirm(lab):
    apply = lab.apply()
    lab.damage(5)
    damaged = lab.device.configuration

    def answer():
        text = damaged()
        if lab.reads == 6:
            lab.transport.failure = b"Connection closed by remote host\n"
            raise RuntimeError("the connection ended inside the dump")
        return text

    lab.device.configuration = answer
    record = apply()
    assert lab.reads == 6 and record["result"] == "unknown"


class Killed(BaseException):
    pass


def interrupted(lab):
    """Kill the Admin right after the change was sent; the safeguard is armed and the new VLAN exists."""
    apply = lab.apply()

    def kill(fake, block):
        if len(fake.applied_blocks) == 2:
            fake.on_apply = None
            for number, line in enumerate(block, 1):
                fake.apply([line], SimpleNamespace(anchor=b"sw-lab."))
            raise Killed()

    lab.device.on_apply = kill
    with pytest.raises(Killed):
        apply()
    assert "guest" in lab.device.vlans


@pytest.mark.parametrize("last, result", [(1, "reverted"), (None, "unknown")], ids=["once", "always"])
def test_recover_does_not_take_an_unreadable_dump_for_the_state_before(lab, last, result):
    interrupted(lab)
    lab.damage(1, last)
    [record] = execute.recover(lab.runtime, lab.name)
    assert "revert_unverified" in names(record) and record["result"] == result
    assert lab.device.snapshot() == lab.before or result == "unknown"


def reads(lab):
    shown = [command for _login, command in lab.transport.commands]
    lab.transport.commands.clear()
    return shown.count("show configuration"), shown.count("show version")


def test_a_stack_reads_its_version_and_model_with_every_dump(lab):
    lab.device.dump_model = STACK
    apply = lab.apply()
    assert reads(lab) == (1, 2)
    assert apply()["result"] == "confirmed"
    assert reads(lab) == (5, 6)


@pytest.mark.parametrize("system_type", [STACK, "X435-8P-4S"])
def test_a_stack_and_the_x435_are_checked_by_their_model(lab, system_type):
    lab.device.dump_model = system_type
    last = "upm" if system_type.startswith("X435") else "vpex"
    apply = lab.apply()
    whole, taken = lab.device.configuration, []

    def second_is_cut():
        taken.append(True)
        text = whole()
        return text[:text.rindex("#\n# Module %s configuration." % last)] if len(taken) == 2 else text

    lab.device.configuration = second_is_cut
    record = apply()
    assert (record["result"], record["reason"]) == ("reverted", "snapshot incomplete")
    assert lab.device.snapshot() == lab.before


@pytest.mark.parametrize("model", [UNKNOWN, UNKNOWN + " (Stack)", "BD-X8", "5420F-48P-4XE-SwitchEngine"])
def test_a_model_without_a_known_end_passes_the_whole_change(lab, model):
    lab.device.dump_model = model
    preview = execute.preview(lab.runtime, lab.name, lab.item)
    [warning] = preview["warnings"]
    assert preview["result"] == "ready" and model.split()[0] in warning and "not verified" in warning
    record = execute.apply(lab.runtime, lab.name, lab.item, expected_plan_sha256=preview["plan_sha256"])
    assert (record["result"], record["reason"]) == ("confirmed", None), names(record)
    assert "guest" in lab.device.vlans and clean(lab.device)
    undone = execute.undo(lab.runtime, record["change_id"], "return the test VLAN")
    assert (undone["result"], undone["reason"]) == ("confirmed", None), names(undone)
    assert lab.device.snapshot() == lab.before and clean(lab.device)


def test_a_known_model_has_no_warning(lab):
    preview = execute.preview(lab.runtime, lab.name, lab.item)
    assert preview["result"] == "ready" and "warnings" not in preview


def test_an_unknown_model_reads_its_version_and_model_once(lab):
    lab.device.dump_model = UNKNOWN
    apply = lab.apply()
    assert reads(lab) == (1, 1)
    assert apply()["result"] == "confirmed"
    assert reads(lab) == (5, 1)


@pytest.mark.parametrize("fault", [fault for fault in FAULTS if fault != "cut"])
def test_an_unknown_model_keeps_the_checks_that_need_no_model(lab, fault):
    lab.device.dump_model = UNKNOWN
    apply, whole = lab.apply(), lab.device.configuration
    lab.damage(1, fault=fault)
    assert refused_preview(lab)
    with pytest.raises(Rejected) as caught:
        apply()
    assert caught.value.reason_codes == UNREADABLE and lab.device.applied_blocks == []
    lab.device.configuration = whole


@pytest.mark.parametrize("fault", FAULTS)
def test_an_unknown_model_cut_between_two_reads_returns_the_change(lab, fault):
    lab.device.dump_model = UNKNOWN
    apply = lab.apply()
    lab.damage(2, 2, fault=fault)
    record = apply()
    assert (record["result"], record["reason"]) == ("reverted", "snapshot incomplete"), names(record)
    assert lab.device.snapshot() == lab.before and clean(lab.device)


def test_an_unknown_model_cut_without_the_safeguard_is_not_confirmed(lab):
    lab.device.dump_model = UNKNOWN
    apply = lab.apply()
    lab.damage(4, 4)
    record = apply()
    assert record["result"] == "unknown" and names(record)[-1] == "removal_check_failed"


def cut_inside(text):
    """A cut between two modules that loses commands; the module check of an unknown model cannot see it in a first read."""
    return text[:text.index("#\n# Module telnetd configuration.")]


def test_an_unknown_model_cut_in_the_first_read_of_the_apply_is_refused(lab, monkeypatch):
    monkeypatch.setitem(FAULTS, "inside", cut_inside)
    lab.device.dump_model = UNKNOWN
    apply = lab.apply()
    lab.damage(1, 1, fault="inside")
    with pytest.raises(Rejected):
        apply()
    assert lab.device.applied_blocks == [] and lab.runtime.store.blocked(lab.name) is None


def test_recover_of_an_unknown_model(lab):
    lab.device.dump_model = UNKNOWN
    interrupted(lab)
    [record] = execute.recover(lab.runtime, lab.name)
    assert record["result"] == "reverted" and "revert_now_done" in names(record), names(record)
    assert lab.device.snapshot() == lab.before and clean(lab.device)


def test_recover_does_not_take_a_cut_dump_of_an_unknown_model_for_the_state_before(lab, monkeypatch):
    monkeypatch.setitem(FAULTS, "inside", cut_inside)
    lab.device.dump_model = UNKNOWN
    interrupted(lab)
    lab.damage(1, fault="inside")
    [record] = execute.recover(lab.runtime, lab.name)
    assert "revert_unverified" in names(record) and lab.runtime.store.blocked(lab.name) is not None
    assert record["differences"], record


@pytest.mark.parametrize("model", ["", "X465-24W\nSystem Type:      X450G2-24t-10G4"], ids=["none", "two"])
def test_a_switch_that_names_no_single_model_is_refused(lab, model):
    lab.device.dump_model = model
    assert "do not name one release and one model" in refused_preview(lab)[0]


def test_the_answers_of_one_operation_do_not_serve_the_next(lab):
    lab.apply()
    lab.device.dump_model = UNKNOWN
    assert UNKNOWN in execute.preview(lab.runtime, lab.name, lab.item)["warnings"][0]


def test_recover_on_an_unknown_model_keeps_a_foreign_change_when_the_end_matches(lab):
    lab.device.dump_model = UNKNOWN
    interrupted(lab)
    lab.device.vlans["DATA"]["description"] = "other"
    started = lab.device.uptime
    [record] = execute.recover(lab.runtime, lab.name)
    assert (record["result"], record["reason"]) == ("reverted", "foreign change")
    assert lab.runtime.store.blocked(lab.name) is not None
    assert "guest" not in lab.device.vlans and lab.device.vlans["DATA"]["description"] == "other"
    assert lab.device.uptime - started < 30 and clean(lab.device)
