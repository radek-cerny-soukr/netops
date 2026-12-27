"""EOS SSH state by VRF with an out-of-band management VRF, read from cEOSLab 4.36.1F captures."""

from pathlib import Path

import pytest

from netops_admin import plugin_host
from netops_admin.errors import Rejected

eos = plugin_host.family_layer("eos", "plan.eos")
exec_eos = plugin_host.family_layer("eos", "adapter.exec_eos")

FIXTURES = Path(__file__).parent / "fixtures" / "eos_eos_mlag_admin"
BASELINE = Path(__file__).parent / "fixtures" / "eos_4_36_1F" / "show-running-config__baseline.txt"


def capture(name):
    return (FIXTURES / name).read_text(encoding="utf-8")


class Reader:
    def __init__(self, answers):
        self.answers = dict(answers)
        self.queries = []

    def query(self, command):
        return self.query_status(command)[1]

    def query_status(self, command):
        self.queries.append(command)
        answer = self.answers[command]
        if isinstance(answer, Exception):
            raise answer
        return answer if isinstance(answer, tuple) else (0, answer)


class Target:
    address = "192.0.2.66"  # a translated (DNAT) address that is not on the switch
    check_address = None


def oob_snapshot():
    text = BASELINE.read_text(encoding="utf-8")
    text = text.replace("interface Management0\n", "interface Management0\n   vrf MGMT\n", 1)
    text = text.replace("ip route 0.0.0.0/0 203.0.113.1\n", "ip route vrf MGMT 0.0.0.0/0 203.0.113.1\n", 1)
    text = text.replace("interface Management0\n", "vrf instance MGMT\n!\ninterface Management0\n", 1)
    return eos.load(text, None)


def oob_reader(default="disabled"):
    main = capture("oob-show-management-ssh.txt").replace("Default VRF: disabled", "Default VRF: " + default)
    return Reader({exec_eos.QUERY_SSH_STATUS: main,
                   exec_eos.QUERY_SSH_STATUS + " vrf MGMT": capture("oob-show-management-ssh-vrf-MGMT.txt")})


def test_snapshot_names_the_management_vrf():
    assert exec_eos.snapshot_vrfs(oob_snapshot()) == {"MGMT"}
    assert exec_eos.snapshot_vrfs(eos.load(BASELINE.read_text(encoding="utf-8"), None)) == set()


@pytest.mark.parametrize("default, enabled", [("disabled", {"MGMT"}), ("enabled", {"default", "MGMT"})])
def test_ssh_state_of_a_vrf_missing_from_the_first_answer_is_read_by_its_own_command(default, enabled):
    reader = oob_reader(default)
    assert exec_eos._ssh_vrfs(reader, vrfs={"MGMT"}) == enabled
    assert reader.queries == ["show management ssh", "show management ssh vrf MGMT"]


def test_a_vrf_listed_in_the_first_answer_is_not_read_again():
    reader = Reader({exec_eos.QUERY_SSH_STATUS: capture("oob-show-management-ssh.txt").replace(
        "SSH connection limit", "SSHD status for VRF MGMT: enabled\nSSH connection limit", 1)})
    assert exec_eos._ssh_vrfs(reader, vrfs={"MGMT"}) == {"MGMT"}
    assert reader.queries == ["show management ssh"]


@pytest.mark.parametrize("answer", [
    capture("oob-show-management-ssh-vrf-MGMT.txt").replace("VRF MGMT", "VRF OTHER"),
    capture("oob-show-management-ssh-vrf-MGMT.txt").replace("SSHD status for VRF MGMT: enabled\n", ""),
    (0, "% VRF MGMT not found under SSH management at line 1\n"),
    (1, "% VRF OTHER not found under SSH management at line 1\n"),
    (1, capture("oob-show-management-ssh-vrf-MGMT.txt")),
    OSError("session closed"),
])
def test_an_unreadable_vrf_state_refuses(answer):
    reader = oob_reader()
    reader.answers[exec_eos.QUERY_SSH_STATUS + " vrf MGMT"] = answer
    with pytest.raises(Rejected) as caught:
        exec_eos._ssh_vrfs(reader, vrfs={"MGMT"})
    assert caught.value.reason_codes == ["port_usage_unreadable"]


def test_a_vrf_without_its_own_ssh_block_has_no_ssh():
    # measured: a VRF that management ssh does not name answers with exit status 1
    reader = oob_reader()
    reader.answers[exec_eos.QUERY_SSH_STATUS + " vrf TENANT"] = (1, capture("oob-show-management-ssh-vrf-TENANT.txt"))
    assert exec_eos._ssh_vrfs(reader, vrfs={"MGMT", "TENANT"}) == {"MGMT"}


def test_svi_in_the_default_vrf_is_not_the_management_path_of_an_oob_switch():
    # the SVI is in the default VRF, where SSH is shut down; Management0 and SSH are in the VRF MGMT
    assert exec_eos._management_svi(oob_reader(), Target(), oob_snapshot(), "10") is False


def test_without_the_vrf_answer_the_management_path_stays_unrecognised():
    reader = Reader({exec_eos.QUERY_SSH_STATUS: capture("oob-show-management-ssh.txt")})
    with pytest.raises(Rejected) as caught:
        exec_eos._management_svi(reader, Target(), oob_snapshot(), "10")
    assert caught.value.reason_codes == ["port_usage_unreadable"]
