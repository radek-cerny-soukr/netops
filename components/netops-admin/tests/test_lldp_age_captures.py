"""The age of an LLDP entry comes from the very answer that port_neighbors read, in the captured layouts.

ExtremeXOS, EOS and Junos print the age of an LLDP entry; endpoint_neighbors.ReturnWatch accepts the approved
downstream switch only when every approved entry is younger than the time since the on step. The age is read by
port_neighbor_ages from the answers that port_neighbors received, keyed by the command of lldp_detail_command, the
same function that builds the command port_neighbors sends (also through the Junos _read wrapper). These tests run
port_neighbors and ReturnWatch over live captures:

- ExtremeXOS X435-8P-4S 33.7.1.6: `show lldp neighbors` and `show lldp port 3 neighbors detailed` with the HP
  OfficeConnect 1820 on port 3 (admin fixtures exos_port_poe/x435__lldp-return-summary.out, x435__lldp-hp-bridge.out),
  and the X440G2 detail captures of the same directory;
- EOS cEOS 4.36.1F: `show lldp neighbors` and the Ethernet4 section of `show lldp neighbors detail` (Helper fixtures
  real/arista_eos/ceos_4.36.1F), which has the layout of `show lldp neighbors ethernet 4 detail`;
- Junos vJunos-switch 26.2R1.7: `show lldp neighbors` and `show lldp neighbors interface ge-0/0/0`, whose age line
  ends with a space (real/juniper_junos_els/vjunosswitch_26.2R1.7).

The neighbors in the cEOS and vJunos labs announce Bridge and Router; Admin treats only a bridge as a downstream
switch, so the confirmation tests change the enabled capabilities line to Bridge and nothing else."""

from pathlib import Path

import pytest

from netops_admin import endpoint_neighbors, plugin_host
from netops_admin.errors import Rejected
from netops_core import api

exec_eos = plugin_host.family_layer("eos", "adapter.exec_eos")
exec_junos = plugin_host.family_layer("junos", "adapter.exec_junos")

exec_exos = plugin_host.xt_layer("adapter.exec_exos")

ADMIN = Path(__file__).resolve().parent / "fixtures"
REAL = Path(__file__).resolve().parents[2] / "netops-helper" / "tests" / "fixtures" / "real"


def read(path):
    return path.read_text(encoding="utf-8")


def exos_x435():
    return "3", {"show lldp neighbors": read(ADMIN / "exos_port_poe/x435__lldp-return-summary.out"),
                 exec_exos.lldp_detail_command("3"): read(ADMIN / "exos_port_poe/x435__lldp-hp-bridge.out")}


def eos_ceos(*, bridge=False):
    detail = read(REAL / "arista_eos/ceos_4.36.1F/lldp_neighbors_detail.txt")
    section = detail[detail.index("Interface Ethernet4 detected"):detail.index("Interface Ethernet5 detected")]
    if bridge:
        section = section.replace("    Enabled Capabilities: Bridge, Router\n", "    Enabled Capabilities: Bridge\n")
    return "Ethernet4", {"show lldp neighbors": read(REAL / "arista_eos/ceos_4.36.1F/lldp_neighbors.txt"),
                         exec_eos.lldp_detail_command("Ethernet4"): section}


def junos_vjunos(*, bridge=False):
    base = REAL / "juniper_junos_els/vjunosswitch_26.2R1.7"
    detail = read(base / "lldp_neighbors_interface.txt")
    if bridge:
        detail = detail.replace("        Enabled  : Bridge Router \n", "        Enabled  : Bridge \n")
    return "ge-0/0/0", {"show lldp neighbors | no-more": read(base / "lldp_neighbors.txt"),
                        "show lldp neighbors": read(base / "lldp_neighbors.txt"),
                        exec_junos.lldp_detail_command("ge-0/0/0"): detail}


PLATFORMS = {
    "exos": (exec_exos, lambda: exos_x435(), 22),
    "eos": (exec_eos, lambda: eos_ceos(bridge=True), 16),
    "junos": (exec_junos, lambda: junos_vjunos(bridge=True), 24),
}


def test_ages_of_the_unchanged_captures():
    _, x435 = exos_x435()
    assert exec_exos.port_neighbor_ages(x435, "3") == [22]
    for name, age in (("x440__lldp-detail-bridge.out", 18), ("x440__lldp-detail-ap.out", None),
                      ("x440__lldp-detail-bridge-router.out", None)):
        text = read(ADMIN / "exos_port_poe" / name)
        port = text.split("LLDP Port ", 1)[1].split()[0]
        ages = exec_exos.port_neighbor_ages({exec_exos.lldp_detail_command(port): text}, port)
        assert len(ages) == 1 and (age is None or ages == [age]), (name, ages)
    _, ceos = eos_ceos()
    assert exec_eos.port_neighbor_ages(ceos, "Ethernet4") == [16]
    _, vjunos = junos_vjunos()
    assert "Age: 24 secs \n" in vjunos[exec_junos.lldp_detail_command("ge-0/0/0")]
    assert exec_junos.port_neighbor_ages(vjunos, "ge-0/0/0") == [24]


@pytest.mark.parametrize("platform", sorted(PLATFORMS))
def test_port_neighbors_sends_the_command_whose_answer_gives_the_age(platform):
    module, answers, _ = PLATFORMS[platform]
    key, texts = answers()
    sent = []

    def query(command):
        sent.append(command)
        return texts[command]

    count, observed = module.port_neighbors(query, key)
    assert count == 1 and len(observed) == 1 and observed[0]["neighbor_class"] == "downstream_switch"
    assert module.lldp_detail_command(key) in sent


@pytest.mark.parametrize("platform", sorted(PLATFORMS))
def test_fresh_capture_confirms_and_an_older_entry_does_not(platform):
    """ReturnWatch over the capture: the entry of age N confirms when more than N seconds passed since the on step."""
    module, answers, age = PLATFORMS[platform]
    key, texts = answers()
    _, approved = module.port_neighbors(texts.__getitem__, key)
    plan = {"platform": platform, "key": key, "port_impact": {"neighbors": endpoint_neighbors.ordered(approved)}}

    def watch():
        return endpoint_neighbors.ReturnWatch(module.port_neighbors, plan, 0.0, ages=module.port_neighbor_ages)

    assert watch().returned(texts.__getitem__, True, age + 1) is True
    assert watch().returned(texts.__getitem__, True, age) is False
    assert watch().returned(texts.__getitem__, False, age + 1) is False


def test_crlf_captures_give_the_same_ages():
    for module, answers in ((exec_exos, exos_x435), (exec_eos, eos_ceos), (exec_junos, junos_vjunos)):
        key, texts = answers()
        crlf = {command: text.replace("\n", "\r\n") for command, text in texts.items()}
        assert module.port_neighbor_ages(crlf, key) == module.port_neighbor_ages(texts, key)


def test_vjunos_prints_the_neighbor_chassis_under_local_information():
    """vJunos-switch 26.2R1.7 has the only Chassis ID of an entry under Local Information; it is the neighbor chassis
    of the summary row. The neighbor section keeps precedence where it has its own Chassis ID (other layouts)."""
    key, texts = junos_vjunos(bridge=True)
    count, observed = exec_junos.port_neighbors(texts.__getitem__, key)
    assert count == 1 and [row["chassis_id"] for row in observed] == ["00:00:5e:00:53:02"]
    assert "00:00:5e:00:53:02" in texts["show lldp neighbors"]
    both = dict(texts)
    command = exec_junos.lldp_detail_command(key)
    both[command] = both[command].replace("\nNeighbor Information:\n",
                                          "\nNeighbor Information:\nChassis ID         : 00:00:5e:00:53:a1\n", 1)
    assert both[command] != texts[command]
    assert [row["chassis_id"] for row in exec_junos.port_neighbors(both.__getitem__, key)[1]] == ["00:00:5e:00:53:a1"]


class Reader:
    """The command map of one capture; records what the code under test asked for and what this reader delivered."""

    def __init__(self, texts):
        self.texts, self.sent, self.delivered = texts, [], []

    def __call__(self, command):
        self.sent.append(command)
        text = self.texts[command]  # a command without an answer is a read failure (KeyError)
        self.delivered.append(command)
        return text


def exception_chain(error):
    """Include implicit contexts even when an explicit cause hides them."""
    pending = [error]
    seen = set()
    while pending:
        current = pending.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        yield current
        pending.extend((current.__cause__, current.__context__))


def test_junos_lldp_detail_is_delivered_processed_and_each_outcome_is_told_apart():
    key, bridge = junos_vjunos(bridge=True)
    detail = exec_junos.lldp_detail_command(key)
    reason = ["port_lldp_neighbor"]

    # confirmed neighbor: the detail was asked for, delivered and its Bridge capability and chassis were used
    reader = Reader(bridge)
    count, observed = exec_junos.port_neighbors(reader, key)
    assert count == 1 and [row["chassis_id"] for row in observed] == ["00:00:5e:00:53:02"]
    assert detail in reader.sent and detail in reader.delivered

    # rejected neighbor: the detail was delivered and read, the capabilities (Bridge Router) are the reason
    router = junos_vjunos()[1]
    assert "Enabled  : Bridge Router" in router[detail] and "Enabled  : Bridge Router" not in bridge[detail]
    reader = Reader(router)
    with pytest.raises(Rejected) as refused:
        exec_junos.port_neighbors(reader, key)
    assert refused.value.reason_codes == reason and detail in reader.delivered
    assert isinstance(refused.value.__cause__, api.Rejected)
    assert not any(isinstance(error, KeyError) for error in exception_chain(refused.value))

    # missing answer: the detail was asked for and not delivered; the rejection carries the same reason code, so
    # only the delivery record proves that the read failed rather than the neighbor being refused
    missing = {command: text for command, text in bridge.items() if command != detail}
    reader = Reader(missing)
    with pytest.raises(Rejected) as unread:
        exec_junos.port_neighbors(reader, key)
    assert unread.value.reason_codes == reason
    assert detail in reader.sent and detail not in reader.delivered

    # a neighbor list without the port needs no detail at all
    reader = Reader({command: text for command, text in bridge.items() if command != detail})
    assert exec_junos.port_neighbors(reader, "ge-0/0/9") == (0, []) and detail not in reader.sent
