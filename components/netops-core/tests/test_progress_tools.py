from netops_core import progress_tools


def test_progress_kinds_name_exactly_the_tools_the_gateway_and_the_worker_stream():
    assert progress_tools.TRIAGE_PROGRESS == {"triage_health", "triage_routing", "triage_vpn", "triage_slb"}
    assert progress_tools.TARGET_PROGRESS == {"network_overview", "history_capture", "topology"}
    assert not progress_tools.TRIAGE_PROGRESS & progress_tools.TARGET_PROGRESS
    assert progress_tools.PROGRESS_TOOLS == {"triage_health", "triage_routing", "triage_vpn", "triage_slb",
                                             "network_overview", "history_capture", "topology"}
    assert isinstance(progress_tools.PROGRESS_TOOLS, frozenset)
