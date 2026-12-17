"""Public values recorded from Admin before switching the transport boundary."""

from netops_core import api, support
from netops_core.transport_access import SSHConnectionRefused


def test_ssh_setup_refusal():
    error = SSHConnectionRefused()
    assert isinstance(error, api.AccessError)
    assert error.args == ("The device refused the SSH connection during setup.",)
    assert error.accepted_lines == 0
    assert error.default_code == "ssh_connection_refused"

    refusal = error.rejection()
    assert isinstance(refusal, api.Rejected)
    assert refusal.args == ("The device refused the SSH connection during setup.",)
    assert refusal.reasons == ["The device refused the SSH connection during setup."]
    assert refusal.reason_codes == ["ssh_connection_refused"]
    assert refusal.reason_details == []


def test_observed_model_is_scoped_to_target_and_result():
    with support.firmware_result():
        support.observe_model("edge", "os-x", "Model-1")
        assert support.observed_model("edge") == "Model-1"
        assert support.observed_model("other") is None
    assert support.observed_model("edge") is None
