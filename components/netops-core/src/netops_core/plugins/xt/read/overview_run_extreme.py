"""The Extreme part of the overview run: the read of Fabric Engine and the optical ports of Switch Engine (EXOS).

The role keeps the budget, the shared order and the refusals; what a function needs of the role is a parameter."""

from dataclasses import replace

# The platforms whose read answers with parsed rows, not with a text.
STRUCTURED_PLATFORMS = frozenset({"fabric_engine"})


def read_fabric_engine(auth, spec, tried, *, identity, read_state, capture, transport_result):
    """(state, reason, reachability, rc, document) of one read; `tried` is marked before the device is asked."""
    _, command, _ = read_state(auth, auth.ssh_platform, spec.query, dict(spec.parameters))
    tried[0] = True
    _, rc, rows, _, capture_data, failure = capture(auth, spec.query, command, dict(spec.parameters))
    state = capture_data["status"]
    status_map = {"unsupported": "source_limit", "incomplete": "source_limit" if not rows else None,
                  "unparsed": "unparsed", "permission_denied": "permission_denied",
                  "truncated": "truncated", "timeout": "timeout"}
    reason = status_map.get(state)
    if state == "transport_error":
        reason, reachability = transport_result(failure.get("error_code"))
    else:
        reachability = "reachable"
    if identity and capture_data["identity"] is not None and state == "incomplete":
        reason = None  # Known model and version can support further reads while build evidence is partial.
    document = {"identity": capture_data["identity"], "firmware_support": capture_data.get("firmware_support"),
                "records": rows, "coverage": capture_data["coverage"]}
    return state, reason, reachability, rc, document


def optical_read(scope, spec, answers, ports, *, normalization):
    """The read with its next optical port, and the iterator of the ports for the following reads."""
    if scope.platform != "exos" or spec.query != "interface_transceiver":
        return spec, ports
    if ports is None:
        from .overview import overview_exos

        ports = iter(overview_exos.optical_ports_after_identity(scope, answers, normalization=normalization))
    # Each authorized slot still costs one command. The catalogue validates each selected
    # interface against the same enrollment again before the engine sends it.
    return replace(spec, parameters={"interface": next(ports)}), ports
