"""Select opaque vPC consistency values without changing the comparison."""


def vpc_compare(result, *, project):
    return project(result, _mask_peers)


def _mask_peers(projected, mask_value):
    peers = projected.get("peers")
    if isinstance(peers, list):
        projected["peers"] = [consistency(peer, mask_value) for peer in peers]


def consistency(peer, mask_value):
    consistency = peer.get("consistency") if isinstance(peer, dict) else None
    parameters = consistency.get("parameters") if isinstance(consistency, dict) else None
    if not isinstance(parameters, dict):
        return peer
    rows = {name: {key: mask_value(value) if key in ("local", "peer") else value for key, value in row.items()}
            if isinstance(row, dict) else mask_value(row) for name, row in parameters.items()}
    return {**peer, "consistency": {**consistency, "parameters": rows}}
