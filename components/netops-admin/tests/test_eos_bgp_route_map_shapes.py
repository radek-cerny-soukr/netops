"""EOS bgp-neighbor readback of the route-map fields in the measured shapes of cEOS 4.36.1F.

`show ip bgp neighbors <peer> | json` lists a route map only for the side that has one: a neighbor with only an
inbound map has no `routeMapOutbound` keys, and a map that is named but not defined is listed with
`routeMapInboundDefined: false` (fixtures/eos_eos_dynamic_routing/bgp-neighbor-undefined-inbound-map.json). The
readback takes a missing side as "no map" and refuses a named map that is not defined (unreadable), so a neighbor that
points to a missing map is never confirmed."""
import json

import pytest

from netops_core.plugins.ar.plan import eos_bgp
from test_eos_eos_dynamic_routing import MeasuredBgpEos, raw

UNDEFINED = "bgp-neighbor-undefined-inbound-map.json"


def test_the_measured_row_lists_only_the_inbound_side():
    row, = json.loads(raw(UNDEFINED))["vrfs"]["default"]["peerList"]
    assert row["routeMapInboundDefined"] is False
    assert not {"routeMapOutbound", "routeMapOutboundDefined"} & set(row)


def test_a_named_map_that_is_not_defined_is_never_read_as_the_neighbor_state():
    with pytest.raises(ValueError):
        eos_bgp.observe(json.loads(raw(UNDEFINED)), MeasuredBgpEos.KEY)


def test_a_defined_inbound_map_without_an_outbound_side_reads_only_the_inbound_map():
    # derived from the measured row: the same single-sided shape with the map defined (as in duo-bgp-neighbor.json)
    data = json.loads(raw(UNDEFINED))
    row, = data["vrfs"]["default"]["peerList"]
    row["routeMapInboundDefined"] = True
    assert eos_bgp.observe(data, MeasuredBgpEos.KEY) == {"remote-as": "65127", "route-map-in": "NETOPS-BGP-UNDEFINED"}
