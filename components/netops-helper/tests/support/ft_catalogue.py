"""Compare native query definitions with the recorded Helper catalogues."""
from dataclasses import fields
import json
from pathlib import Path

from netops_core.read.query import Query, SequenceQuery, slot_contract


def check_catalogue(profile, queries):
    fixture = Path(__file__).parents[1] / "fixtures/real" / profile / "catalogue.json"
    expected = json.loads(fixture.read_text())
    assert list(queries) == list(expected)
    for name, query in queries.items():
        record = expected[name]
        assert type(query) is {"Query": Query, "SequenceQuery": SequenceQuery}[record["kind"]]
        values = {field.name: getattr(query, field.name) for field in fields(query)}
        values["slots"] = [[k, v.inventory, v.kind, v.lookup_only] for k, v in query.slots.items()]
        assert json.loads(json.dumps(values, default=sorted)) == record["values"], name
        assert slot_contract(query) == record["contract"], name
