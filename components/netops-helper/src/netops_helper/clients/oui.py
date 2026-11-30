"""Offline vendor lookup from the packaged IEEE MA-L listing."""

import csv
from functools import lru_cache
import gzip
from importlib.resources import files
import io
import json


@lru_cache(maxsize=1)
def assignments():
    data = files("netops_helper").joinpath("data")
    listing, = (item for item in data.iterdir() if item.name.startswith("oui-ma-l-") and item.name.endswith(".csv.gz"))
    provenance = json.loads(data.joinpath(listing.name.removesuffix(".csv.gz") + ".provenance.json").read_text())
    with listing.open("rb") as compressed, gzip.GzipFile(fileobj=compressed) as plain:
        with io.TextIOWrapper(plain, encoding="utf-8", newline="") as text:
            return {row["assignment"]: row["organization"] for row in csv.DictReader(text)}, provenance


def vendor(mac):
    flags = int(mac[:2], 16)
    if flags & 2:
        return {"locally_administered": True, "vendor_source": None}
    if flags & 1:  # Group addresses do not identify a manufacturer.
        return {"locally_administered": False, "vendor_source": None}
    names, provenance = assignments()
    name = names.get(mac[:8].replace(":", "").upper())
    return {"locally_administered": False,
            "vendor_source": {"registry": provenance["registry"], "retrieved_at": provenance["retrieved_at"]},
            **({"vendor": name} if name else {})}
