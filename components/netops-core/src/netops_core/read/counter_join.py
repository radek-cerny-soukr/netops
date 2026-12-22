"""Join of cumulative port counters read from several table rows of one device read (vendor-neutral).

One port can appear in several rows: two tables with different columns (receive and transmit errors, errors and
discards), sections of one table, or a repeated row. Rows that state different counters complement each other.
Within one output, a counter that two rows of the same port state with different values, including an unknown value (a dash) against
a number, is a conflict: neither value is evidence. The joined value becomes None, so it gives no delta and no
trend, the read is incomplete and a warning names the port and the counter. A row states only the counters of its
own table; a table without such a column says nothing about that counter.
"""

from __future__ import annotations

CONFLICT = "conflicting_counter_values"
CONFLICTS_KEY = "_counter_conflicts"


def conflict_warning(port: str, counter: str) -> str:
    """The warning of one conflict: the port and the counter whose rows disagree."""
    return f"{CONFLICT}: port {port} counter {counter}"


class Join:
    """Rows joined by port. ``rows`` keeps the first-seen order, ``conflicts`` holds (port, counter) pairs."""

    def __init__(self) -> None:
        self.rows: dict[str, dict] = {}
        self.conflicts: list[tuple[str, str]] = []
        self._stated: dict[str, dict[str, tuple[int, int | None]]] = {}

    def add(self, row: dict, stated, *, source: int = 0) -> dict:
        """Fold one row into the joined row of its port.

        ``stated`` holds the (counter, value) pairs the table of this row contains, None for an unknown value.
        A later source may report an increase. Keep the latest sample unless a conflict invalidated it.
        Other non-None values of the row complement the joined row as before.
        """
        port = row["port"]
        stated = list(stated)
        joined = self.rows.get(port)
        if joined is None:
            joined = self.rows[port] = dict(row)
        else:
            counters = {counter for counter, _ in stated}
            for key, value in row.items():
                if value is not None and key not in counters:
                    if key == CONFLICTS_KEY:
                        value = [*joined.get(key, ()), *value]
                    joined[key] = value
        seen = self._stated.setdefault(port, {})
        for counter, value in stated:
            if (port, counter) in self.conflicts:
                joined[counter] = None
                continue
            if counter in seen:
                previous_source, previous = seen[counter]
                increase = (source > previous_source and previous is not None
                            and value is not None and value > previous)
                if previous != value and not increase:
                    self.conflicts.append((port, counter))
                    joined[counter] = None
                    continue
            seen[counter] = (source, value)
            joined[counter] = value
        return joined


def merge(results: list[dict], counters) -> dict:
    """Join the read results of one request; preserve failed/partial sources, never turn a partial join into healthy data.

    A source states a counter when at least one of its rows has a value for it; its rows with None there are
    unknown values of that counter. Conflicting counters make the joined read incomplete.
    """
    result = dict(results[0])
    join = Join()
    for index, item in enumerate(results):
        stated = [counter for counter in counters if any(row.get(counter) is not None for row in item["records"])]
        for row in item["records"]:
            join.add(row, [(counter, row.get(counter)) for counter in stated], source=index)
    rows = join.rows
    result["records"] = list(rows.values())
    result["sources"] = [source for item in results for source in item["sources"]]
    result["unparsed"] = [line | {"query": item["sources"][0]["query"] if item["sources"] else None}
                          for item in results for line in item["unparsed"]]
    result["warnings"] = list(dict.fromkeys([*(warning for item in results for warning in item["warnings"]),
                                             *(conflict_warning(*pair) for pair in join.conflicts)]))
    failures = [item for item in results if item["status"] not in ("ok", "empty")]
    result["status"] = failures[0]["status"] if failures else "ok" if rows else "empty"
    # The reported status and its cause come from the same (first failed) source.
    for key in ("error_code", "error"):
        result.pop(key, None)
        if failures and key in failures[0]:
            result[key] = failures[0][key]
    result["ok"] = result["status"] in ("ok", "empty")
    result["coverage"] = {"complete": all(item["coverage"]["complete"] for item in results) and not join.conflicts,
                          "parsed_records": len(rows), "unparsed_lines": len(result["unparsed"]),
                          "missing_fields": sorted(set(field for item in results
                                                       for field in item["coverage"]["missing_fields"]))}
    return result
