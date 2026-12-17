"""Page chassis records and qualify normalized optics summaries."""

from itertools import accumulate


def chassis_page(parse, text, capture_state, page):
    rows = []
    status = capture_state
    paged = page["offset"] != 0 or page["next_offset"] is not None
    if capture_state in {"ok", "truncated"}:
        record_lines = []
        rows, recognized = parse(text, record_lines)
        if capture_state == "ok":
            status = ("ok" if rows else "empty") if recognized else "unparsed"
        if paged:
            # Parse the redacted snapshot so a page can start inside a multi-line
            # record. Return each record on the page containing its first line.
            start = page["offset"]
            stop = start + page["returned_bytes"]
            line_starts = list(accumulate((len(line.encode("utf-8")) for line in text.splitlines(keepends=True)),
                                          initial=0))
            rows = [row for row, line in zip(rows, record_lines, strict=True)
                    if start <= line_starts[line - 1] < stop]
    if paged and status in {"ok", "empty"}:
        status = "incomplete"
    complete = status in {"ok", "empty"}
    return {"chassis": {"records": rows, "status": status, "complete": complete},
            "status": status, "complete": complete}


def optics_payload(derived, capture_state):
    """Qualify fresh summaries supplied by the platform parser."""
    if capture_state != "ok":  # the whole capture is not a complete healthy read: nothing is measured
        for summary in derived.values():
            if summary["state"] == "measured":
                summary["state"] = "partial"
            summary["missing_fields"].append("capture")
    return derived
