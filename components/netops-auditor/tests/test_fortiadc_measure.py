"""Exercise the live measurement tool without a network connection."""
import json
from types import SimpleNamespace

import fortiadc_fake as fake
from live import fortiadc_measure


def test_measure_real_export_with_stub_session(monkeypatch, capsys):
    export = fake.export_text().encode("utf-8")
    status = fake.status_body()
    calls = []

    class Session:
        seen_bytes = 0

        def __enter__(self):
            return self

        def __exit__(self, *args):
            pass

        def run(self, command, stdout_consumer=None, **kwargs):
            calls.append((command, kwargs["max_pages"]))
            body = status if command == fortiadc_measure.STATUS else export
            self.seen_bytes += len(body)
            if stdout_consumer:
                stdout_consumer(body)
            return SimpleNamespace(rc=0, stdout=body)

    monkeypatch.setattr(fortiadc_measure, "_session", lambda args: Session())
    assert fortiadc_measure.main(["measure", "--target", "unused", "--login", "unused",
                                  "--password-file", "unused"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["identity_check"].startswith("ok ")
    assert report["export_integrity"] == "valid"
    assert report["export_logical_lines"] > 0
    assert report["export"]["body_bytes"] == len(export)
    assert report["smallest_successful_max_pages"] == 8
    assert calls == [(fortiadc_measure.STATUS, 0), (fortiadc_measure.EXPORT, 1024)] + [
        (fortiadc_measure.EXPORT, pages) for pages in fortiadc_measure.PAGE_STEPS
    ]
