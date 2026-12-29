"""Role and plugin calls share a host only for the lifetime of the call."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass, replace
from threading import Barrier
from types import ModuleType, SimpleNamespace

import pytest

from netops_core import api, host
from netops_core.domain import Role


class Refusal(Exception):
    pass


def to_api(error):
    return api.Rejected([str(error)]) if isinstance(error, Refusal) else error


def to_role(error):
    return Refusal(*error.args) if isinstance(error, api.Rejected) else error


def test_lazy_host_nesting_and_reset():
    calls = []
    with pytest.raises(host.HostUnavailable):
        host.current_host(Role.ADMIN)
    with host.converting_errors(to_role, role=Role.ADMIN, host=lambda: calls.append(1) or "outer"):
        assert not calls
        with pytest.raises(Refusal) as caught:
            with host.converting_errors(to_role, role=Role.HELPER, host=lambda: "inner"):
                assert host.current_host(Role.HELPER) == "inner"
                with pytest.raises(host.HostUnavailable):
                    host.current_host(Role.ADMIN)
                raise api.Rejected(["inner"])
        assert type(caught.value.__cause__) is api.Rejected
        assert host.current_host(Role.ADMIN) == "outer"
    with pytest.raises(host.HostUnavailable):
        host.current_host(Role.ADMIN)


def test_role_side_nesting_and_reset():
    assert not host.on_role_side()
    with host.entering_role():
        assert not host.on_role_side()
    with pytest.raises(Refusal), host.converting_errors(to_role, to_api=to_api):
        assert not host.on_role_side()
        with pytest.raises(Refusal), host.entering_role():
            assert host.on_role_side()
            with host.entering_role():
                assert host.on_role_side()
            with pytest.raises(Refusal), host.converting_errors(to_role):
                assert not host.on_role_side()
                raise api.Rejected(["inner"])
            assert host.on_role_side()
            raise Refusal("reader")
        assert not host.on_role_side()
        raise api.Rejected(["outer"])
    assert not host.on_role_side()


def test_deferred_calls_keep_their_own_boundary_across_threads():
    barrier = Barrier(2, timeout=10)

    def bind(name):
        with host.converting_errors(lambda error: Refusal(name), role=Role.ADMIN, host=lambda: name, to_api=to_api):
            return host.deferred_context()

    def read(name, enter):
        with host.converting_errors(to_role, role=Role.HELPER, host=lambda: "caller"):
            for _ in range(2):
                with pytest.raises(Refusal) as caught, enter():
                    barrier.wait()
                    assert host.current_host(Role.ADMIN) == name
                    raise api.Rejected(["unavailable"])
                assert caught.value.args == (name,)
                assert host.current_host(Role.HELPER) == "caller"
        with pytest.raises(host.HostUnavailable):
            host.current_host(Role.ADMIN)

    readers = [(name, bind(name)) for name in ("first", "second")]
    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs = [pool.submit(read, *reader) for reader in readers]
        for job in jobs:
            job.result()


def test_access_member_uses_the_side_at_call_time():
    original = Refusal("read")
    sides = []

    def read():
        sides.append(host.on_role_side())
        raise original

    with host.converting_errors(to_role, to_api=to_api):
        with host.entering_role():
            member = host.role_service(read, to_api, role_argument=lambda value: value, access_member=True)
            with pytest.raises(Refusal) as caught:
                member()
            assert caught.value is original
            assert host.on_role_side()
        with pytest.raises(api.Rejected) as caught:
            member()
        assert caught.value.__cause__ is original
        assert not host.on_role_side()
    assert sides == [True, True]
    assert not host.on_role_side()


def test_only_crossings_convert():
    module = ModuleType("role")
    original = Refusal("read")

    def fail():
        raise original

    def inside():
        with pytest.raises(Refusal) as caught:
            wrapped.fail()
        assert caught.value is original
        return wrapped.returned()

    module.fail = fail
    module.inside = inside
    module.returned = lambda: original
    wrapped, = host.interim(module)
    assert wrapped.inside() is original

    def plugin():
        with host.entering_role():
            assert wrapped.inside() is original
        assert type(wrapped.inside()) is api.Rejected
        with pytest.raises(api.Rejected) as caught:
            wrapped.fail()
        assert caught.value.__cause__ is original
        return wrapped.returned()

    view = host.ConvertingObject(SimpleNamespace(run=plugin, fail=wrapped.fail), to_role, to_api=to_api)
    assert type(view.run()) is Refusal
    with pytest.raises(Refusal) as caught:
        view.fail()
    assert caught.value.__cause__.__cause__ is original
    assert wrapped.returned() is original


def test_stable_members_and_replacements(monkeypatch):
    module = ModuleType("role")
    module.read = lambda: 1
    module.kind, module.number, module.child = Refusal, 5, ModuleType("child")
    wrapped, = host.interim(module)
    assert wrapped is host.interim(module)[0]
    for view in (wrapped, host.ConvertingObject(module, to_role)):
        first = view.read
        assert first is view.read and first() == 1
        assert view.kind is Refusal and view.number == 5 and view.child is module.child
        with monkeypatch.context() as patch:
            patch.setattr(module, "read", lambda: 2)
            assert view.read is view.read and view.read is not first and view.read() == 2
        assert view.read is first


@pytest.fixture
def boundary():
    plugin = ModuleType("plugin")
    role = ModuleType("role")
    supplied = object()
    original = Refusal("changed")
    conversions = []

    def fail():
        raise original

    role.fail = fail
    imported, = host.interim(role)

    @dataclass(frozen=True)
    class Value:
        number: int

    class Adapter:
        def __init__(self, number):
            self.value = Value(number)

        @property
        def number(self):
            return self.value.number

        def read(self):
            return self.value

        def accepts(self, other, value):
            return isinstance(other, Adapter) and isinstance(value, Value)

        def reject(self):
            assert host.current_host(Role.ADMIN) is supplied
            raise api.Rejected(["changed"], reason_codes=["stale"])

        def nested(self, other):
            for call in (self.reject, other.reject):
                with pytest.raises(api.Rejected):
                    call()
            assert view.read() == self.number
            other.reject()

        def catch(self, callback=imported.fail):
            try:
                raise callback()
            except api.Rejected as error:
                return error.reason_codes

    def convert(error):
        conversions.append(error)
        converted = to_role(error)
        converted.reason_codes = error.reason_codes
        return converted

    def convert_back(error):
        return api.Rejected([str(error)], reason_codes=error.reason_codes) if isinstance(error, Refusal) else error

    original.reason_codes = ["stale"]
    plugin.Adapter = Adapter
    plugin.read = lambda: 1
    options = dict(to_api=convert_back, role=Role.ADMIN, host=lambda: supplied)
    view = host.ConvertingObject(plugin, convert, **options)
    return SimpleNamespace(plugin=plugin, role=role, imported=imported, view=view, original=original,
                           supplied=supplied, conversions=conversions,
                           enter=lambda: host.converting_errors(convert, **options))


def test_method_boundary_and_reset(boundary):
    with boundary.enter():
        adapter = boundary.view.Adapter(1)
        assert host.current_host(Role.ADMIN) is boundary.supplied
    with pytest.raises(host.HostUnavailable):
        host.current_host(Role.ADMIN)
    with pytest.raises(Refusal) as caught, boundary.enter():
        adapter.reject()
    assert caught.value.__cause__ is boundary.conversions[0]
    with pytest.raises(host.HostUnavailable):
        host.current_host(Role.ADMIN)


def test_nested_methods_convert_once(boundary):
    with pytest.raises(Refusal) as caught, boundary.enter():
        boundary.view.Adapter(1).nested(boundary.view.Adapter(2))
    assert boundary.conversions == [caught.value.__cause__]


def test_method_needs_context_for_interim(boundary):
    adapter = boundary.view.Adapter(1)
    with pytest.raises(Refusal) as caught:
        adapter.catch()
    assert caught.value is boundary.original
    with boundary.enter():
        assert adapter.catch() == ["stale"]


def test_role_callback_raised_and_returned(boundary):
    @host.role_callback
    def callback():
        assert host.current_host(Role.ADMIN) is boundary.supplied
        boundary.imported.fail()

    returned = host.role_callback(lambda: boundary.original)
    assert returned() is boundary.original
    with boundary.enter():
        adapter = boundary.view.Adapter(1)
        with host.entering_role():
            assert returned() is boundary.original
            with pytest.raises(Refusal) as caught:
                callback()
            assert caught.value is boundary.original
        assert adapter.catch(callback) == ["stale"]
        assert adapter.catch(returned) == ["stale"]
        with pytest.raises(api.Rejected) as raised:
            callback()
        assert raised.value.__cause__ is boundary.original
        assert isinstance(returned(), api.Rejected)
    assert returned() is boundary.original


def test_role_callback_nested_round_trip(boundary):
    @host.role_callback
    def callback():
        with boundary.enter():
            boundary.view.Adapter(1).reject()

    with pytest.raises(Refusal) as caught, boundary.enter():
        callback()
    outer = caught.value
    assert type(outer.__cause__) is api.Rejected
    assert type(outer.__cause__.__cause__) is Refusal
    assert outer.reason_codes == outer.__cause__.reason_codes == ["stale"]
    assert len(boundary.conversions) == 2


def test_plugin_class_and_value_identity(boundary):
    cls = boundary.plugin.Adapter
    assert boundary.view.Adapter is host.interim(boundary.plugin)[0].Adapter is cls
    with boundary.enter():
        adapter = boundary.view.Adapter(1)
        value = adapter.read()
        assert adapter.accepts(adapter, value)
        assert value == replace(value) == cls(1).read()
        assert replace(value, number=2) == cls(2).read()


def test_method_replacements_stay_visible(boundary, monkeypatch):
    adapter = boundary.view.Adapter(1)
    assert adapter.read().number == boundary.view.read() == 1
    monkeypatch.setattr(boundary.plugin.Adapter, "read", lambda self: 2)
    monkeypatch.setattr(boundary.plugin, "read", lambda: 2)
    assert adapter.read() == boundary.view.read() == 2


def test_interim_module_identity(boundary):
    assert host.interim(boundary.role, boundary.role) == (boundary.imported, boundary.imported)
    assert host.interim(boundary.role)[0] is boundary.imported


@pytest.mark.parametrize("kind", ["class", "generator"])
@pytest.mark.parametrize("failure", ["enter", "exit"])
def test_service_context_converts_role_errors(kind, failure, boundary):
    # Even an exception used as a session value must pass through unchanged.
    value = Refusal("session")
    callback = host.role_callback(lambda: boundary.original)

    def check_role(phase):
        assert host.current_host(Role.ADMIN) is boundary.supplied
        assert callback() is boundary.original
        if failure == phase:
            raise boundary.original

    class Manager:
        def __enter__(self):
            check_role("enter")
            return value

        def __exit__(self, *exc_info):
            check_role("exit")

    @contextmanager
    def session():
        check_role("enter")
        yield value
        check_role("exit")

    def service():
        return host.service_result(Manager() if kind == "class" else session(), to_api)

    def plugin():
        try:
            with service() as opened:
                assert failure == "exit" and opened is value
                assert host.current_host(Role.ADMIN) is boundary.supplied
                assert isinstance(callback(), api.Rejected)
        except api.Rejected as error:
            assert error.__cause__ is boundary.original
            assert isinstance(callback(), api.Rejected)
            return
        pytest.fail("the plugin did not catch the refusal")

    with boundary.enter():
        plugin()
    with pytest.raises(host.HostUnavailable):
        host.current_host(Role.ADMIN)
    assert callback() is boundary.original


@pytest.mark.parametrize("suppress", [False, True])
def test_service_context_passes_the_plugin_error_to_the_role_exit(suppress, boundary):
    # The role's __exit__ receives the error of the plugin block on the role side, and its result decides suppression.
    failure = ValueError("plugin block")
    seen = []

    class Manager:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            assert host.on_role_side() and host.current_host(Role.ADMIN) is boundary.supplied
            seen.append((exc_type, exc_value, traceback is not None))
            return suppress

    with boundary.enter():
        assert not host.on_role_side()
        if suppress:
            with host.service_result(Manager(), to_api):
                raise failure
        else:
            with pytest.raises(ValueError) as raised:
                with host.service_result(Manager(), to_api):
                    raise failure
            assert raised.value is failure
        assert not host.on_role_side()
    assert seen == [(ValueError, failure, True)]
