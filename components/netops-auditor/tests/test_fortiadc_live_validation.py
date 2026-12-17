"""One validation of a live FortiADC export body (U1-1, U1-6): grammar, shape, repetitions."""
import pytest

import fortiadc_fake as fake
from support.fortinet import checks_fortiadc, fortiadc_audit

EXPORT = fake.with_account(fake.export_text())
TAIL = "config security web-vulnerability-scanner integration\nend\n"
# Inserted blocks go before a middle block so the export keeps its first and last blocks.
ANCHOR = "config load-balance pool\n"
IDENTITY = checks_fortiadc.TESTED


def reason(text):
    return fortiadc_audit.validated(text.encode() if isinstance(text, str) else text)[2]


def test_real_export_is_valid_and_never_returns_none():
    text, tree, why, duplicates = fortiadc_audit.validated(EXPORT.encode())
    # The redacted fixture repeats an unread table; no family a rule or assess reads is repeated.
    assert why == "" and not duplicates & {"system admin", "system accprofile", "system vdom", "system interface",
                                           "load-balance pool", "load-balance client-ssl-profile"}
    assert tree.section("system admin") is not None and text == EXPORT


@pytest.mark.parametrize("broken", [
    # balanced, wrong closers
    EXPORT.replace("config system dns\n", "config system dns\nedit x\nend\nnext\n", 1),
    # next closing a config and end closing an edit, still balanced
    "config system global\nnext\nedit a\nend\n" + EXPORT,
    # an unknown command with a valid end
    EXPORT.replace(ANCHOR, "execute reboot\n" + ANCHOR),
    # edit without or with two names
    EXPORT.replace("edit POOL_APP\n", "edit\n"),
    EXPORT.replace("edit POOL_APP\n", "edit POOL APP\n"),
    # set at the top level
    "set hostname x\n" + EXPORT,
    # unterminated multi-line value
    EXPORT.replace(ANCHOR, 'config system dns\n    set x "open\n' + ANCHOR),
    # missing first block, missing tail, missing required table, attributes after the end
    EXPORT.replace("config system global\n", "config system globals\n", 1),
    EXPORT.replace(TAIL, ""),
    EXPORT.replace("config system accprofile\n", "config system accprofiles\n"),
])
def test_invalid_structure_is_truncated(broken):
    assert reason(broken) == "truncated"


def test_valid_multiline_value_is_kept():
    text = EXPORT.replace(ANCHOR, 'config system note\n    set note "a\nb"\nend\n' + ANCHOR)
    _text, tree, why, _d = fortiadc_audit.validated(text.encode())
    assert why == ""
    assert tree.section("system note").value("note") == "a\nb"


@pytest.mark.parametrize(("body", "expected"), [
    (b"", "truncated"),
    (b"\xff\xfe", "invalid-utf8"),
    (EXPORT.replace(ANCHOR, "--More--\n" + ANCHOR).encode(), "pager"),
    (EXPORT.replace(ANCHOR, "\x08\n" + ANCHOR).encode(), "pager"),
    (EXPORT.replace(ANCHOR, "config x\r\nend\n" + ANCHOR).encode(), "truncated"),
    (EXPORT[:-1].encode(), "truncated"),
])
def test_transport_level_damage(body, expected):
    text, tree, why, _d = fortiadc_audit.validated(body)
    assert why == expected and tree is None
    if expected == "invalid-utf8":
        assert text == ""


def test_vdom_wrapper_closed_by_end_or_next():
    inner = EXPORT
    for closing in ("next\nend\n", "end\n"):
        body = "config vdom\nedit root\n" + inner + closing
        _text, tree, why, _d = fortiadc_audit.validated(body.encode())
        assert why == "" and fortiadc_audit.wrapped(tree)
        assert "load-balance pool" in fortiadc_audit.present_sections(tree)


@pytest.mark.parametrize(("change", "family"), [
    (("edit netops-audit\n    set is-system-admin no", "edit admin\n    set is-system-admin no"), "system admin"),
    (("    set access-profile user01\n", "    set access-profile user01\n    set access-profile user01\n"), "system admin"),
    (("config load-balance pool\n", "config load-balance pool\nedit POOL_APP\nnext\n"), "load-balance pool"),
])
def test_repetitions_are_reported_per_family_not_merged(change, family):
    _text, _tree, why, duplicates = fortiadc_audit.validated(EXPORT.replace(*change, 1).encode())
    assert why == "" and family in duplicates


def test_repeated_admin_entry_never_proves_the_account():
    text = EXPORT.replace("config system admin\n", "config system admin\nedit netops-audit\n"
                          "    set is-system-admin yes\nnext\n", 1)
    audited = fortiadc_audit.audited(IDENTITY, text.encode(), fake.LOGIN)
    assert "access-profile-unverified" in audited.context.limitations
    assert "system admin" in audited.context.duplicates


def test_area_tables_are_required_only_for_visible_areas():
    # A profile without networking: the device omits system interface (measured live).
    limited = fake.with_account(fake.export_text(), profile_body=fake.L2_PROFILE)
    audited = fortiadc_audit.audited(IDENTITY, fake.without_block(limited, "system interface").encode(), fake.LOGIN)
    assert audited.integrity_reason == "" and "networking" in audited.context.limitations
    cut = fake.without_block(EXPORT, "system interface")
    assert fortiadc_audit.audited(IDENTITY, cut.encode(), fake.LOGIN).integrity_reason == "truncated"
    cut = fake.without_block(EXPORT, "load-balance pool")
    assert fortiadc_audit.audited(IDENTITY, cut.encode(), fake.LOGIN).integrity_reason == "truncated"


def test_audited_repr_and_exceptions_carry_no_text():
    secret = "CANARY-ENC-0001"
    text = EXPORT.replace("    set default-certificate Factory\n", "    set default-certificate Factory\n"
                          "    set password ENC %s\n" % secret)
    audited = fortiadc_audit.audited(IDENTITY, text.encode(), fake.LOGIN)
    assert secret not in repr(audited) and secret not in repr(audited.context)
    with pytest.raises(fortiadc_audit.IdentityError) as caught:
        fortiadc_audit.check_identity(b"Version: " + secret.encode() + b"\n")
    assert secret not in str(caught.value) and secret not in repr(caught.value)
