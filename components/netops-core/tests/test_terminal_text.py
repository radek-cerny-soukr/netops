from netops_core.terminal_text import terminal_safe


def test_control_characters_become_visible_escapes():
    assert terminal_safe("a\x1b[2Jb") == "a\\x1b[2Jb"
    assert terminal_safe("x\ry\nz\tw") == "x\\ry\\nz\\tw"
    assert terminal_safe("\x00\x07\x7f\x9b") == "\\x00\\x07\\x7f\\x9b"
    assert terminal_safe("a\u202eb\u2028c\u2067d") == "a\\u202eb\\u2028c\\u2067d"


def test_readable_text_stays_unchanged():
    text = "příliš žluťoučký kůň – 日本語 кот ŕ 🙂 \\ \"x\""
    assert terminal_safe(text) == text


def test_non_text_values_are_converted():
    assert terminal_safe(42) == "42"
    assert terminal_safe(ValueError("bad\x1b")) == "bad\\x1b"
