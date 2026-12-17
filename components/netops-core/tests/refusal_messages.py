"""Checks shared by the Core input validation tests."""


def assert_type_only(error, reason, value):
    # Compare the entire message. Even short inputs (1, None) can occur in a range or type name.
    text = str(error)
    assert text == f"{reason}, got {type(value).__name__}"
    if isinstance(value, (str, bytes)):
        assert repr(value) not in text
