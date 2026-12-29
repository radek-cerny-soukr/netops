"""Common inputs for the recorded Switch Engine plan digests."""


def pin_admin_version():
    """Use the recording's version in the replay subprocess before Admin hashes any plan."""
    import netops_admin

    netops_admin.__version__ = "1.0.29"
