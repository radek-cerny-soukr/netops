"""Extreme connection evidence in release order, also read as plain data by release tooling."""


class _X4xxLiveAdmin(str):
    """Keep the connection build a string while identifying its additional evidence in the registry."""

    purpose = "live-admin-switch-engine-patch"


def _live_admin_capture(capture):
    model, build = capture
    return model, _X4xxLiveAdmin(build)


# These images identify a connection by build alone. Configuration evidence
# additionally requires the model observed with that image.
SE_VM = ("EXOS-VM", "33.6.1.14")
SE_X440 = _live_admin_capture(("X440G2-12p-10G4", "33.7.1.6-patch1-11"))
SE_UNIVERSAL = (
    ("5320-48T-8XE-SwitchEngine", "33.7.1.6-patch1-32"),
    ("4220-12P-4X-SwitchEngine", "33.7.1.6-patch1-32"),
)

# Only these captures verify both the implicit defaults and reset cancellation.
FE_VM = ("5520-24T", "FEGNS3.9.3.1.0.GA")
FE_VERIFIED = (FE_VM, ("5320-48T-8XE", "9.3.3.0.GA"), ("4220-12P-4X", "9.3.3.0.GA"))

CONNECTION = {
    "exos": (SE_VM[1], "33.7.1.6", SE_X440[1], *SE_UNIVERSAL),
    "fabric_engine": FE_VERIFIED,
}
