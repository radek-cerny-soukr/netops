"""Enrollment is local to the new Admin store."""
import json

_enrollments = {}


def _own_enrollment():
    """Resolve the command and bound profile prefixes only for an import summary."""
    if not _enrollments:
        from . import plugin_host

        linux = plugin_host.family_layer("linux", "adapter.readiness_linux")
        wireless = plugin_host.family_layer("ruckus_zoneflex", "adapter.dispatch_ruckus")
        extreme = plugin_host.family_layer("fabric_engine", "adapter.readiness_extreme")
        _enrollments.update({**linux.import_state__OWN_ENROLLMENT, **wireless.import_state__OWN_ENROLLMENT,
                             **extreme.import_state__OWN_ENROLLMENT})
    return _enrollments


def __getattr__(name):
    if name == "_OWN_ENROLLMENT":
        return _own_enrollment()
    raise AttributeError(name)


# The SHA-256 (enrollment.profile_manifest: the file bytes, keyed by the file name) that the Admin profiles changed
# by this release had in its direct predecessor. An enrollment issued by that release binds these values, so Admin
# refuses changes on its device until the operator enrolls it again by hand; nothing renews it automatically.
# release/tests/test_enrollment_diff.py keeps this table equal to the declared list in api-changes.
PREDECESSOR_PROFILES = {"1.0.24": {
    "exos-acl-attachment.json": "5b0b28d5d7ff717639a0d5bc6fec4d082a1f9d893b02e49a289d9e01a1e52f8b",
    "exos-acl-policy.json": "fa588ea816a270584f03b06dc6d7cd3d542b4d12de1a4b12b7692d89de31dc0b",
    "exos-bgp-neighbor.json": "eec7c6e44b54bf75807bce733d5b68f72deb78df487cbc64fedb0df0ca5bd863",
    "exos-bgp.json": "e8b35a0423617df0a2398060c58da2eb623ee251fe7165d8c3d9e0a407754122",
    "exos-bootprelay.json": "f022b9f46842433b9cb173a33d79fc104e048346c4ce5daf1ad1b89f0caac2c4",
    "exos-dhcp-server.json": "efb1286177656f50b9ff5e2d3e7f9bb4265abd503d7b8f4017d2e068e0c45a98",
    "exos-dns-server.json": "dab9ed4571c90b97341e4e0e272a742e619076002b7e28b633e8200a6733e70f",
    "exos-dns-suffix.json": "7cab4ed254b38d17aa52f09b9693f6f12141befa569631a5eff2d166189406e9",
    "exos-elrp.json": "c38cfb1045abd7420d9f0f063539bc1d1cf2a63fd5f0b05feab14074f735b990",
    "exos-iproute.json": "677528c745bca04d7583d0f278c70aa1879089254c8b808c4ecbf1d13bdf7218",
    "exos-jumbo-frame-size.json": "920ab98468ccb9e584a8cacd32001018eb6664d0e4b274257161fa17265bc1e7",
    "exos-mlag-peer.json": "e2e85805eb354415c8b294f1d15a85318a1f4d3c889b941bf1cc43dc842beacb",
    "exos-mlag-port.json": "0659b2fd137867d97cbb7d260422b527c9a137c18b186e16c3c67206054c8ebe",
    "exos-ntp-server.json": "c30ec30ca56996cf6e485ecd8ecf8f0fc189a72365eb1011c9b6aa4da30040e9",
    "exos-ntp.json": "0f4b2008bffbd396192761df20d802a3138ca2e8fecccb859d1939d94a708cea",
    "exos-ospf-area.json": "78c25558c6e6f5bd70908061b1f93b473b2707e9c8a215f08eb6b76a694e19c3",
    "exos-ospf-interface.json": "1cb1b1b8eb3d0340b58dd42136c4b3dad464ee7ce91f4387392209ec775a0984",
    "exos-ospf.json": "8d84d0f35616d51530e28ef174af19f62532fd1949537924aecad59f80c9bbb2",
    "exos-port-link.json": "9c8218f5da25383fa35f138c8fa7616cb4a805d4c97ad1f20bcb3b5220110e0a",
    "exos-ports.json": "fa07bad79dcb0529fb6bcde483832580ec2776060b531914de07b3a63d66e4fe",
    "exos-sharing.json": "6ebe1c73c055ae64f8ce44063c753c5d912a4714d19af104b10677909c86c430",
    "exos-sntp-server.json": "3bfab582d8ae2c227d2f48072788eeced20b6b05d287e84836497f518116cadb",
    "exos-stpd-port.json": "459b14f740efba3be30593add47224d5d334b42fe5ca83476aacfb300bae0f5a",
    "exos-stpd.json": "e1820fa79dd06b205a5a2b77edf4844ea30a4befce88f302821f850383266ab6",
    "exos-syslog-target.json": "157ea690d53b54ef772a9c0abe72dfe667209282fb5a8531abb7782c81a6c2f0",
    "exos-system-name.json": "1a62ca6f9103d7254948a47b163ca6868652b19fd36b1996ae810122840d42eb",
    "exos-vlan-membership.json": "0c38ddf8ee091874ad3e11ca41a7367b5ab241bcd07eac502bbc4a875dffcbbc",
    "exos-vlan.json": "de9f1545084e88c86392776862ade07990c612197d49bac6a116372ce669bb6b",
    "exos-vrrp.json": "0e1e525edc4bfd81d0d0fb401527222c26acf109f1e28c355945d1b803a6617f",
}}


def pending(config):
    return [(name, device.platform) for name, device in sorted(config.devices.items())]


def platform(value):
    """The Admin platform of an imported device: a profile platform of the one platforms table, else None.

    Admin accepted no alias of an inventory platform in its configuration, so nothing else can be mapped."""
    from . import profiles

    return value if isinstance(value, str) and value in profiles.PLATFORMS else None


def enrollment_option(platform):
    # --oneshot is a limited FortiSwitch scope, not full FortiOS enrollment.
    from . import profiles

    return _own_enrollment().get(profiles.admin_os(platform), ("--probe VALUE",))[0]


def _binds(platform, name):
    """Whether the enrollment of a device of this Admin platform binds the profile file `name`."""
    from . import enrollment, profiles

    own = _own_enrollment().get(profiles.admin_os(platform), (None, None))[1]
    return name in enrollment._bound_profiles({name: None}) if own is None else name.startswith(own)


def changed_profiles(source_version, devices):
    """[(profile file, OS, devices)] of the profiles whose fingerprint differs from the source release.

    devices are the Admin platforms of the imported devices; the count is the devices whose enrollment binds the
    profile. A source release without an entry in PREDECESSOR_PROFILES lists nothing."""
    from . import enrollment, profiles

    previous = PREDECESSOR_PROFILES.get(source_version)
    if not previous:
        return []
    current = enrollment.profile_manifest()
    sources = {name: entry for name, _, _, entry in profiles.profile_sources()}
    changed = []
    for name in sorted(previous):
        if current.get(name) == previous[name]:
            continue
        if name in sources:
            system = json.loads(sources[name].read_bytes())["platform"]
            label = f"{system}, {profiles.PLATFORM_NAMES.get(system, system)}"
        else:
            label = "removed in this release"
        changed.append((name, label, sum(_binds(device, name) for device in devices)))
    return changed
