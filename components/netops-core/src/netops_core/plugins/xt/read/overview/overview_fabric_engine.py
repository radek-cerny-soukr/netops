"""Network overview from verified Fabric Engine identity and link-state reads."""

from netops_core import domain_schema as model


def plan(scope):
    return (
        model.ReadSpec("version", "version", ("version", "model", "firmware_support"), cost=2),
        model.ReadSpec("port_state", "port_state", ("interfaces.admin_up_down",), cost=6),
    )


def assemble(scope, reads):
    fields, incomplete = {}, []
    missing = [model.missing(field, "source_limit") for field in (
        "uptime_seconds", "cpu", "memory", "temperatures", "fans", "power", "poe", "licenses", "redundancy",
    )]
    identity = reads["version"]
    if identity.document and identity.document["identity"]:
        observed = identity.document["identity"]
        fields.update(version=observed["os_version"], model=observed["model"],
                      firmware_support=identity.document["firmware_support"])
        if not identity.document["coverage"]["complete"]:
            incomplete.append("version")
    ports = reads["port_state"]
    if ports.document and ports.status in {"ok", "incomplete"} and ports.document["records"]:
        fields["interfaces"] = {
            "scope": "device", "with_errors": None,
            "admin_up_down": [{"name": row["name"], "read_ids": ["port_state"]}
                              for row in ports.document["records"]
                              if row["admin_status"] == "up" and row["oper_status"] == "down"],
        }
        missing.append(model.missing("interfaces.with_errors", "source_limit"))
        if not ports.document["coverage"]["complete"]:
            incomplete.append("port_state")
    return model.DeviceFacts(fields, missing, [], tuple(incomplete))
