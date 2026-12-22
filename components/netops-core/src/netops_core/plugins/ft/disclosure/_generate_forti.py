"""Extract Fortinet field policies for scripts/extract_strict_allowlists.py."""

import ast
import json


def forti_policy(platform, version, policy_path):
    path = policy_path(f"config-{platform}-{version}.json")
    data = json.loads(path.read_text(encoding="utf-8"))
    if data["version"] != version:
        raise ValueError(f"configuration policy identity mismatch in {path.name}")
    policy = {key: tuple(sorted((tuple(path), field) for path, field in data[key]))
              for key in ("fields", "secret_fields", "unverified_fields")}
    policy.update({key: tuple(sorted(map(tuple, data[key]))) for key in ("edits", "opaque")})
    policy["inline_header_fields"] = tuple(sorted((tuple(path), field) for path, field in
                                                  data.get("inline_header_fields", ())))
    return policy


def forti_tables(released, assignments, function, memberships, literal, policy_path):
    fortios = released("config_fortios.py")
    adc = released("config_fortiadc.py")
    os_constants, adc_constants = assignments(fortios), assignments(adc)
    os_policy, adc_policy = function(fortios, "_policy"), function(adc, "_policy")
    os_policy_values = assignments(os_policy)
    backup_block = next(node for node in os_policy.body if isinstance(node, ast.If)
                        and isinstance(node.test, ast.Name) and node.test.id == "backup")
    backup_fields, = memberships(backup_block, "field")
    adc_return = next(node for node in adc_policy.body if isinstance(node, ast.Return))
    adc_sibling_headers = next(item.value for item in adc_return.value.keywords if item.arg == "sibling_header_fields")
    builds = literal(os_constants["_BUILDS"])
    adc_firmware = literal(adc_constants["SUPPORTED"])
    return {
        "fortios": {
            "builds": builds,
            "policies": {version: forti_policy("fortios", version, policy_path) for version in builds},
            "headers": literal(os_constants["_HEADERS"]),
            "prefixes": literal(os_policy_values["prefixes"]),
            "root_edits": literal(os_policy_values["edits"].right),
            "backup_fields": backup_fields,
            "backup_location_paths": literal(assignments(backup_block)["location_paths"]),
            "sibling_header_fields": tuple(sorted(literal(os_policy_values["sibling_headers"]))),
        },
        "fortiadc": {
            "supported_firmware": adc_firmware,
            "policies": {adc_firmware[1]: forti_policy("fortiadc", adc_firmware[1], policy_path)},
            "admin_rights": literal(adc_constants["RIGHTS"]),
            "schedule_member": literal(adc_constants["SCHEDULE_MEMBER"]),
            "schedule_member_fields": tuple(sorted(literal(adc_constants["SCHEDULE_MEMBER_FIELDS"]))),
            "sibling_header_fields": literal(adc_sibling_headers),
        },
    }
