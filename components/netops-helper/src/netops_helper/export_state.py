"""Only the two documents written by configure helper are portable."""


def collect(directory, read_json, read_vault):
    return {"inventory": read_json(directory / "inventory.json"), "vault": read_vault(directory), "files": {}}
