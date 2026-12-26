"""The Extreme part of the planned table reads: the joins of Switch Engine (EXOS) and the cost of Fabric Engine reads.

The role keeps the shared order of the sources and hands over its `add`; `platform` is the catalogue name."""

# The platforms whose lease table is read per enrolled VLAN.
LEASE_PLATFORMS = frozenset({"exos"})


def add_error_joins(platform, add):
    if platform == "exos":
        add("ports_tx_errors", optional_query=True)


def add_table_joins(platform, table, add):
    if platform != "exos":
        return
    if table == "port_vlan":
        add("ports", optional_query=True)
    elif table == "interface":
        add("ports_description", optional_query=True)
        add("vlan_detail", optional_query=True)


def command_count(platform, query):
    """The commands of one read, or None for a platform whose read is a single command."""
    if platform == "fabric_engine":
        return 2 if query == "version" else 6
    return None
