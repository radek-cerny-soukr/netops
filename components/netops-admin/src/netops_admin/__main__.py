from netops.bootstrap import provide_admin_configuration
from netops_admin.cli import main

# Direct engine invocation (python -m netops_admin) is an application boundary like the netops command: it supplies
# the configuration group of the Admin host, which the Admin modules never import themselves.
provide_admin_configuration()
raise SystemExit(main())
