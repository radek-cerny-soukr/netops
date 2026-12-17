"""Access failures during transport setup."""

from .api import AccessError, Rejected


class SSHConnectionRefused(AccessError):
    default_code = "ssh_connection_refused"

    def __init__(self):
        super().__init__("The device refused the SSH connection during setup.")

    def rejection(self) -> Rejected:
        return Rejected([str(self)], reason_codes=[self.default_code])
