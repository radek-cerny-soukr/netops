# OpenSSH client closing lines of a refused login

`refused-login-closing-lines.txt` holds two pairs of lines. Each pair is the stderr tail of
one connection the Auditor's SSH transport opened with a wrong password, as
`netops_core.ssh.final_said` keeps it: the last refusal of the bundled askpass program and
the client's own closing line. Captured on 25 November 2026 by the Auditor exec collector
(OpenSSH client of the product image) against a Cisco IOSv and a Nexus 9000v
lab node that offer `password` and `keyboard-interactive`, so the client asks twice and the
askpass program refuses the second prompt. The login name and the address were replaced by
`operator` and the documentation address `192.0.2.9`; the method lists keep the order each
device sent.
