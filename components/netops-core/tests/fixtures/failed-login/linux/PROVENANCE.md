# Fixture: Linux sshd, neúspěšná a úspěšná přihlášení

- Zařízení: Linux VM (labová), Debian GNU/Linux 13 (trixie), OpenSSH 10.0p2 Debian-7+deb13u4, sshd s `LogLevel INFO` (výchozí), `PasswordAuthentication no`, `KbdInteractiveAuthentication no`. Log z journald (jednotka `ssh`), proces `sshd-session`.
- Datum: 2026-12-08.
- Získání: `sudo journalctl -u ssh -u sshd --since '-3 min' --no-pager`.
- Pokusy (každý max 1, heslo `wrong-1019` je vymyšlené):
  `ssh -o PubkeyAuthentication=no -o PreferredAuthentications=keyboard-interactive,password -o NumberOfPasswordPrompts=1 -l <účet> <alias> true`
  - neexistující účet `netops-nouser-1019`,
  - `netops-check` (na tomto stroji NEEXISTUJE -> též „Invalid user“),
  - existující účet `ai-login` (hesla zakázána -> „Connection closed by authenticating user“),
  - úspěšná přihlášení klíčem (`Accepted publickey`).
- Anonymizace: `components/netops-helper/tests/support/anonymize_fixture.py --name <hostname> --keep netops-nouser-1019 --keep netops-check --keep netops-ro --check`; otisk klíče nahrazen `KEYFINGERPRINT`.
- Pozor: při zakázaném heslovém ověření sshd NEZAPISUJE `Failed password ...`; tyto řádky v fixtuře nejsou.

## sshd-journal-password.log (heslové ověření povoleno)

- Zařízení: Linux VM (labová), Ubuntu 24.04.5 LTS, OpenSSH 9.6p1 Ubuntu-3ubuntu13.20, sshd s `LogLevel INFO` (výchozí), dočasně `PasswordAuthentication yes` + `KbdInteractiveAuthentication no` (drop-in `/etc/ssh/sshd_config.d/50-netops-fl.conf`, před `60-cloudimg-settings.conf`, který má `PasswordAuthentication no`; sshd bere první hodnotu). Log z journald (jednotka `ssh`), proces `sshd`.
- Datum: 2026-12-08.
- Získání: `sudo journalctl -u ssh --since '-15 min' --no-pager -o short-iso`; výňatek = řádky přihlášení a okolní řádky (reload sshd, otevření/zavření relace).
- Pokusy (každý 1×, heslo `wrong-1019` je vymyšlené, u účtu `installer` v případě úspěchu dočasné náhodné heslo):
  `ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 <účet>@<stroj> true`
  - (a) neexistující účet `netops-nouser-1019`: `Invalid user …` a `Failed password for invalid user …`,
  - (b) existující účet `installer`, špatné heslo: `Failed password for installer …` (bez „invalid user“),
  - (c) `installer`, správné heslo: `Accepted password for installer …`.
- Anonymizace: `components/netops-helper/tests/support/anonymize_fixture.py --name <hostname> --keep netops-nouser-1019 --keep installer --check`; spuštěno na testovacím stroji.
- Pozn.: v jednom výňatku je `Failed password` bez `invalid user` pro existující účet; u neexistujícího účtu před ním sshd zapíše `Invalid user …`.
