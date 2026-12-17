# Export NetOps 1.0.23

Soubor `netops-1.0.23.netops-export` vytvořil 15. prosince 2026 UTC
příkaz `netops export` z [vydání 1.0.23](https://github.com/radek-cerny-soukr/netops/releases/tag/v1.0.23).
SHA-256 z výstupu exportéru i z `sha256sum` je
`e9de67ec5feaa842cbeccf15748d2fb06ba0281cab7281f36c6d32d04703732b`.

- Obraz `ghcr.io/radek-cerny-soukr/netops:1.0.23`
- Index OCI `sha256:b280759d579232ccdc2f3c2b112b284e0ed303e0b32a41f80b2e54f96b8c79d9`
- Manifest linux/amd64 `sha256:bf88c54eb18af96ed58d1e71232486854b1452c730ff191a819ed6fab91a49cf`
- Zdroj vstupů `tests/test_import.py` z commitu `486e505bd2154ee15f73da0628362705b5ebad63`

Všechna data jsou veřejná a syntetická. Export používá existující testovací
klíč `test-source-state.key`. Obsahuje zařízení `edge` ve třech rolích,
CA, identity owner a read a nastavení místního auditu. Před zastavením
zdroje se ověřil záznam `instance_start`. Podle `docs/transfer.md` se
historie auditu nepřenáší. Každé nové vytvoření vygeneruje jiné identity,
sůl a čas, takže kontrolní součet platí pouze pro uložený soubor.

## Postup

V prázdném soukromém adresáři s jedinečným názvem použitelným v Dockeru
a se stromem vydání v podadresáři `repo` spusťte v Bashi následující příkazy.
Používají jednorázové kontejnery bez sítě se svazky podle `compose.yaml`.
Před stažením porovnejte digest indexu a manifestu s hodnotami výše.

```bash
docker buildx imagetools inspect ghcr.io/radek-cerny-soukr/netops:1.0.23
docker pull --platform linux/amd64 ghcr.io/radek-cerny-soukr/netops@sha256:b280759d579232ccdc2f3c2b112b284e0ed303e0b32a41f80b2e54f96b8c79d9
set -euo pipefail
umask 077
image=ghcr.io/radek-cerny-soukr/netops@sha256:b280759d579232ccdc2f3c2b112b284e0ed303e0b32a41f80b2e54f96b8c79d9
name=${PWD##*/}
mkdir netops-key
install -m 600 repo/tests/fixtures/export/test-source-state.key netops-key/state.key
docker volume create "$name-state" >/dev/null
opts=(--rm --network none --read-only --security-opt no-new-privileges
      --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER
      --cap-add SETUID --cap-add SETGID --cap-add SETPCAP
      --tmpfs /run/netops:nosuid,nodev,noexec,size=16m,mode=0755
      --tmpfs /tmp:nosuid,nodev,noexec,size=64m,mode=1777
      -v "$name-state:/var/lib/netops" -v "$PWD/netops-key:/etc/netops-key"
      -e NETOPS_BIND_IP=127.0.0.1 -e NETOPS_SERVER_NAME=test.example.invalid -e NETOPS_PORT=8443)
netops() { docker run -i --name "$name-cli" "${opts[@]}" "$image" "$@"; }
netops version
netops init --audit local --accept-local-audit >/dev/null
netops token rotate --scope read >/dev/null
for role in helper admin auditor; do
    docker run --rm --name "$name-input" --network none --read-only --cap-drop ALL \
        --security-opt no-new-privileges -v "$PWD/repo/tests:/tests:ro" -w /tests \
        --entrypoint python "$image" -B -c '
import json, secrets, sys
from test_import import CONFIGURE
role = sys.argv[1]
doc = CONFIGURE[role]
doc["vault"] = {"version": 2, "credentials": {
    name: {"kind": "password", "login": login, "value": secrets.token_urlsafe(24)}
    for name, login in (("ro", "netops-check"), ("rw", "netops-rw"))}}
if role == "admin":
    doc["notification_topic"] = secrets.token_urlsafe(16)
print(json.dumps(doc))
' "$role" | netops configure "$role" >/dev/null
done
docker run -d --name "$name-source" "${opts[@]}" "$image" serve >/dev/null
for i in {1..30}; do
    if docker exec "$name-source" netops health >/dev/null 2>&1; then break; fi
    sleep 1
done
docker exec "$name-source" netops health >/dev/null
docker exec "$name-source" sh -c 'grep -q instance_start /var/lib/netops/gateway/audit/*.jsonl'
docker stop "$name-source"
netops export --check </dev/null
netops export </dev/null > netops-1.0.23.netops-export
sha256sum netops-1.0.23.netops-export
docker volume rm "$name-state"
rm netops-key/state.key
rmdir netops-key
```

## Odvozený export se sedmi aliasy

Soubor `aliases-1.0.23.netops-export` vytvořilo CLI 1.0.23 ze stejného
zdrojového stromu dne 16. prosince 2026 UTC. SHA-256 je
`5a5111683298031b1e36052c385b55c1505f8a90061efb92cb8c0e19d68ca4b7`.
Do čisté instance s veřejným testovacím klíčem uvedeným výše se importoval
`netops-1.0.23.netops-export`. Příkaz `configure helper` přidal do inventáře
sedm kopií zařízení edge v pořadí `netops_core.platforms.ALIASES` z 1.0.23.
Kopie mají jména alias-2 až alias-8, odpovídající adresy 192.0.2.2 až
192.0.2.8 i v egress, alias v poli platform, ssh_platform null a prázdný
seznam enabled_queries. Následoval `netops export`. Původní edge zůstává
ve všech třech rolích pro kontrolu čtení a opětovného enrollmentu.
