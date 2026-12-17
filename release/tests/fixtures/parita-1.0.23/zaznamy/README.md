# Záznamy výstupů NetOps 1.0.23

Jednou zaznamenané očekávané výstupy vydané 1.0.23 (`486e505bd2154ee15f73da0628362705b5ebad63`) pro paritu
přestavby Core. Základ: soupis `../out-soupis.tsv` (2 205 souborů `.out`, SHA-256 původních bajtů) a strom 1.0.23
v tomto repozitáři. Srovnávač (`zaznamy-replay`) je samostatný bod.

| Soubor | Obsah |
|---|---|
| `SOUHRN.md` | počty přehratelných a nepřehratelných vstupů s důvody (generuje záznamník) |
| `vstupy.json` | všech 2 205 vstupů: cesta, SHA-256, bajty, přehratelnost, vazba nebo důvod vyřazení |
| `zaznamy.json` | přehratelné vstupy: vazba, politika, maskování, stav, odmítnutí, parser, cesta dotazu, SHA-256 výstupu |
| `hranice.json` | zkrácený, prázdný, vadný, zamítnutý vstup, vstup se syntetickým tajemstvím a zamítnutý požadavek |
| `NORMALIZACE.md` | předem daný seznam normalizovaných polí a definice otisků |

## Pravidlo přehratelnosti

Vstup je přehratelný, jen když strojově čitelný manifest ve složce vstupu dokládá všechno z následujícího
a příkaz z manifestu jednoznačně odpovídá dotazu katalogu 1.0.23:

- soubor (pole `file`, nebo klíč s ověřenou shodou počtu řádků či bajtů),
- příkaz a návratový kód zachycení (stav),
- dotaz a parametry (pole `query` a `parameters`, jinak jednoznačná shoda příkazu s katalogem
  a kontrola, že politika `read_policy.render_read_query` s těmito parametry vykreslí týž příkaz),
- platforma (adresář fixtur odpovídající profilu katalogu),
- schéma (tabulky parseru `tables.BINDINGS` / `tables.QUERY_PARSERS` pro dotaz; dotaz bez tabulky má jen stav,
  odmítnutí a maskování).

Cokoli z toho chybí nebo si odporuje, je nepřehratelné s důvodem (`reason_code`) a podrobnostmi v `detail`.
Identita se nikdy nedoplňuje z názvu souboru, textu PROVENANCE ani odhadem.

## Co se přehrává

Transport vrací obsah `.out`; politika, maskování, stav, odmítnutí, parser a cesta dotazu jsou skutečný kód Helperu 1.0.23:

1. `read_policy.render_read_query` (politika dotazu a parametrů),
2. `sanitize.redact_response` (maskování) a `normalization.output_status` (stav),
3. `engine._cli_refused`, `normalization.permission_refused`, `normalization.template_refused` (odmítnutí),
4. `tables.parse` pro každou tabulku dotazu (parser),
5. `read_visibility.ssh_read` ve standardním i přísném režimu s nahrazeným `engine.read_from_device`
   a `engine.record` (stránkování, audit, stav a obálka). Odpověď na ověření identity je zachycení `show version`
   téhož zařízení z téhož manifestu; není-li, je `query_path.available=false`.

## Opakování

V kontejneru engine obrazu sestaveného z tohoto stromu (strom jen pro čtení, výstup do zapisovatelné složky):

```sh
docker run --rm --network none --read-only --security-opt no-new-privileges --cap-drop ALL \
  --user 51000:51000 --tmpfs /tmp:rw,nosuid,nodev,size=64m,mode=1777 \
  --tmpfs /pytmp:rw,nosuid,nodev,size=2g,mode=1777 -e TMPDIR=/pytmp -e HOME=/tmp \
  -e PYTHONPATH=/repo/src:/repo/components/netops-core/src:/repo/components/netops-helper/src:/repo/components/netops-auditor/src:/repo/components/netops-admin/src \
  -v "$PWD:/repo:ro" -v "$OUT:/out:rw" -w /repo --entrypoint /testenv/bin/python IMAGE \
  -B release/tests/support/parity_record.py --root /repo --out /out
```

Výstup se musí bajtově shodovat s touto složkou (`cmp`). Záznamník skončí s rc 3, pokud se v záznamech objeví
známá syntetická hodnota tajemství nebo příznak `secret_in_masked` / `secret_in_text`.
