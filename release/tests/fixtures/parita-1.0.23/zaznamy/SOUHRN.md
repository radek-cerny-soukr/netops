# Souhrn záznamů výstupů NetOps 1.0.23

Soubor generuje `release/tests/support/parity_record.py`; ručně se neupravuje.

Soupis má 2205 souborů `.out`, SHA-256 všech bajtů souhlasí se soupisem.

- **Přehratelné: 295.** Mají strojově čitelnou vazbu na platformu, dotaz, parametry, schéma (tabulky parseru) a stav (rc) a prošly skutečným Helperem.
- **Nepřehratelné: 1910.** Důvod je u každého vstupu v `vstupy.json` (`reason_code`, `reason`, `detail`).
- Hraniční případy (zkrácený, prázdný, vadný, zamítnutý): 67.

## Nepřehratelné podle důvodu

| Kód | Počet | Důvod |
|---|---:|---|
| `bez_vazby_helper` | 1079 | Adresář fixtur Helperu nemá index ani manifest s příkazem a rc; vazba je jen v názvu souboru nebo v textu PROVENANCE (identita se nedoplňuje odhadem). |
| `bez_vazby_mimo_helper` | 450 | Fixtura Admina, Auditora nebo Core bez strojově čitelné vazby na platformu a dotaz Helperu; vstup obsluhuje jiný kód než dotazy Helperu a stav zachycení není doložen. |
| `vazba_neuplna` | 179 | Manifest sice soubor uvádí, ale nedokládá všechny údaje vazby (viz pole chybi). |
| `dokumentacni_vstup` | 148 | Text z dokumentace výrobce, ne zachycení zařízení: chybí zařízení, relace a stav, vazba na dotaz je jen v textu PROVENANCE. |
| `dotaz_mimo_katalog` | 24 | Příkaz z manifestu není dotazem katalogu platformy 1.0.23. |
| `vazba_nespolehliva` | 21 | Soubor a záznam manifestu nelze spolehlivě propojit nebo si odporují (velikost, počet řádků, duplicitní soubor). |
| `parametry_nesouhlasi` | 9 | Dotaz s parametry z manifestu se v katalogu 1.0.23 nevykreslí na příkaz z manifestu. |

U 1199 nepřehratelných vstupů zmiňuje PROVENANCE nebo README složky syntetický obsah (příznak `provenance_synthetic`; informativní, důvod vyřazení se tím nemění).

### Neúplná vazba: co manifest nedokládá

| Chybí | Počet |
|---|---:|
| ověřené propojení souboru, příkaz | 100 |
| příkaz | 11 |
| rc (stav) | 68 |

## Podle sady

| Sada | V soupisu | Přehratelné | Nepřehratelné |
|---|---:|---:|---:|
| admin | 463 | 0 | 463 |
| auditor | 4 | 0 | 4 |
| core | 51 | 0 | 51 |
| helper | 1687 | 295 | 1392 |

## Přehratelné podle platformy

| Platforma | Případů |
|---|---:|
| arista_eos | 198 |
| cisco_nxos | 14 |
| extreme_exos | 41 |
| juniper_junos_els | 42 |

## Zaznamenaný stav přehratelných případů

| Stav | Případů |
|---|---:|
| empty | 38 |
| not_applicable | 41 |
| ok | 196 |
| permission_denied | 7 |
| unsupported | 13 |

## Zaznamenané vlastnosti

- Cestou dotazu `read_visibility.ssh_read` s náhradním transportem (standardní i přísný režim) prošlo 266 případů; 29 nemá v manifestu zachycení `show version` téhož zařízení, identita se nedoplňuje a u nich je `query_path.available=false` (platí politika, maskování, stav, odmítnutí a tabulkový parser).
- Maskování změnilo výstup u 0 případů.
- Parser vrátil úplné pokrytí u 49 z 55 případů s tabulkovým parserem; 240 dotazů tabulkový parser nemá (zaznamenán stav, odmítnutí a maskování).
- Odmítnutí zařízením zachytilo 24 případů.
