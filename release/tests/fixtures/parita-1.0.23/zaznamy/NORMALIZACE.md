# Normalizace proměnlivých polí

Záznamník (`release/tests/support/parity_record.py`) normalizuje **jen** pole z tohoto předem daného seznamu.
Normalizuje se podle názvu klíče na libovolné úrovni výstupu Helperu; hodnota se nahradí řetězcem
`<normalizovano>` dřív, než se počítá jakýkoli otisk (`result_sha256`, `records_sha256`, `response_sha256`,
`fields_sha256`, `output_sha256`).

| Pole | Odkud | Proč se mění |
|---|---|---|
| `captured_at` | obálka `normalized` z `tables.parse` a z cesty dotazu (`normalization.response_envelope`) | čas, kdy Helper odpověď sestavil |
| `operation_id` | pole auditních událostí `ssh_read` (`engine.record`) | náhodné ID operace (`op_` + 32 hex znaků) |

Nic jiného se nenormalizuje. Pole, která se mezi dvěma běhy liší a nejsou v tabulce, jsou chyba záznamníku
nebo skutečná změna chování a srovnávač je musí hlásit.

## Co je zaznamenáno a co nikoli

- Čas a náhodné ID z tabulky se do záznamů vůbec nezapisují jako hodnota.
- Syrový text zařízení se do záznamů nezapisuje; vstup i maskovaný výstup jsou jen otisk SHA-256 a počet bajtů.
- Pořadí auditních událostí zůstává pořadím, v němž je Helper zapsal. Z událostí se ukládá název,
  seznam klíčů a otisk normalizovaných polí.
- `output_sha256` je SHA-256 kanonického JSON (seřazené klíče, `ensure_ascii=False`, oddělovače `,` a `:`)
  bloku výsledků záznamu (`masking`, `parse`, `policy`, `query_path`, `refusal`, `status`) po normalizaci.
  U případu `zamitnuty_pozadavek` se otisk počítá z celého případu bez pole `output_sha256`.
- Soubory JSON jsou kanonické: seřazené klíče, odsazení 1 mezera, UTF-8, koncový nový řádek.

## Ověření determinismu

Dva běhy záznamníku nad týmž stromem v kontejneru engine obrazu musí dát bajtově shodné soubory
(`cmp`); doklad je v evidenci úkolu, který záznamy pořídil, mimo produktový strom.
