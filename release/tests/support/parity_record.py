#!/usr/bin/env python3
"""Záznamník očekávaných výstupů vydané NetOps 1.0.23 pro paritu přestavby Core.

Spouští se v kontejneru engine obrazu téhož stromu (viz README.md ve složce záznamů):

    python -B release/tests/support/parity_record.py --out DIR [--root /repo]

Postup
1. Načte soupis `out-soupis.tsv` a ověří SHA-256 všech souborů `.out` (jinak končí rc 2).
2. Ke každému vstupu hledá strojově čitelnou vazbu (index či manifest se souborem, příkazem a rc).
   Vazba platí jen tehdy, když je soubor propojen výslovně (pole `file`, nebo klíč + shoda počtu řádků
   či bajtů) a příkaz z manifestu jednoznačně odpovídá dotazu katalogu 1.0.23 včetně parametrů.
   Nic se nedoplňuje odhadem: co vazbu nemá, je nepřehratelné s konkrétním důvodem.
3. Přehratelný vstup projde skutečným Helperem: politika `read_policy.render_read_query`, maskování
   `sanitize.redact_response`, stav `normalization.output_status`, odmítnutí a skutečný parser
   `tables.parse` (transport je nahrazen obsahem `.out`).
4. Hranice: z reprezentativních přehratelných vstupů každé platformy vzniknou zkrácený, prázdný, vadný
   a zamítnutý vstup a zamítnutý požadavek (politika).
5. Zapíše kanonické JSON (seřazené klíče), `SOUHRN.md` a kontrolu, že v záznamech nejsou známé syntetické
   hodnoty tajemství.

Proměnlivá pole se normalizují jen podle seznamu NORMALIZOVANA_POLE (zapsán i v NORMALIZACE.md).
Produktový kód se nemění ani nenačítá jinak než importem.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

VERZE_ZAZNAMU = 1
FIXTURES = "release/tests/fixtures/parita-1.0.23"
SOUPIS = FIXTURES + "/out-soupis.tsv"
POCTY = FIXTURES + "/pocty.tsv"

# Jediná proměnlivá pole výstupů Helperu; ostatní pole se nenormalizují a musí být při opakování shodná.
NORMALIZOVANA_POLE = ("captured_at", "operation_id")
NORMALIZOVANO = "<normalizovano>"

# Známé syntetické hodnoty tajemství z fixtur (nesmí být v žádném záznamu).
ZNAME_TAJEMSTVI = (
    r"CANARY-9f3k2-[A-Za-z0-9-]+",
    r"nx490-[A-Za-z0-9]*canary[A-Za-z0-9-]*",
    r"SECRET-HASH-SENTINEL",
    r"SENTINELSALT",
    r"ADC-HEALTH-FIXTURE-ONLY-PASSWORD",
    r"synthetic-canary",
)

TAJEMSTVI = re.compile("|".join(ZNAME_TAJEMSTVI))

# Aliasy adresářů fixtur na profil katalogu Helperu. Platí jen pro adresáře, jejichž vazby jsou strojově
# čitelné; příkaz z manifestu se stejně musí shodovat s dotazem katalogu tohoto profilu.
PROFILY_ADRESARU = {
    "arista_eos": "arista_eos",
    "juniper_junos_els": "juniper_junos_els",
    "cisco_nxos": "cisco_nxos",
    "switch_services_exos_20261117": "extreme_exos",
}

# Odmítnutí zařízení pro hranici „zamítnutý vstup“ (text, rc).
ODMITNUTI_ZARIZENI = {
    "arista_eos": ("% Invalid input (privileged mode required) at line 1\n", 1),
    "cisco_nxos": ("% Invalid input detected at '^' marker.\n", 1),
    "cisco_ios": ("% Invalid input detected at '^' marker.\n", 1),
    "cisco_xe": ("% Invalid input detected at '^' marker.\n", 1),
    "extreme_exos": ("%% Unrecognized command: nonexistent\n", 254),
    "juniper_junos_els": ("error: permission denied\n", 1),
}
HRANICE_NA_PLATFORMU = 3
# Syntetická tajemství připojená k výstupu: maskování je musí odstranit (hodnota je v ZNAME_TAJEMSTVI).
SYNTETICKE_RADKY = ("snmp-server community synthetic-canary RO\n"
                    "username admin password 0 synthetic-canary\n"
                    "set snmp community synthetic-canary authorization read-only\n")

DUVODY = {
    "dokumentacni_vstup": "Text z dokumentace výrobce, ne zachycení zařízení: chybí zařízení, relace a stav, "
                          "vazba na dotaz je jen v textu PROVENANCE.",
    "bez_vazby_mimo_helper": "Fixtura Admina, Auditora nebo Core bez strojově čitelné vazby na platformu a dotaz "
                             "Helperu; vstup obsluhuje jiný kód než dotazy Helperu a stav zachycení není doložen.",
    "bez_vazby_helper": "Adresář fixtur Helperu nemá index ani manifest s příkazem a rc; vazba je jen v názvu "
                        "souboru nebo v textu PROVENANCE (identita se nedoplňuje odhadem).",
    "vazba_neuplna": "Manifest sice soubor uvádí, ale nedokládá všechny údaje vazby (viz pole chybi).",
    "vazba_nespolehliva": "Soubor a záznam manifestu nelze spolehlivě propojit nebo si odporují "
                          "(velikost, počet řádků, duplicitní soubor).",
    "dotaz_mimo_katalog": "Příkaz z manifestu není dotazem katalogu platformy 1.0.23.",
    "dotaz_nejednoznacny": "Příkaz z manifestu odpovídá více dotazům katalogu; identita dotazu by se musela odhadovat.",
    "parametry_nesouhlasi": "Dotaz s parametry z manifestu se v katalogu 1.0.23 nevykreslí na příkaz z manifestu.",
    "sekvence_dotazu": "Dotaz je pevná sekvence příkazů a vstup je jen jednou z jejích odpovědí.",
}


# --------------------------------------------------------------------------- pomocné funkce

def kanon(obj) -> str:
    """Kanonický JSON souboru: seřazené klíče, odsazení 1, UTF-8, koncový nový řádek."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, indent=1, separators=(",", ": ")) + "\n"


def sha_obj(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False,
                                     separators=(",", ":")).encode()).hexdigest()


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalizuj(value):
    if isinstance(value, dict):
        return {k: (NORMALIZOVANO if k in NORMALIZOVANA_POLE else normalizuj(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [normalizuj(v) for v in value]
    return value


def nacti_soupis(root: Path) -> list[dict]:
    with (root / SOUPIS).open(newline="") as handle:
        rows = list(csv.DictReader(handle, delimiter="\t"))
    for row in rows:
        data = (root / row["path"]).read_bytes()
        if sha_bytes(data) != row["sha256"]:
            sys.exit(f"SHA-256 nesouhlasí se soupisem: {row['path']}")
        row["bytes"] = len(data)
    return rows


def komponenta(path: str) -> str:
    return path.split("/")[1].removeprefix("netops-") if path.startswith("components/") else "jine"


# --------------------------------------------------------------------------- vazby z manifestů

def _json(path: Path):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def sber_dukazy(root: Path, rows: list[dict]) -> dict[str, list[dict]]:
    """Cesta .out -> záznamy manifestů, které se k souboru vztahují (úplné i neúplné)."""
    paths = {row["path"] for row in rows}
    dirs = sorted({os.path.dirname(p) for p in paths})
    found: dict[str, list[dict]] = defaultdict(list)

    def add(file_path, **entry):
        if file_path in paths:
            found[file_path].append(entry)

    for d in dirs:
        base = root / d
        # index.json: klíč -> {file, command, rc, [query], [parameters]}
        index = _json(base / "index.json")
        if isinstance(index, dict) and "captures" not in index:
            for key, item in index.items():
                if not isinstance(item, dict):
                    continue
                name = item.get("file", key + ".out")
                path = f"{d}/{name}"
                have = sorted(k for k in ("command", "query", "parameters", "rc") if k in item)
                add(path, source=f"{d}/index.json", key=key, link="file" if "file" in item else "klic",
                    link_ok="file" in item, **{k: item.get(k) for k in ("command", "query", "parameters", "rc")},
                    has=have, role=item.get("role"), target=item.get("target"), path=path)
        # index.json / index-extra.json: {utc, captures: {klíč: {command, rc, lines}}}
        for name in ("index.json", "index-extra.json"):
            doc = _json(base / name)
            if isinstance(doc, dict) and isinstance(doc.get("captures"), dict):
                for key, item in doc["captures"].items():
                    path = f"{d}/{key}.out"
                    if path not in paths:
                        continue
                    text = (root / path).read_bytes().decode("utf-8", "replace")
                    ok = item.get("lines") == len(text.splitlines())
                    add(path, source=f"{d}/{name}", key=key, link="klic+radky", link_ok=ok,
                        command=item.get("command"), rc=item.get("rc"), query=None, parameters=None,
                        role=None, target=None, path=path,
                        has=sorted(k for k in ("command", "rc") if k in item),
                        link_note=None if ok else "počet řádků nesouhlasí s manifestem")
        # commands.json: klíč -> {command, rc, bytes} nebo soubor -> příkaz (bez rc)
        doc = _json(base / "commands.json")
        if isinstance(doc, dict):
            for key, item in doc.items():
                if isinstance(item, dict):
                    path = f"{d}/{key}.out"
                    if path not in paths:
                        continue
                    size = (root / path).stat().st_size
                    ok = item.get("bytes") == size
                    add(path, source=f"{d}/commands.json", key=key, link="klic+bajty", link_ok=ok,
                        command=item.get("command"), rc=item.get("rc"), query=None, parameters=None,
                        role=None, target=None, path=path,
                        has=sorted(k for k in ("command", "rc") if k in item),
                        link_note=None if ok else "velikost souboru nesouhlasí s manifestem (anonymizace po zachycení)")
                elif isinstance(item, str):
                    add(f"{d}/{key}", source=f"{d}/commands.json", key=key, link="file", link_ok=True,
                        command=item, rc=None, query=None, parameters=None, has=["command"])
    # manifesty pouze s rc, s otisky či s příkazem bez souboru
    for d in dirs:
        base = root / d
        for anc in (base, base.parent):
            manifest = _json(anc / "capture-manifest.json")
            if isinstance(manifest, dict):
                part = base.name if anc == base.parent else None
                items = manifest.get(part, {}) if part else {}
                for key, item in items.items() if isinstance(items, dict) else ():
                    if isinstance(item, dict):
                        add(f"{d}/{key}.out", source=os.path.relpath(anc / "capture-manifest.json", root),
                            key=f"{part}/{key}", link="klic", link_ok=False, command=None, rc=item.get("rc"),
                            query=None, parameters=None, has=["rc"])
        doc = _json(base / "capture.json")
        if isinstance(doc, dict):
            for key, item in doc.items():
                if isinstance(item, dict):
                    add(f"{d}/{key}.out", source=f"{d}/capture.json", key=key, link="klic", link_ok=False,
                        command=None, rc=item.get("rc"), query=None, parameters=None,
                        has=[k for k in ("rc", "sha256") if k in item])
    report = _json(root / "components/netops-helper/tests/fixtures/real/platform_baseline_20261117/report.json")
    if isinstance(report, list):
        d = "components/netops-helper/tests/fixtures/real/platform_baseline_20261117"
        for item in report:
            name = f"{item['device']}-{item['command'].replace(' ', '_')}.out"
            add(f"{d}/{name}", source=d + "/report.json", key=f"{item['device']}/{item['command']}",
                link="jmeno", link_ok=False, command=item.get("command"), rc=item.get("rc"), query=None,
                parameters=None, has=["command", "rc", "sha256"],
                link_note="otisk a velikost v manifestu popisují původní (neanonymizovaný) obsah, soubor nelze ověřit")
    return found


# --------------------------------------------------------------------------- vazba na katalog

def _sablona_regex(template: str):
    parts = re.split(r"\{([a-z_0-9]+)\}", template)
    pattern = "".join(re.escape(p) if i % 2 == 0 else f"(?P<{p}>\\S+)" for i, p in enumerate(parts))
    return re.compile(pattern)


def najdi_dotaz(catalog, command: str):
    """Dotazy katalogu, jejichž šablona se po dosazení parametrů rovná příkazu (bez odhadování)."""
    from netops_helper.query_catalog.model import SequenceQuery
    found = []
    for name, query in sorted(catalog.items()):
        variants = [query.command]
        for slot in sorted(query.optional_slots - query.filter_slots):
            variants.append(query.command.removesuffix(" {" + slot + "}"))
        for variant in variants:
            match = _sablona_regex(variant).fullmatch(command)
            if match:
                found.append((name, dict(match.groupdict()), isinstance(query, SequenceQuery)))
                break
    return found


def inventar(query, parameters: dict) -> dict:
    from netops_helper.query_catalog.model import LITERAL
    inv: dict[str, tuple] = {}
    for name, value in parameters.items():
        slot = query.slots.get(name)
        if slot is not None and slot.inventory not in (None, LITERAL):
            inv[slot.inventory] = tuple(inv.get(slot.inventory, ())) + (value,)
    return inv


def vykresli(profile: str, query_name: str, parameters: dict):
    """Politika Helperu: (příkaz, None) nebo (None, důvod odmítnutí)."""
    from netops_helper import read_policy
    from netops_helper.query_catalog import READ_QUERIES
    query = READ_QUERIES[profile][query_name]
    try:
        return read_policy.render_read_query(profile, query_name, dict(parameters), inventar(query, parameters))[1], None
    except ValueError as exc:
        return None, str(exc)


def tabulky_dotazu(profile: str, query: str) -> list[str]:
    from netops_helper import tables as t
    found = {table for table, name in t.BINDINGS.get(profile, {}).items() if name == query}
    found |= {table for (prof, table, name) in getattr(t, "QUERY_PARSERS", {}) if prof == profile and name == query}
    return sorted(found)


def najdi_identitu(profile: str, entry: dict, by_source: dict):
    """Zachycení `show version` téhož zařízení z téhož manifestu (odpověď na ověření identity při čtení)."""
    from netops_helper.query_catalog import READ_QUERIES
    wanted = READ_QUERIES[profile]["version"].command
    options = [e for e in by_source.get(entry["source"], [])
               if e.get("command") == wanted and e.get("rc") == 0 and e.get("link_ok") and e.get("path")
               and e.get("target") == entry.get("target")]
    options.sort(key=lambda e: (e.get("role") != entry.get("role"), e["path"]))
    return options[0]["path"] if options else None


def sestav_vazbu(root: Path, row: dict, dukazy: list[dict], by_source: dict):
    """Vrátí (binding, None) nebo (None, (kód důvodu, podrobnosti))."""
    from netops_helper.query_catalog import READ_QUERIES
    path = row["path"]
    full = [d for d in dukazy if d.get("command") is not None and d.get("rc") is not None]
    if not dukazy:
        return None, None
    if not full:
        has = sorted({h for d in dukazy for h in d.get("has", [])})
        chybi = sorted({"příkaz" if "command" not in has else None, "rc (stav)" if "rc" not in has else None,
                        "ověřené propojení souboru" if not any(d.get("link_ok") for d in dukazy) else None} - {None})
        return None, ("vazba_neuplna", {"zdroj": sorted({d["source"] for d in dukazy}), "ma": has, "chybi": chybi})
    unikatni = {(d["source"], d["key"]) for d in full}
    if len(unikatni) > 1:
        return None, ("vazba_nespolehliva", {"poznamka": "k souboru se vztahuje více záznamů manifestu",
                                              "zdroj": sorted(f"{s}#{k}" for s, k in unikatni)})
    entry = full[0]
    if not entry["link_ok"]:
        return None, ("vazba_nespolehliva", {"zdroj": entry["source"], "poznamka": entry.get("link_note")
                                              or "soubor není v manifestu uveden výslovně"})
    parts = path.split("/")
    profile = None
    for part in parts:
        if part in PROFILY_ADRESARU:
            profile = PROFILY_ADRESARU[part]
            break
    if profile is None:
        return None, ("bez_vazby_helper", {"poznamka": "adresář nemá doložený profil katalogu"})
    catalog = READ_QUERIES[profile]
    command = entry["command"]
    query_name = entry.get("query")
    parameters = entry.get("parameters")
    if query_name is not None:
        if query_name not in catalog:
            return None, ("dotaz_mimo_katalog", {"dotaz": query_name, "profil": profile})
        match = [(query_name, parameters or {}, None)]
    else:
        match = najdi_dotaz(catalog, command)
        if not match:
            return None, ("dotaz_mimo_katalog", {"prikaz": command, "profil": profile})
        names = [m[0] for m in match]
        if len(match) > 1:
            # Zůstanou jen dotazy, které politika s odvozenými parametry skutečně vykreslí na tento příkaz;
            # parametry z manifestu (i prázdné) rozhodují přednostně, jinak vyhrává doslovný příkaz katalogu
            # před šablonou, jejíž parametr by se musel rovnat slovu příkazu.
            match = [m for m in match if not m[2] and vykresli(profile, m[0], m[1])[0] == command]
            if parameters is not None:
                match = [m for m in match if m[1] == parameters]
            elif len(match) > 1:
                match = [m for m in match if not m[1]]
        if len(match) != 1:
            return None, ("dotaz_nejednoznacny", {"prikaz": command, "profil": profile, "dotazy": names})
        parameters = match[0][1]
        query_name = match[0][0]
    from netops_helper.query_catalog.model import SequenceQuery
    if isinstance(catalog[query_name], SequenceQuery):
        return None, ("sekvence_dotazu", {"dotaz": query_name, "profil": profile})
    rendered, refusal = vykresli(profile, query_name, parameters)
    if rendered != command:
        return None, ("parametry_nesouhlasi", {"dotaz": query_name, "prikaz": command, "parametry": parameters,
                                               "vykresleno": rendered, "odmitnuti": refusal})
    return {
        "command": command,
        "identity_path": najdi_identitu(profile, entry, by_source),
        "parameters": parameters,
        "platform": profile,
        "platform_basis": "adresář fixtur + shoda příkazu s katalogem",
        "query": query_name,
        "query_basis": "pole query v manifestu" if entry.get("query") else "jednoznačná shoda příkazu s katalogem",
        "rc": entry["rc"],
        "source": entry["source"],
        "source_key": entry["key"],
        "tables": tabulky_dotazu(profile, query_name),
    }, None


# --------------------------------------------------------------------------- přehrání přes Helper

MAX_STRANEK = 64
STRANKA_BAJTU = 48_000


def _cil(profile: str, query: str, parameters: dict):
    """Cíl Helperu pro náhradní transport: bez sítě, s pevným syntetickým účtem (viz tests/conftest.py)."""
    import base64
    from dataclasses import replace
    from netops_core.hostkey import fingerprint_of
    from netops_helper.auth import EgressPolicy, TargetAuth
    blob = base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes(range(32))).decode()
    auth = TargetAuth(
        alias="wire-test", host="127.0.0.1", port=2222, login="reader", secret="wire-test-password",
        host_key_fingerprint=fingerprint_of(blob), credential_kind="password", sftp_roots=(), read_inventory={},
        account_role="read-only", fortios_output_standard_verified=True, ssh_platform=profile,
        enabled_queries=(query,), egress=EgressPolicy(addresses=("127.0.0.1",)), legacy_ssh=None,
        host_key=None)
    from netops_helper.query_catalog import READ_QUERIES
    return replace(auth, device_types=("switch",),
                   read_inventory=inventar(READ_QUERIES[profile][query], parameters or {}))


def cesta_dotazu(profile: str, query: str, parameters: dict, command: str, rc: int, text: str,
                 identity: str | None) -> dict:
    """Skutečná cesta `read_visibility.ssh_read` (politika, čtení, redakce, stránkování, audit, stav, parser)
    s transportem nahrazeným obsahem `.out`; identita zařízení je z ověřeného zachycení `show version`."""
    from netops_core import security_modes
    from netops_helper import disclosure, engine, read_visibility
    from netops_helper.query_catalog import READ_QUERIES
    if identity is None:
        return {"available": False, "reason": "manifest neobsahuje zachycení show version téhož zařízení"}
    version_command = READ_QUERIES[profile]["version"].command
    replies = {version_command: (0, identity), command: (rc, text)}
    asked, audit = [], []

    def transport(_auth, _profile, asked_command, **_):
        asked.append(asked_command)
        if asked_command not in replies:
            raise TimeoutError("nahrazeny transport nema odpoved")
        return replies[asked_command]

    def record(event, **fields):
        audit.append({"event": event, "fields_sha256": sha_obj(normalizuj(json.loads(json.dumps(fields, default=str)))),
                      "keys": sorted(fields)})

    saved = engine.read_from_device, engine.record
    engine.read_from_device, engine.record = transport, record
    result: dict = {"available": True}
    try:
        for mode_name, mode in (("standard", {"disclosure": "standard"}), ("strict", {})):
            del audit[:]
            del asked[:]
            target = _cil(profile, query, parameters)
            try:
                with disclosure.use(disclosure.Input({"schema": security_modes.SCHEMA, **mode})):
                    pages, offset, digest, body = [], 0, None, []
                    while len(pages) < MAX_STRANEK:
                        page = read_visibility.ssh_read(target, "wire-test", profile, query, parameters or None,
                                                        offset, STRANKA_BAJTU, digest)
                        pages.append(page)
                        body.append(str(page.get("untrusted_device_output", "")))
                        if page.get("next_offset") is None:
                            break
                        offset, digest = page["next_offset"], page.get("content_sha256")
                    first = normalizuj(json.loads(json.dumps(pages[0], default=str)))
                    first.pop("untrusted_device_output", None)
                    normalized = first.get("normalized") if isinstance(first.get("normalized"), dict) else {}
                    result[mode_name] = {
                        "asked_commands": sorted(set(asked)),
                        "audit": list(audit),
                        "complete": pages[-1].get("complete"),
                        "error_code": first.get("error_code"),
                        "normalized_status": normalized.get("status"),
                        "ok": first.get("ok"),
                        "page_count": len(pages),
                        "rc": first.get("rc"),
                        "response_sha256": sha_obj(first),
                        "secret_in_text": bool(TAJEMSTVI.search("".join(body))),
                        "status": first.get("status"),
                        "text_bytes": sum(len(part.encode()) for part in body),
                        "text_sha256": sha_bytes("".join(body).encode()),
                        "total_bytes": first.get("total_bytes"),
                    }
            except Exception as exc:  # chyba cesty dotazu je součástí záznamu
                result[mode_name] = {"error": type(exc).__name__, "error_sha256": sha_bytes(str(exc).encode())}
    finally:
        engine.read_from_device, engine.record = saved
    return result


def zpracuj(profile: str, query: str, parameters: dict, command: str, rc: int, tables: list[str], text: str,
            identity: str | None = None) -> dict:
    """Skutečná politika, maskování, stav, odmítnutí a parser Helperu nad textem z náhradního transportu."""
    from netops_helper import engine, normalization, sanitize
    from netops_helper import tables as t
    rendered, refusal = vykresli(profile, query, parameters)
    policy = {"allowed": refusal is None, "command": rendered, "refusal": refusal}
    masked = sanitize.redact_response(text, ())
    before, after = text.splitlines(), masked.splitlines()
    masking = {
        "changed": masked != text,
        "input_bytes": len(text.encode()),
        "lines_changed": len(set(after) - set(before)),
        "masked_bytes": len(masked.encode()),
        "masked_sha256": sha_bytes(masked.encode()),
        "secret_in_masked": bool(TAJEMSTVI.search(masked)),
    }
    status = normalization.output_status(masked, rc=rc, profile=profile, command=command)
    flags = {
        "cli_refused": bool(engine._cli_refused(profile, masked, command=command)),
        "permission_refused": bool(normalization.permission_refused(profile, masked, command)),
        "template_refused": bool(normalization.template_refused(profile, masked, command)),
    }
    reasons = [name for name, value in flags.items() if value]
    refused = {"flags": flags, "reason": ",".join(reasons) if reasons else None, "refused": bool(reasons)}
    parse = []
    for table in tables:
        try:
            result = normalizuj(t.parse(profile, table, query, masked, rc=rc, command=command))
        except Exception as exc:  # zaznamená se jako výsledek parseru, srovnávač musí vidět i změnu chyby
            parse.append({"error": type(exc).__name__, "error_sha256": sha_bytes(str(exc).encode()), "table": table})
            continue
        coverage = result.get("coverage") or {}
        parse.append({
            "complete": coverage.get("complete"),
            "coverage": coverage,
            "ok": result.get("ok"),
            "record_count": len(result.get("records") or []),
            "records_sha256": sha_obj(result.get("records")),
            "result_sha256": sha_obj(result),
            "status": result.get("status"),
            "table": table,
            "unparsed_count": len(result.get("unparsed") or []),
        })
    out = {"masking": masking, "parse": parse, "policy": policy,
           "query_path": cesta_dotazu(profile, query, parameters, command, rc, text, identity),
           "refusal": refused, "status": status}
    out["output_sha256"] = sha_obj(out)
    return out


def identita(root: Path, binding: dict):
    path = binding.get("identity_path")
    return (root / path).read_bytes().decode("utf-8", "replace") if path else None


def zaznam_vstupu(root: Path, row: dict, binding: dict) -> dict:
    data = (root / row["path"]).read_bytes()
    text = data.decode("utf-8", "replace")
    result = zpracuj(binding["platform"], binding["query"], binding["parameters"], binding["command"],
                     binding["rc"], binding["tables"], text, identita(root, binding))
    return {"binding": binding, "id": row["path"],
            "input": {"bytes": len(data), "path": row["path"], "sha256": row["sha256"]}, **result}


# --------------------------------------------------------------------------- hranice

def mutace(text: str):
    lines = text.splitlines(keepends=True)
    yield "zkraceny", text[: len(text) * 3 // 5]
    yield "prazdny", ""
    garbage = "\x00\x1b[31m???? neznamy radek 0xFF ####\n"
    yield "vadny", (lines[0] if lines else "") + garbage + "".join(lines[1:])
    yield "tajemstvi", text.rstrip("\n") + "\n" + SYNTETICKE_RADKY


def hranice(root: Path, zaznamy: list[dict]) -> list[dict]:
    from netops_helper.query_catalog import READ_QUERIES
    by_platform: dict[str, list[dict]] = defaultdict(list)
    for item in zaznamy:
        if item["status"] == "ok" and item["input"]["bytes"] > 0:
            by_platform[item["binding"]["platform"]].append(item)
    cases = []
    for profile in sorted(by_platform):
        chosen, seen = [], set()
        for item in sorted(by_platform[profile], key=lambda i: (not i["binding"]["tables"], not i["query_path"].get("available"),
                                                                   i["binding"]["query"],
                                                                   i["input"]["path"])):
            if item["binding"]["query"] not in seen and len(chosen) < HRANICE_NA_PLATFORMU:
                seen.add(item["binding"]["query"])
                chosen.append(item)
        for item in chosen:
            b = item["binding"]
            text = (root / item["input"]["path"]).read_bytes().decode("utf-8", "replace")
            variants = list(mutace(text))
            refusal_text, refusal_rc = ODMITNUTI_ZARIZENI.get(profile, ("% Invalid input detected at '^' marker.\n", 1))
            variants.append(("zamitnuty_zarizenim", refusal_text))
            for variant, mutated in variants:
                rc = refusal_rc if variant == "zamitnuty_zarizenim" else b["rc"]
                out = zpracuj(profile, b["query"], b["parameters"], b["command"], rc, b["tables"], mutated,
                              identita(root, b))
                cases.append({
                    "binding": {**{k: b[k] for k in ("command", "parameters", "platform", "query", "tables")},
                                "rc": rc},
                    "id": f"{profile}/{b['query']}/{variant}",
                    "input": {"base_path": item["input"]["path"], "base_sha256": item["input"]["sha256"],
                              "bytes": len(mutated.encode()), "sha256": sha_bytes(mutated.encode()),
                              "transformation": variant},
                    **out,
                })
            # zamítnutý požadavek: politika odmítne parametr, který cíl nemá zapsaný
            query = READ_QUERIES[profile][b["query"]]
            if query.slots:
                try:
                    from netops_helper import read_policy
                    read_policy.render_read_query(profile, b["query"], dict(b["parameters"]), {})
                    refusal = None
                except ValueError as exc:
                    refusal = str(exc)
                case = {"binding": {k: b[k] for k in ("command", "parameters", "platform", "query", "tables")},
                        "id": f"{profile}/{b['query']}/zamitnuty_pozadavek",
                        "input": {"base_path": item["input"]["path"], "base_sha256": item["input"]["sha256"],
                                  "transformation": "zamitnuty_pozadavek"},
                        "policy": {"allowed": refusal is None, "command": None, "refusal": refusal}}
                case["output_sha256"] = sha_obj(case)
                cases.append(case)
    return sorted(cases, key=lambda c: c["id"])


# --------------------------------------------------------------------------- klasifikace a souhrn

_SYNTETICKE = re.compile(r"(?i)\b(?:synthetic|syntetick\w*|hand-?written|reconstructed)\b")


def zminka_syntetiky(root: Path, path: str) -> bool:
    """PROVENANCE či README ve složce vstupu (nebo nad ní) zmiňuje syntetický obsah; jen informativní příznak."""
    folder = (root / path).parent
    for _ in range(3):
        for name in sorted(os.listdir(folder)):
            if name.endswith(".md") and ("PROVENANCE" in name or name == "README.md"):
                if _SYNTETICKE.search((folder / name).read_text(errors="replace")):
                    return True
        if folder.name == "fixtures":
            break
        folder = folder.parent
    return False


def klasifikuj(root: Path, rows: list[dict]):
    dukazy = sber_dukazy(root, rows)
    by_source: dict[str, list[dict]] = defaultdict(list)
    for entries in dukazy.values():
        for entry in entries:
            by_source[entry["source"]].append(entry)
    vstupy, zaznamy = [], []
    for row in rows:
        path = row["path"]
        base = {"bytes": row["bytes"], "component": komponenta(path), "path": path, "sha256": row["sha256"]}
        binding, problem = sestav_vazbu(root, row, dukazy.get(path, []), by_source)
        if binding is not None:
            zaznam = zaznam_vstupu(root, row, binding)
            zaznamy.append(zaznam)
            vstupy.append({**base, "binding": binding, "output_sha256": zaznam["output_sha256"], "replayable": True})
            continue
        if problem is None:
            if "/fixtures/docs/" in path:
                code, detail = "dokumentacni_vstup", {}
            elif komponenta(path) != "helper":
                code, detail = "bez_vazby_mimo_helper", {}
            else:
                code, detail = "bez_vazby_helper", {}
        else:
            code, detail = problem
        vstupy.append({**base, "detail": detail, "provenance_synthetic": zminka_syntetiky(root, path),
                       "reason": DUVODY[code], "reason_code": code, "replayable": False})
    return vstupy, zaznamy


def souhrn(vstupy: list[dict], zaznamy: list[dict], cases: list[dict], pocty: list[dict]) -> str:
    total = len(vstupy)
    yes = [v for v in vstupy if v["replayable"]]
    no = [v for v in vstupy if not v["replayable"]]
    reasons = Counter(v["reason_code"] for v in no)
    per_comp = defaultdict(Counter)
    for v in vstupy:
        per_comp[v["component"]]["ano" if v["replayable"] else "ne"] += 1
    per_platform = Counter(v["binding"]["platform"] for v in yes)
    per_state = Counter(z["status"] for z in zaznamy)
    expected = {row["suite"].lower(): int(row["out"]) for row in pocty if row["suite"] in ("Core", "Helper", "Auditor", "Admin")}
    lines = [
        "# Souhrn záznamů výstupů NetOps 1.0.23",
        "",
        "Soubor generuje `release/tests/support/parity_record.py`; ručně se neupravuje.",
        "",
        f"Soupis má {total} souborů `.out`, SHA-256 všech bajtů souhlasí se soupisem.",
        "",
        f"- **Přehratelné: {len(yes)}.** Mají strojově čitelnou vazbu na platformu, dotaz, parametry, "
        "schéma (tabulky parseru) a stav (rc) a prošly skutečným Helperem.",
        f"- **Nepřehratelné: {len(no)}.** Důvod je u každého vstupu v `vstupy.json` (`reason_code`, `reason`, `detail`).",
        f"- Hraniční případy (zkrácený, prázdný, vadný, zamítnutý): {len(cases)}.",
        "",
        "## Nepřehratelné podle důvodu",
        "",
        "| Kód | Počet | Důvod |",
        "|---|---:|---|",
    ]
    for code, count in sorted(reasons.items(), key=lambda i: (-i[1], i[0])):
        lines.append(f"| `{code}` | {count} | {DUVODY[code]} |")
    synth = sum(1 for v in no if v.get("provenance_synthetic"))
    lines += ["", f"U {synth} nepřehratelných vstupů zmiňuje PROVENANCE nebo README složky syntetický obsah "
              "(příznak `provenance_synthetic`; informativní, důvod vyřazení se tím nemění)."]
    missing = Counter(", ".join(v["detail"].get("chybi", [])) for v in no if v["reason_code"] == "vazba_neuplna")
    if missing:
        lines += ["", "### Neúplná vazba: co manifest nedokládá", "", "| Chybí | Počet |", "|---|---:|"]
        lines += [f"| {key} | {count} |" for key, count in sorted(missing.items())]
    lines += ["", "## Podle sady", "", "| Sada | V soupisu | Přehratelné | Nepřehratelné |", "|---|---:|---:|---:|"]
    for comp in sorted(per_comp):
        c = per_comp[comp]
        shoda = "" if expected.get(comp) in (None, c["ano"] + c["ne"]) else " (NESOUHLASÍ s pocty.tsv)"
        lines.append(f"| {comp} | {c['ano'] + c['ne']}{shoda} | {c['ano']} | {c['ne']} |")
    lines += ["", "## Přehratelné podle platformy", "", "| Platforma | Případů |", "|---|---:|"]
    for platform, count in sorted(per_platform.items()):
        lines.append(f"| {platform} | {count} |")
    lines += ["", "## Zaznamenaný stav přehratelných případů", "", "| Stav | Případů |", "|---|---:|"]
    for state, count in sorted(per_state.items()):
        lines.append(f"| {state} | {count} |")
    path_yes = sum(1 for z in zaznamy if z["query_path"].get("available"))
    lines += ["", "## Zaznamenané vlastnosti", "",
              f"- Cestou dotazu `read_visibility.ssh_read` s náhradním transportem (standardní i přísný režim) prošlo "
              f"{path_yes} případů; {len(zaznamy) - path_yes} nemá v manifestu zachycení `show version` téhož zařízení, "
              "identita se nedoplňuje a u nich je `query_path.available=false` (platí politika, maskování, stav, "
              "odmítnutí a tabulkový parser).",
              f"- Maskování změnilo výstup u {sum(1 for z in zaznamy if z['masking']['changed'])} případů.",
              f"- Parser vrátil úplné pokrytí u {sum(1 for z in zaznamy if z['parse'] and all(p.get('complete') for p in z['parse']))} "
              f"z {sum(1 for z in zaznamy if z['parse'])} případů s tabulkovým parserem; "
              f"{sum(1 for z in zaznamy if not z['parse'])} dotazů tabulkový parser nemá (zaznamenán stav, odmítnutí a maskování).",
              f"- Odmítnutí zařízením zachytilo {sum(1 for z in zaznamy if z['refusal']['refused'])} případů.", ""]
    return "\n".join(lines)


def over_tajemstvi(root_out: Path) -> list[str]:
    hits = []
    for path in sorted(root_out.rglob("*")):
        if path.is_file():
            text = path.read_text(errors="replace")
            if TAJEMSTVI.search(text) or re.search(r'"secret_in_(?:masked|text)": true', text):
                hits.append(str(path))
    return hits


def hlavni(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--root", default=str(Path(__file__).resolve().parents[3]))
    parser.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    root, out = Path(args.root), Path(args.out)
    sys.path[:0] = [str(root / "src")] + [str(p / "src") for p in sorted((root / "components").iterdir())]
    rows = nacti_soupis(root)
    with (root / POCTY).open(newline="") as handle:
        pocty = list(csv.DictReader(handle, delimiter="\t"))
    vstupy, zaznamy = klasifikuj(root, rows)
    cases = hranice(root, zaznamy)
    out.mkdir(parents=True, exist_ok=True)
    meta = {"fixtures_sha256": {name: sha_bytes((root / FIXTURES / name).read_bytes())
                                for name in ("out-soupis.tsv", "pocty.tsv")},
            "normalizovana_pole": list(NORMALIZOVANA_POLE), "verze_zaznamu": VERZE_ZAZNAMU}
    soubory = {
        "vstupy.json": {"meta": meta, "vstupy": sorted(vstupy, key=lambda v: v["path"])},
        "zaznamy.json": {"meta": meta, "zaznamy": sorted(zaznamy, key=lambda z: z["id"])},
        "hranice.json": {"meta": meta, "pripady": cases},
    }
    for name, obj in soubory.items():
        (out / name).write_text(kanon(obj))
    (out / "SOUHRN.md").write_text(souhrn(vstupy, zaznamy, cases, pocty))
    hits = over_tajemstvi(out)
    if hits:
        print("TAJEMSTVI V ZAZNAMECH:", *hits, sep="\n  ", file=sys.stderr)
        return 3
    print(f"vstupu={len(vstupy)} prehratelnych={len(zaznamy)} nepřehratelnych={len(vstupy) - len(zaznamy)} "
          f"hranic={len(cases)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(hlavni())
