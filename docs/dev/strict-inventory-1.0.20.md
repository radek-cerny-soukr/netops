# Inventura allowlistů 1.0.17 pro `disclosure=strict` (NetOps 1.0.20)

> Development record in Czech. This historical inventory describes the released 1.0.17 allowlists and the released 1.0.19 standard redaction and storage. File and line references point to the 1.0.17 and 1.0.19 sources and are not kept up to date. For the implemented 1.0.20 behaviour, see [Disclosure modes](../security/disclosure-modes.md).

Statická inventura, jen čtení kódu (`git show`, `git grep`, čtení souborů a `ast.parse` zdrojů katalogu), bez spouštění produktu. Odkazy `v1.0.17:cesta:řádek` platí pro `git show v1.0.17:cesta` (tag `v1.0.17`), odkazy bez prefixu pro zdroj 1.0.19.

Zkratky cest: `H17` = `v1.0.17:components/netops-helper/src/netops_helper`, `H` = `components/netops-helper/src/netops_helper`, `C` = `components/netops-core/src/netops_core`.

## 0. Shrnutí

1. **Kde allowlisty 1.0.17 byly.** Jsou to *konfigurační proudové redaktory* Helperu pro `config_read`, `config_diff`, `config_drift`, `config_backup`, retained reads a baseline. Mají vlastní soubor na platformu. Kromě nich existují tři menší případy:
   - Ruckus Unleashed: allowlist sekcí `show config`. Používá ho i `ssh_read config_settings`.
   - Fabric Engine: projekce (allowlist sloves).
   - FortiOS/FortiADC: allowlist polí (JSON politiky).

   Ostatní dotazy `ssh_read` v 1.0.17 žádný allowlist neměly, jen redakční řetěz (viz 1.9).
2. **Marker není jeden.** Každá platforma má svůj řetězec (viz 1.1). Uložené záznamy v1 nesou přesné řetězce z tabulky a strict pohled 1.0.20 je používá také.
3. **Akce pravidel.** 1.0.17 má jen tyto akce: *keep* (řádek zcela odpovídá gramatice a projde kontrolou tajemství), *hide* (celý řádek → marker), *refuse stream*, *withhold section* (Ruckus) a *hodnotu po polích* (FortiOS/FortiADC). **Akci `keep-if-masked` 1.0.17 nemá.** Řádek s tajemstvím se v 1.0.17 skrýval celý. 1.0.20 tuto akci nezavedla: řádek, který allowlist ponechá, ale nese placeholder standardní redakce, se skryje celý. Výjimkou jsou tabulky polí FortiOS/FortiADC, kde maskovaná hodnota zůstane na místě.
4. **Fabric Engine tabulku měl** (viz 1.8). Je to projekce JSONL s 109 slovesy a pravidly pro argumenty. 1.0.20 ji používá pro `ssh_read` `snapshot` a `snapshot_vlan`.
5. **FortiOS/FortiADC: 1.0.17 skrývala víc než třídy tajemství 1.0.19**, i když ne záměrně, ale schématem polí. Konkrétní příklady jsou v sekci 2.
6. **Loader `security-modes.json` v 1.0.19 neznámý klíč netoleruje** (viz 4). Celý soubor se zahodí a nastane `config_error`.

## 1. Allowlisty 1.0.17 po platformách

### 1.1 Marker a přehled

| Platforma | Soubor (v1.0.17) | Přesný marker | Granularita | Zdroj politiky |
|---|---|---|---|---|
| Cisco IOS, IOS XE | `H17/config_cisco_ios.py` | `<UNVERIFIED:cisco-ios-opaque-line>` (:58) | řádek | gramatika v kódu (:88-179) |
| Cisco NX-OS | `H17/config_indented.py` | `<UNVERIFIED:cisco-nxos-opaque-line>` (:62) | řádek | gramatika v kódu (:123-279, :788-845) |
| Arista EOS | `H17/config_indented.py` | `<UNVERIFIED:arista-eos-opaque-line>` (:63) | řádek | gramatika v kódu (:165-206, :848-923) |
| Extreme EXOS | `H17/config_exos.py` | `<UNVERIFIED:exos-opaque-line>` (:32) | řádek | `verified_sentence` (:120-147) |
| Juniper Junos (display set) | `H17/config_junos_adapter.py` | `<UNVERIFIED:juniper-junos-opaque-line>` (:56) | řádek (diff: `<znaménko> marker`) | prefixy cest (:79-84, :195-208) |
| FortiOS | `H17/config_fortios.py`, `H17/configuration.py` | `<UNVERIFIED:unclassified-field>`, `<UNVERIFIED:unsupported-format>` (`configuration.py:489`), `edit <UNVERIFIED:unclassified-field>` (:838-841; `edit-name` je jen klíč pokrytí), `<REDACTED:credential#N>` pro tajná pole | hodnota atributu (`set <attr> …`) | `config-fortios-7.6.8.json`, `-8.0.2.json` |
| FortiADC | `H17/config_fortiadc.py`, `H17/configuration.py` | stejné jako FortiOS | hodnota atributu | `config-fortiadc-7.6.7.json` |
| Ruckus Unleashed | `H17/sanitize.py:1015-1044` | `[section withheld] <název sekce>` (konstanta `RUCKUS_CONFIG_WITHHELD`, :1020); u nepojmenovaného top-level řádku `[section withheld] setting` | blok nejvyšší úrovně | `RUCKUS_CONFIG_SECTIONS` |
| Fabric Engine (VOSS) | `H17/config_fabric_engine_adapter.py` | v JSONL argument `"[redacted]"` (:54, :68, :83) | záznam JSONL | `_PUBLIC_VERBS` (:13-28) |
| Linux, ZoneFlex | žádný allowlist | – | – | – |

Pozn.: `<UNVERIFIED:…>` se ve výstupu 1.0.17 serializuje jako text. Markery jsou součástí uložených záznamů v1. Test podmnožiny 1.0.20 proto přijímá jejich přesné řetězce, ne jen konstanty nové vrstvy.

### 1.2 IOS / IOS XE (`config_cisco_ios.py`)

- Docstring politiky je na :9-45. Kontexty jsou global, `interface`, `vlan`, neznámý stanza a crypto/key.
- **Globálně se zachovává jen** `version` (:88) a `hostname` (:89).
- **V `interface`** zůstává (:106-117, :161-179):
  - `description` (ASCII, ≤240 znaků);
  - `ip address A.B.C.D M.M.M.M` s platnou maskou;
  - `ipv6 address X/len`;
  - `shutdown`, `no shutdown`, `switchport`, `switchport mode access|trunk`;
  - `switchport access vlan N`;
  - `switchport trunk allowed vlan <seznam>`.
- **Ve `vlan`** zůstává jen `name <token>` (:117).
- Všechno ostatní je jeden marker na fyzický řádek. Neznámý globální příkaz otevře *opaque stanza* až do dalšího globálního `!` nebo `end` (:19-21).
- Rámce zůstávají (:68-85): `Building configuration...`, `Current configuration : N bytes` a echo příkazu.
- Banner, macro, crypto/key a otevřený úvozovkový blok se skrývají do skutečného konce (:22-29).
- Odsazený banner/macro nebo `menu` způsobí odmítnutí celého proudu (:26-32).
- Řádek, který by se zachoval, ale obsahuje zakázanou hodnotu (`forbidden`, tedy známé tajemství cíle), se skryje celý (:37, :637-641).

### 1.3 NX-OS a EOS (`config_indented.py`)

Strukturu určuje jen odsazení (NX-OS 2 mezery, EOS 3 mezery; :10-17). Řádek se interpretuje jen tehdy, když je jeho rodič ověřený kontext. Zachovává se (:18-27):

- `hostname`;
- `interface <jméno>` s podřádky `description`, `ip address` (prefix i maska), `ipv6 address`, `switchport…`, `no switchport`, `channel-group`, `mtu` (64-65535), `speed`, `duplex`, `shutdown`, `vrf`, `spanning-tree …` (:140-163, :262-279);
- `vlan <seznam>` s `name`;
- `vrf context` (NX-OS) / `vrf instance` (EOS) se statickými trasami;
- statické `ip route` a `ipv6 route` (:131-138);
- `router ospf|bgp` s `router-id`, `network`, `neighbor <ip> remote-as <asn>`, `address-family`;
- NX-OS `feature <x>`, globální `spanning-tree …`, `!` a prázdné řádky; EOS `end`.

EOS navíc zachovává (:165-206, :875-911):
- typované ACL (`ip|ipv6 access-list` + pravidla `permit|deny …`);
- prefix-listy;
- `route-map` s `match … prefix-list` a `set local-preference|metric|weight`;
- `management ssh|console|api http-commands` s `shutdown|idle-timeout`;
- `ip name-server`;
- sedm pevných lokálních příkazů (`_EOS_LOCAL_STATEMENTS`, :203-206);
- vazby `ip access-group` a `ip ospf area|cost|network`;
- řádky routeru `passive-interface`, `maximum-paths`, `redistribute connected|static`, `neighbor X activate|route-map`.

**Heuristika tajemství navíc (skrývá i povolené řádky; :91-107, :282-290, `_keep` :687-712):**
- podřetězce `password`, `secret`, `passphrase`, `cvauth`, `community`, `localizedkey`, `key-string`, `authentication-key`, `message-digest-key`;
- tokeny `key`, `auth`, `priv`, `md5`, `sha`;
- crypt hashe `$1$…$y$…` a Cisco typ 7.

Kvůli tomu 1.0.17 skryla i řádek, který žádné tajemství nenese. Příkladem je `description` obsahující slovo `auth` nebo `key`.

PEM, banner, EOS here-doc (`action bash`, `comment`) se skrývají jako blok. Jiný řádek s `-----BEGIN`/`-----END` odmítne proud (:33-40). NX-OS vyžaduje první řádek `!Command: show running-config` (:785-801). EOS vyžaduje globální `end` (:858-864).

### 1.4 EXOS (`config_exos.py`)

Ověřeny jsou jen tyto věty (`verified_sentence`, :120-147; docstring :7-21):

- `enable|disable ssh2|telnet` (:56);
- `create vlan <název> [tag N]`;
- `configure vlan <název> tag N`;
- `configure vlan <název> add|delete ports <porty> [tagged|untagged]`;
- `configure vlan <název> ipaddress <adresa> <maska>|<adresa/prefix>`;
- `enable|disable ipforwarding [vlan <název>]`;
- `enable|disable ports <porty>`;
- `configure ports <porty> auto|speed|duplex|max-frame-size …`.

Prázdné řádky se zachovávají. Cokoli jiného je `<UNVERIFIED:exos-opaque-line>`, včetně komentářů, UPM profilů, PEM bloků a víceřádkových úvozovek. Proud bez jediné ověřené věty se odmítne. Chybová hláška zařízení vrací celý výstup jako zadržený (:19-20, :36-40).

### 1.5 Junos (`config_junos_adapter.py`)

Capture je `show configuration | display set | no-more`, jeden příkaz na řádek. První řádek musí být `set version <release>` (:241-245). Povolená cesta za `set`/`deactivate` (`allowed()`, :195-208):

- `version` (přesně 2 slova);
- sekce `interfaces`, `vlans`, `routing-options`, `protocols`, `firewall`, `policy-options`, `routing-instances`, `chassis`, `multi-chassis`, `switch-options`, `forwarding-options`, `class-of-service`, `poe`, `ethernet-switching-options`, `virtual-chassis` (:79-81);
- `system` jen pro `host-name`, `domain-name`, `domain-search`, `time-zone`, `name-server`, `ntp`, `services`, `syslog`, `arp`, `processes` (:82-83);
- `system login user <jméno> uid|class|full-name` (přesně 6 slov, :84, :204-206).

Nepovoleno zůstává `root-authentication`, autentizace uživatelů, `snmp`, `security`, `access`/RADIUS/TACACS a `groups`. Navíc platí stejná heuristika tajemství jako u NX-OS/EOS (`safe_text`, :211-214): `## SECRET-DATA`, klíčová slova, hashe, `forbidden`.

`config_diff` s `rollback:N` používá stejné cesty a značí `<znaménko> marker` (:26-33, :297-317).

### 1.6 FortiOS a FortiADC (po hodnotách)

Mechanismus je v `H17/configuration.py:780-893` (zpracování řádku `set`), politika se sestavuje v `H17/config_fortios.py:67-101`. Politika (`FullConfigPolicy`) obsahuje čtyři množiny:

| Množina | FortiOS 7.6.8 | FortiOS 8.0.2 | FortiADC 7.6.7 |
|---|---|---|---|
| `fields` (veřejná pole: cesta, atribut) | 12 587 | 14 013 | 2 211 |
| `secret_fields` | 223 | 246 | 35 |
| `unverified_fields` | 7 | 7 | 3 |
| `edits` (sekce s viditelnými názvy `edit`) | 906 | 966 | 315 |

(Počty z JSON v `v1.0.17:components/netops-helper/src/netops_helper/config-*.json`.)

Akce na řádku `set <attr> <hodnota>` (`configuration.py:864-893`):

| Situace | Výsledek |
|---|---|
| Atribut je v `secret_fields` | `set <attr> <REDACTED:credential#N>` |
| Hodnota obsahuje zakázanou hodnotu (`_public_value`) | `set <attr> <REDACTED:credential#N>` |
| Atribut je v `unverified_fields` (prázdná hodnota zůstane `""`) | `set <attr> <UNVERIFIED:unsupported-format>` |
| Atribut není v `fields` | `set <attr> <UNVERIFIED:unclassified-field>` |
| Atribut je v `fields` | hodnota se zachová |
| `edit <název>` v sekci mimo `edits` | `edit <UNVERIFIED:unclassified-field>` (klíč pokrytí `edit-name`) |
| `set script` v `system auto-script` / `system automation-action` | nejdřív embedded CLI redakce; při nezdaru `<UNVERIFIED:unsupported-format>` |

`config_backup` skrýval navíc volné popisky (`alias`, `comment(s)`, `description`, `contact-info`, `location` u SNMP a wireless cest) jako tajná pole (`config_fortios.py:80-92`). Běžný `config_read` je viditelné nechával.

### 1.7 Ruckus Unleashed (`H17/sanitize.py:1014-1044`, `engine.py:2820-2826, 7294-7325`)

- Profil se jmenoval `ruckus_unleashed-allowlisted-1` (`H17/configuration.py:38`).
- Zachovává se jen **17 sekcí nejvyšší úrovně** (`RUCKUS_CONFIG_SECTIONS`, :1015-1019): Device IP Address, Country Code, Identity, NTP, Log, Bonjour Service, Telnet Server, FTP Server, IPv4 Management Interface, Management ACL, L2/MAC ACL, AAA, DHCP servers for DHCP relay agent, Static Route, SNMP Agent, SNMP Trap, SNMPV3 Agent. Plus top-level `Protocol Mode= …`.
- Jiná sekce je jeden řádek `[section withheld] <název>`.
- Řádky zachovaných sekcí prošly `redact_ruckus_secrets` (:983-1010, `RUCKUS_SECRET_LINE` :975). Štítek se slovy key/passphrase/psk/secret/password/community/token skrývá celý zbytek řádku jako `<REDACTED>`. Stav `Dynamic PSK = Enabled|Disabled` zůstává.
- Allowlist se použije v `config_read` pro Unleashed a v `ssh_read` dotazu `config_settings` (`engine.py:2824-2826`). Ostatní dotazy Unleashed (`show aaa all`, `show wlan` …) mají jen `redact_ruckus_secrets` bez allowlistu sekcí.
- **ZoneFlex** allowlist nemá (jen SNMP komunita `[REDACTED]`, `C17/ruckus_zoneflex_ssh.py:190`).
- Auditor má vlastní formát `ruckus-audit-v2` (zapisuje ho už od 1.0.18, od 1.0.23 se `ruckus-audit-v1` odmítá). Nejde o allowlist řádků.

### 1.8 Fabric Engine / VOSS – měl tabulku

`H17/config_fabric_engine_adapter.py`:

- Výstup je JSONL `{"line","kind","path","command","arguments"}` (:114-119), ne text s markery.
- `_PUBLIC_VERBS` (:13-28) je **109 literálních rodin příkazů**: `hostname`, `vlan create`, `vlan members`, `interface gigabitethernet`, `ip address`, `ip route`, `router ospf`, `router isis`, `snmp-server`, `username`, `ntp`, `i-sid`, … Příkaz mimo seznam se neemituje a počítá se jako `unparsed_lines` (:104-106).
- Argumenty (`_arguments`, :61-83): bez argumentů smí jen `shutdown`, `ip routing`, `ipv6 routing`. Typované argumenty mají `vlan create`, `vlan members`, `default-vlan-id`, `mtu`, `speed`, `duplex`, `ip|ipv6 address`. Ostatní argumenty jsou `["[redacted]"]`.
- Cesta (`_safe_path`, :38-58): názvy VRF, route-map, logical-isis, port-selector, application a ovsdb jsou `[redacted]`.
- Použití: `ssh_read` dotazy `snapshot`, `snapshot_vlan` (`H/fabric_engine_reads.py:181-186`).
- 1.0.19 publikuje **všechny** řádky (`H/config_fabric_engine_adapter.py:1-40`: neznámé řádky jako `"kind":"unparsed","text"`).
- 1.0.20 tuto projekci převzala pro `ssh_read` `snapshot` a `snapshot_vlan`. `config_read` Fabric Engine allowlist nemá a ve `strict` je maskovaný (`strict_coverage: none`).

### 1.9 Co 1.0.17 u `ssh_read` neměla

Allowlist řádků měl jen `config_settings` (Ruckus) a Fabric Engine `snapshot*` (viz výše). Konfigurační fragmenty `ssh_read` jiných platforem, tedy Junos `dns_resolvers`, `radius_servers`, `tacacs_servers`, `authentication_order`, `syslog_status` (`H/query_catalog/junos.py` `CONFIG_COMMANDS`), EOS/NX-OS/IOS `snmp*`, `aaa*`, `radius*`, `tacacs*`, a FortiOS dotazy `get`/`diagnose`/`show`, procházely jen redakčním řetězcem (`sanitize.py`). **Pro většinu těchto dotazů 1.0.17 allowlist neměla.** V 1.0.20 mají třídu `config`, kterou promítne gramatika konfigurace platformy (čtení, které gramatika neověří jako konfiguraci, se odmítne a každý řádek je marker), nebo `opaque` (viz [Visibility classes of ssh_read](../security/disclosure-modes.md#visibility-classes-of-ssh_read)).

## 2. FortiOS/FortiADC: co 1.0.17 skrývala nad rámec tříd tajemství 1.0.19

**1.0.17 skrývala i hodnoty, které nepatří do žádné třídy tajemství 1.0.19.**

Co 1.0.19 dnes dělá (`H/configuration.py:1357-1420`, docstring `_set`; `H/config_fortios.py:9-11`): maskuje jen hodnotu třídy tajemství, tedy `secret_fields`, `secret_names` (105 jmen FortiOS a 114 jmen FortiADC, které 1.0.17 neměla), SNMP komunitu, třídu `credential-attribute`, ENC, crypt hash, privátní klíč a známé tajemství cíle. „Každé jiné pole se publikuje, také pole, které politika nevypisuje (novější firmware)." Politika 1.0.17 zůstává v `H/config_fortios.py:128` (`_legacy_policy`) jen kvůli identifikátoru a čtení starých záznamů.

### 2.1 Konkrétní řádky, které 1.0.17 skryla a 1.0.19 ukáže

| # | Řádek | 1.0.17 | 1.0.19 | Doklad |
|---|---|---|---|---|
| 1 | FortiADC `config system interface` / `edit port1`: `set dedicate-to-mgmt`, `set flow-sniffer`, `set wccp`, `set promisc`, `set recv-seg-offload-override`, `set send-seg-offload-override`, `set lldp-reception`, `set lldp-transmission`, `set rxring`, `set txring` | `set <attr> <UNVERIFIED:unclassified-field>` | hodnota viditelná | živý export FortiADC-KVM 7.6.7 `tests/v1/fixtures/fortiadc_7_6_7_full_export.conf:66, 76-77, 85-91`. Atributy nejsou v `fields` politiky (ověřeno v `config-fortiadc-7.6.7.json`) ani v `secret_names`. |
| 2 | Tentýž export: `set protocol-type` (27×), `set http-large-recv` (3×), `set ssl-ciphers`, `set allow-ssl-versions`, `set virtual-server-l2-cache-timeout`, `set protocol` | skryto | viditelné | tentýž soubor: **84 hodnot polí `<UNVERIFIED:unclassified-field>` u 16 různých atributů, žádný není v `secret_fields` ani `secret_names` 1.0.19**; navíc tři názvy `edit` v `system health-check-script` |
| 3 | FortiOS `config switch-controller lldp-profile`: `set 802.1-tlvs …`, `set 802.3-tlvs …` | `<UNVERIFIED:unclassified-field>` (politika vypisovala chybný atribut `802`) | viditelné (`fields` 1.0.19 má `802.1-tlvs`, `802.3-tlvs`) | `tests/fixtures/fortios_policy_1_0_17/PROVENANCE.md`; rozdíl `fields` obou JSON |
| 4 | FortiOS `system automation-action`: `http-body`, `script`, `http-headers`/`form-data` `value`; `system auto-script` `script`; `switch-controller custom-command` `command`; `managed-switch` `switch-dhcp_opt43_key` | `<UNVERIFIED:unsupported-format>` | publikováno s maskovanými hodnotami tajemství uvnitř (`_free_text`, `_embedded_cli`) | `H17/configuration.py:874-891` vs `H/configuration.py:1371-1397` |
| 5 | FortiADC `load-balance content-rewriting` `header-value`; `security waf api-gateway-rule` / `attach-http-header` `http-header-value`; `system sdn-connector` `oci-cert` | `<UNVERIFIED:unsupported-format>` | totéž | `config-fortiadc-7.6.7.json` `unverified_fields` (3) |
| 6 | `edit <název>` v sekci mimo `edits` | `edit <UNVERIFIED:unclassified-field>` | viditelné | `H17/configuration.py:838-841` (`edit-name` je klíč pokrytí) |
| 7 | Libovolný atribut, který přidá novější firmware a není v JSON | skryto (fail-closed) | viditelné, pokud nemá jméno z `secret_names` | `config_fortios.py:9-11` (1.0.19) vs :9-11 (1.0.17) |
| 8 | `config_backup`: volné popisky `alias`, `comment`, `description`, `contact-info`, `location` (vybrané cesty) | skryto jako tajné pole | viditelné | `H17/config_fortios.py:80-92`; v 1.0.19 sdílí backup i čtení stejnou politiku (`docs/helper-configuration.md` ~302) |

**Opačný směr** (1.0.19 skrývá víc než 1.0.17, tedy podmnožina strict ⊆ standard tím nemůže selhat): `user fortitoken` / `activation-code` bylo v 1.0.17 veřejné pole. 1.0.19 ho maskuje (`H/config_fortios.py:112`, `RELEASED_PUBLIC_FIELDS`). Strict musí ponechat maskování, ne ukázat hodnotu.

### 2.2 Závěr a rozhodnutí 1.0.20

- Strict pro FortiOS/FortiADC se nerovná standardu: má zachovat skrytí 1.0.17.
- Přebytek standardu je **malý a měřitelný**:
  - U testovaných sestavení (7.6.8, 8.0.2, FortiADC 7.6.7) je to 7 + 3 formátově nejisté atributy plus pole, která politika nezná.
  - Ve vzorku živého exportu FortiADC s 8 041 řádky redaktor 1.0.17 označil 84 hodnot polí a tři názvy položek `edit` v `system health-check-script`.
  - Zbytek je skrytí vynucené firmwarovou odchylkou, ne cílená ochrana.
- **Data tabulek jsou v repozitáři:** `config-fortios-7.6.8.json`, `-8.0.2.json` a `config-fortiadc-7.6.7.json` (klíče `fields`, `edits`, `unverified_fields`). Pravidlo „`set <attr>` mimo `fields` → `<UNVERIFIED:unclassified-field>`" je chování 1.0.17. `scripts/extract_strict_allowlists.py` tabulky bere z tagu `v1.0.17` (v 1.0.19 se JSON nezměnil kromě 1 tajného pole `activation-code` a oprav `802` → `802.1-tlvs`/`802.3-tlvs`).
- **1.0.20** ve `strict` používá tabulky polí 1.0.17 se dvěma záměrnými rozdíly: `802.1-tlvs` a `802.3-tlvs` jsou viditelné a `activation-code` zůstává maskovaný (viz [FortiOS and FortiADC](../security/disclosure-modes.md#fortios-and-fortiadc)).

## 3. Standardní redakce 1.0.19

### 3.1 Tvar placeholderů (všechny varianty)

Verze schématu: `SECRET_CLASS_REDACTION_VERSION = 2` (`C/secret_classes.py:27`). Konstanta `REDACTION_VERSION = 1` (:26) označuje starší schéma.

| Placeholder | Kde vzniká | Odkaz |
|---|---|---|
| `<REDACTED>` | proudové redaktory IOS/XE, NX-OS, EOS (`cisco.REDACTED`), EXOS, Junos, VOSS (`MASK`); obecný řetěz Helperu; `schema_read`; Ruckus Auditor | `H/secret_syntax/cisco.py:48`, `exos.py:38`, `junos.py:36`, `voss.py:43`, `H/schema_read.py:19`, `H/sanitize.py:377, 395, 507`, `components/netops-auditor/src/netops_auditor/l1_ruckus.py:312` |
| `"<REDACTED>"` (v uvozovkách, uvozovky zůstávají) | JSON a CLI hodnoty v uvozovkách | `H/sanitize.py:932`, `H/proxy_sanitize.py:155-156` |
| `<REDACTED:credential#N>`, N ≥ 1 | FortiOS a FortiADC full profil (číslované v pořadí) | `H/configuration.py:350, 1124` |
| `<REDACTED:credential#0N>` | projekce uvolněného záznamu (`project_released`), číslo s úvodní nulou | `H/configuration.py:403-405, 534` |
| `[REDACTED]` | výsledná odpověď (response chain), `netops.redaction.redact` a výchozí `mask`; FortiADC `<REDACTED:credential#N>` se po response redakci mění na `[REDACTED]` | `src/netops/redaction.py` (`mask="[REDACTED]"`), `H/engine.py:1796`, `tests/v1/test_fortiadc_live_export.py:1-9` |
| `<PRIVATE-KEY-REDACTED>` | PEM privátní klíč | `H/sanitize.py:1237`, `H/proxy_sanitize.py:215` |
| `ENC <REDACTED>` | FortiOS/FortiADC `ENC` šifrovaná hodnota | `H/sanitize.py:726` |
| `NETOPS_REDACTED` | Linux auditor | `components/netops-auditor/src/netops_auditor/l1_linux.py:22` |
| `[REDACTED]` v SNMP komunitě ZoneFlex | ZoneFlex SSH vrstva | `C/ruckus_zoneflex_ssh.py:190` |

The Cisco and Junos secret grammars live in the Core plugins at `components/netops-core/src/netops_core/plugins/cs/disclosure/secret_syntax_cisco.py` and `components/netops-core/src/netops_core/plugins/ju/disclosure/disclosure/secret_syntax_junos.py`.

Placeholdery, které se nemají znovu maskovat (idempotence): `PLACEHOLDER_STARTS = ("[REDACTED]", "<REDACTED", "<redacted", "<vault-", "ENC <redacted")` (`C/secret_classes.py:1128`). Třída `own-mark` (:390) uvádí navíc `ENC <redacted-secret>` a `********`.

Není to placeholder, ale ve výstupu se vyskytuje:
- `<vault-secret:NAME>` je odkaz na trezor a zůstává.
- `user#xxxxxxxx` je pseudonym jména ze selhaného přihlášení (`netops_core.failed_login`, `pseudonym`). Není to skrytá hodnota.
- Staré záznamy v1 nesou markery z tabulky 1.1, tedy `<UNVERIFIED:…>`, `[section withheld] …`, `"[redacted]"`.

Platformní soubory 1.0.19 (`config_cisco_ios.py:48`, `config_indented.py:41`, `config_junos_adapter.py:59`, `config_exos.py:36`) mají `MARKER` = `<REDACTED>`. Allowlistový kód z 1.0.17 v nich **už není**. Zůstaly jen identifikátory `LEGACY_PROFILES` (`config_junos_adapter.py:71-73`) a `_legacy_policy` (FortiOS). **Extrakce tabulek musí proto jít z tagu `v1.0.17`.**

### 3.2 Čtecí nástroje vracející text zařízení

**Helper** (`H/server.py`, nástroje s `@mcp.tool`; řádky podle `def`):

| Nástroj | Řádek | Pozn. |
|---|---|---|
| `config_read` | 778 | text konfigurace, stránkovaný |
| `config_diff` | 805 | text rozdílu |
| `config_backup` | 337 | odpověď o záloze (`status`, `snapshot_id`) |
| `config_drift` | 349 | rozdíl dvou záloh |
| `ssh_read` | 522 | typovaný dotaz, stránka textu |
| `schema_read` | 718 | redigovaný report schématu |
| `fortios_diagnostics` | 554 | recepty `diagnose` |
| `switch_read` | 838 | čtení přepínače |
| `network_overview` | 276 | souhrn z čtení |
| `triage_health`, `triage_routing`, `triage_vpn`, `triage_flow`, `triage_slb`, `triage_nxos_path`, `triage_port` | 631, 653, 661, 645, 822, 638, 929 | citují čtení a výňatky |
| `wifi_triage`, `wifi_clients`, `wifi_aps_live`, `wifi_rogue` | 668, 677, 686, 709 | text z Wi-Fi kontroléru |
| `firewall_policy_hits`, `fortiswitch_overview`, `vpc_compare`, `locate_endpoint`, `topology`, `client_inventory` | 694, 702, 895, 905, 367, 386 | strukturované odpovědi |
| `history_capture`, `history_changes` | 295, 313 | tabulkové řádky z úložiště |
| `snmp_get`, `snmp_walk`, `sftp_stat`, `ftp_list` | 730, 742, 755, 762 | hodnoty SNMP a výpisy |
| `dns_probe`, `tcp_probe`, `icmp_probe`, `tls_probe` | 489-510 | sondy, ne konfigurace |

Text zařízení vracejí hlavně `config_read`, `config_diff`, `config_backup`, `config_drift`, `ssh_read`, `schema_read`, `fortios_diagnostics`, `switch_read`, `history_*` a stránkování retained reads. 1.0.20 určuje projekci každého z těchto nástrojů (viz [Other Helper tools](../security/disclosure-modes.md#other-helper-tools)).

**Auditor** (`components/netops-auditor/src/netops_auditor/mcp_server.py`): `audit_collect` (:308), `audit_status` (:334), `list_rules` (:355), `rule_detail` (:366), `list_findings` (:377), `findings_summary` (:409), `finding_detail` (:442), `compare` (:457), `schema_report` (:465). Text zařízení nesou `evidence` ve findings (`findings.py:49, 70`), `finding_detail`, `list_findings`, `compare`, `schema_report` a `audit_collect`.

### 3.3 Typy uložených záznamů a umístění

| Záznam | Umístění | Odkaz |
|---|---|---|
| **Retained read** (běžné čtení, FortiOS, FortiADC šifrovaně) a **backup** | adresář `config-history/<target>/`: `<snapshot_id>-<hash>.json`, šifrovaná historie FortiADC (s klíčem `NETOPS_FORTIADC_BACKUP_KEY_FILE`) `<snapshot_id>-<hash>.aesgcm`; `snapshot_id` už začíná `cfg_`. Kořen: `NETOPS_CONFIG_HISTORY_DIR` nebo `<adresář NETOPS_HELPER_AUDIT_PATH>/config-history` | `H/history/store.py:126-132`, `H/configuration.py:2568-2580`, `docs/helper-configuration.md:288-320` |
| **Baseline** (`approve_baseline`) | `config-baselines/<hash>.json` v `NETOPS_CONFIG_BASELINE_DIR` nebo vedle audit cesty | `H/configuration.py:2205-2214` |
| **Snapshot tabulkových řádků** (`history_capture`, normalizované řádky) | `/var/lib/netops/helper/history/targets/<target id>/<kind>[@<serial>]/<UTC>-<snapshot id>-<status>.json.gz`, retence 90 dní, rozpočet 2 GiB | `H/history/store.py:3-8, 55-60` |
| **Page cache** a cache čtení | v paměti Helperu (4 záznamy na cíl, 16 celkem, TTL 24 h u konfigurací, 120 s u `ssh_read`), restart je zahodí | `docs/helper-configuration.md:275-277`, `components/netops-helper/docs/tools.md:212` |
| **Záloha** | je to záznam typu backup v `config-history` (výše); FortiADC šifrovaná klíčem `NETOPS_FORTIADC_BACKUP_KEY_FILE` | `docs/helper-configuration.md:5, 288-320` |
| **Auditor run + findings (evidence)** | SQLite `NETOPS_AUDITOR_STORE`; tabulka `runs` má `snapshot_sha256`, `snapshot_source`. Sebraný snapshot drží kolekce jen v paměti | `components/netops-auditor/src/netops_auditor/mcp_server.py:38`, `store.py:34-35, 102` |
| **Importovaný Auditor snapshot** (`auditor import-snapshot`) | `/var/lib/netops/auditor/inputs/<name>.conf` (soubor 0600 uživatele Auditoru); 1.0.20 k němu zapisuje `<name>.conf.disclosure.json` | `src/netops/auditor_inputs.py`, `docs/quickstart-1.0.md` (Private snapshot and policy files) |
| **Plány Admina, audit** | mimo rozsah (Admin) | – |

Záznamy nesou `redaction_version` a identifikátor profilu. Záznam bez pole je verze 1 (`docs/security/redaction-versions.md`, pravidlo 1). Záznamy verze 1 (FortiOS/FortiADC z 1.0.17, Ruckus v1, Junos `…-full-1`) mají v uloženém textu markery z tabulky 1.1. Strict projekce nad nimi tedy může být prostý průchod. Uložený Auditor snapshot nese maskování svého vydání (`redaction-versions.md`, pravidlo 5).

## 4. Loader `security-modes.json` v 1.0.19: neznámý klíč

Odpověď: **netoleruje.** Neznámý klíč způsobí `config_error`.

- `DOCUMENT_KEYS = {"schema", "devices", "admin_gate_accept", *AXES}` a `AXES = {"admin_gate": …}` (`C/security_modes.py:41-45`).
- `validate()` (`:164-170`): `unknown = set(document) - DOCUMENT_KEYS` → `ConfigError("unknown keys: disclosure")`.
- V `devices.<jméno>` (`:186-189`) stejně: `ConfigError("devices entry has unknown keys: …")`. Povolené jsou jen osy a `reason`.
- `load()` (`:251-264`) chybu zachytí a vrátí `Config(None, digest, "security-modes.json: …", True)`. `resolve()` (`:284-308`) pak při `config.error` použije výchozí hodnoty os (`admin_gate=enforce`, zdroj `default`) a přidá `config_error`. Čtení fungují dál (modul docstring :9-10).
- **Důsledek pro soubor režimů čtený verzí 1.0.19:** soubor s klíčem `disclosure` se zahodí **celý**. Ztratí se i `admin_gate: warn`, výjimky zařízení a `admin_gate_accept`, takže Admin jede v `enforce`. Je to bezpečný směr (přísnější), ale mění chování. Platí i pro klíč `disclosure` v `devices.*`. 1.0.20 proto nabízí `mode set --clear-axis disclosure`. Stav, na kterém startovala 1.0.20, ale 1.0.19 odmítne už kontrolou verze produktu; návrat k 1.0.19 vede přes zachovanou instanci 1.0.19 (viz [Return to 1.0.19](../security/security-modes.md#return-to-1019)).
- Samotné čtení souboru bez klíče `disclosure` (upgrade 1.0.19 → 1.0.20) problém nemá. Klíč `disclosure` se zapíše jen příkazem, např. `mode set --disclosure standard`, takže upgrade-notes stačí popsat tento případ.

## 5. Odhad: dotazy `ssh_read` katalogu 1.0.19 podle povahy výstupu

**Metoda.** Statický průchod `ast` nad `components/netops-helper/src/netops_helper/query_catalog/*.py`. U každého `Query(...)` a `SequenceQuery(...)` je klíč slovníku a příkaz. Dotaz je počítán jednou na (platforma, klíč). Třídění je heuristické (regulární výrazy nad klíčem a příkazem), ne ruční revize:

- **log**: příkaz nebo klíč s `log`, `logging`, `syslog`, `messages`, `journalctl`, `dmesg`, `event`, `tech-support`, `crash`;
- **config**: `running-config`, `show config…`, `display set|xml`, `show full-config`, `show snmp`, `aaa`, `tacacs`, `radius`, ACL/prefix-list/route-map, crypto, `show` v FortiOS (konfigurační větev), pevné `CONFIG_COMMANDS` Junos;
- **free**: volný nebo smíšený text: `version`, `inventory`, `license`, `environment`, `ping`, `traceroute`, `users`, `top`/`ps`, `cat`, `debug`, `certificate`, `firmware`, `description` (popisy), `fqdn`, `dns cache`, `hostname`, `uname`;
- **facts**: zbytek, tedy tabulky a stavy (rozhraní, trasy, ARP/MAC, LLDP/CDP, VLAN, BGP/OSPF/IS-IS, STP, LACP/MLAG, čítače, optika, PoE, sezení, DHCP, multicast, HA, SD-WAN, VPN stav, Wi-Fi klienti).

Katalog je rozdělený po souborech. Cisco (`cisco.py`) sdílí slovníky mezi IOS, IOS XE a NX-OS přes rozbalení. Proto jsou IOS a IOS XE ve dvou skupinách a součty jsou přes unikátní (skupina, klíč), ne přes profily. Dokumentace 1.0.17 uvádí „1 297 šablon přes 13 profilů" (`docs/helper-configuration.md:1153`). Moje unikátní počty jsou nižší, protože profily sdílejí dotazy.

| Platforma | Dotazů | facts | config | log | free |
|---|---:|---:|---:|---:|---:|
| Arista EOS | 138 | 108 | 12 | 4 | 14 |
| Cisco NX-OS | 106 | 80 | 12 | 2 | 12 |
| Cisco IOS/IOS XE (sdílené) | 105 | 80 | 8 | 0 | 17 |
| Cisco IOS XE (specifické) | 65 | 50 | 5 | 0 | 10 |
| Extreme EXOS | 100 | 83 | 11 | 3 | 3 |
| Extreme Fabric Engine (VOSS) | 97 | 81 | 10 | 3 | 3 |
| FortiOS | 158 | 129 | 0 | 7 | 22 |
| FortiADC | 43 | 37 | 0 | 3 | 3 |
| Juniper Junos (COMMON + ELS + SRX) | 109 | 85 | 6 | 3 | 15 |
| Linux (včetně overview) | 20 | 14 | 0 | 1 | 5 |
| Ruckus Unleashed | 24 | 18 | 2 | 2 | 2 |
| Ruckus ZoneFlex | 8 | 6 | 0 | 1 | 1 |
| **Celkem** | **973** | **771** | **66** | **29** | **107** |

**Jak číst čísla:**
- `facts` je **horní odhad** (≈79 %). Heuristika je pro „facts" shovívavá:
  - Některé tabulky nesou volný text (popisy rozhraní, LLDP system description, popisy sousedů BGP) nebo tajemství v popisu.
  - `systemctl status` (Linux `service_status`) obsahuje i poslední řádky logu.
  - `ss -lntup` nese názvy procesů.
- 1.0.20 zařadila dotaz do `facts` až po ověření fixtures (žádný zásah třídy tajemství a žádný volný text mimo vyjmenované popisy).
- FortiOS má `config = 0` jen proto, že dotazy `get`/`diagnose` neprocházejí `show`. `show system interface` a `show system virtual-switch` (`interface_vlan_ids`, `local_switch_vlans`) jsou ve skutečnosti konfigurační a heuristika je dala do `free`.
- Linux nemá žádný konfigurační dotaz v mém třídění. `cat /proc/...` a `uname` jsou `free`.
- Z konfiguračních dotazů mají v 1.0.17 allowlist jen Ruckus `config_settings` a VOSS `snapshot`/`snapshot_vlan` (viz 1.9). Ostatní konfigurační dotazy (EOS/IOS/NX-OS ACL, AAA, SNMP, Junos `CONFIG_COMMANDS`) allowlist 1.0.17 neměly; jejich třídu v 1.0.20 popisuje 1.9.

## 6. Poznámky a rozhodnutí 1.0.20

1. **Akce `keep-if-masked` v 1.0.17 neexistuje** (viz Shrnutí 3). Tabulky 1.0.17 rozhodují o celém řádku nad **neredigovaným** textem a o řádku s tajemstvím neříkají nic (skryl se). 1.0.20 proto řádek s placeholderem standardní redakce skryje celý (např. `snmp-server community <REDACTED> RO`); výjimkou jsou tabulky polí FortiOS/FortiADC. Strict zůstává podmnožinou standardu.
2. **Fabric Engine měl tabulku** (viz 1.8). 1.0.20 ji používá pro `snapshot` a `snapshot_vlan`; `config_read` Fabric Engine je ve `strict` maskovaný.
3. **Heuristika tajemství** 1.0.17 u NX-OS, EOS a Junos skrývala i řádky bez tajemství (slova `key`, `auth`, `priv`, `md5`, `sha` v tokenech, např. v `description`). 1.0.20 ji v gramatikách těchto platforem zachovává. Allowlist IOS 1.0.17 slovní heuristiku neměl, skrýval jen známá tajemství cíle.
4. **Marker.** 1.0.17 má šest různých řetězců `<UNVERIFIED:…>` (viz 1.1) a Ruckus používá `[section withheld]`. Strict 1.0.20 je převzal a test podmnožiny a idempotence s nimi počítá, protože záznamy v1 je obsahují.
5. **Rozsah nástrojů.** `schema_read`, `fortios_diagnostics`, `switch_read` a `history_capture`/`history_changes` vracejí text zařízení také (viz 3.2); 1.0.20 je promítá.
6. **Strict u `ssh_read` třídy `config`**: allowlist 1.0.17 existuje jen pro 3 dotazy (viz 1.9). Ostatní konfigurační dotazy promítá 1.0.20 gramatikou konfigurace platformy, nebo je maskuje jako `opaque`.
7. **Katalog.** Počty podle skupin v souborech jsou nižší než „1 297 šablon / 13 profilů" z dokumentace 1.0.17 (sdílené slovníky). Počty pro vydání se počítají přes profily katalogu (`READ_QUERIES`), ne přes soubory.
8. **Konstanta `REDACTION_VERSION = 1`** v `C/secret_classes.py:26` vedle `SECRET_CLASS_REDACTION_VERSION = 2` může svádět při čtení kódu. Nezaměňovat ji s verzí vrstvy `strict_layer`.
9. **Auditor snapshoty.** Běhy a nálezy jsou v SQLite úložišti; sebraný snapshot drží kolekce jen v paměti; importované snapshoty leží v `/var/lib/netops/auditor/inputs/` (viz 3.3).
