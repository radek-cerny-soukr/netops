# Referenční vstupy NetOps 1.0.23

Vydání [486e505bd2154ee15f73da0628362705b5ebad63](https://github.com/radek-cerny-soukr/netops/tree/486e505bd2154ee15f73da0628362705b5ebad63).
Dne 2026-12-15 UTC vrátily anonymní dotazy na seznamy artefaktů
[CI 49432182525](https://api.github.com/repos/radek-cerny-soukr/netops/actions/runs/49432182525/artifacts)
a [RC 49432182497](https://api.github.com/repos/radek-cerny-soukr/netops/actions/runs/49432182497/artifacts)
HTTP 200 a 12 a 18 položek se shodným zdrojovým commitem.
Stažení reportů vyžaduje token, který nebyl k dispozici. ID a počty případů
z běhů CI a engine proto chybějí. Sady se znovu nespouštěly.

`pocty.tsv` přebírá náhradní statický soupis z tabulky „Počty pro přejímku“
v inventuře plánu 1.0.24. V devíti sadách je 1 054 souborů `test_*.py`,
16 759 definic funkcí a metod `test_*` včetně async a 2 205 souborů `.out`.
Řádek „tests přímo“ nezahrnuje podadresáře. Parametrizace, generované
případy, podtesty a přeskočení mohou při běhu počty změnit.

`out-soupis.tsv` uvádí cestu od kořene repozitáře a SHA-256 původních
bajtů každého sledovaného souboru `.out` v pořadí `git ls-files -z '*.out'`.
Strom Git pro `components` má ID `add81f08d5d379300d7de7bb520c2d64d24f209c`.
Soupis zahrnuje i dokumentační a syntetické vstupy. Počet přehratelných
případů z něj nelze určit.

Kontrola z kořene stromu vydání s přidanými soupisy

```sh
dir=release/tests/fixtures/parita-1.0.23
sha256sum "$dir"/*.tsv
awk -F '\t' 'NR > 1 {print $2 "  " $1}' "$dir/out-soupis.tsv" | sha256sum --check --quiet
```

```text
0e5620e46bcc3f6da654c7b15cf6e2e78e413ae80b353cdd7c22635c745bb793  out-soupis.tsv
6d9d469997dca0f78617e4638ca3340a6af48178e2514ba948660c6395cb55b4  pocty.tsv
```
