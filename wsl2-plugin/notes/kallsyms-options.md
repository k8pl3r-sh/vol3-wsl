# Générer l'ISF depuis le dump — Voie A **résolue** ✅

But : produire le **System.map (kallsyms)** — dernier maillon manquant pour un ISF
**100 % dump-only**. (Le BTF et la bannière sont déjà carvés in-process par
`windows.wsl2profile`.)

## Voie A — carveur pur-Python, dep-free ← **FONCTIONNE**

`tools/carve_kallsyms.py <guest.raw> System.map` décode kallsyms sans aucune
dépendance. Validé contre l'oracle pakunoda : **115934/115943 symboles à l'adresse
exacte (99,99 %)**. 186385 lignes (186378 symboles kallsyms + 7 symboles de tables
synthétisés).

### Layout kallsyms réel (noyau 6.6 x86-64, base-relative + absolute-percpu)

Ordre en mémoire (adresses croissantes) — c'était l'inverse de l'hypothèse initiale :

```
num_syms | names | markers | [seqs_of_names] | token_table | token_index |
offsets[num_syms] (s32) | relative_base (u64)
```

- `token_index` fait **toujours** 256×u16 = 512 o → `offsets` commence à `ti+512`.
- `relative_base` (u64 noyau) est juste après `offsets` → à `offsets + 4*num_syms`.
- `num_syms` est juste avant `names` ; la chaîne `linux_banner` est placée juste
  avant `num_syms` (ancre fiable, mais **plusieurs copies** de la bannière dans le
  dump — seule celle qui jouxte `num_syms` décode).

### Bugs corrigés cette session

1. **`find_token_anchor`** : le scan `find(b"\x00\x00")` avançait `pos = j+2`
   (verrouillé en parité) et sautait l'offset exact du `token_index` (qui débute
   par `idx[0]=0`, un `\x00\x00`, précédé du run de zéros de `token_table`).
   → `pos = j+1` teste chaque offset. Trouve `token_index @ 0x33780c5c8`.
2. **`find_symbol_tables`** : réécrit pour le vrai layout (offsets/relative_base
   **après** `token_index`, pas avant `num_syms`). Ancrage `num_syms`/`names` via
   `linux_banner`, confirmé structurellement par `relative_base`.
3. **Adresses runtime → canoniques** : les adresses kallsyms sont décalées KASLR.
   De-shift par `slide = _stext_runtime − 0xffffffff81000000` (ici `0x33000000`)
   pour un `System.map` canonique type `nm vmlinux`. Les symboles absolus (percpu,
   `< KBASE_LO`) restent inchangés. `--shifted` pour garder les adresses runtime.
4. **7 symboles de tables kallsyms synthétisés** (`kallsyms_num_syms`, `_names`,
   `_markers`, `_token_table`, `_token_index`, `_offsets`, `_relative_base`) —
   absents de `kallsyms_names` mais requis par `linux.kallsyms.Kallsyms`. VA
   calculées via le pont `linux_banner` (offset fichier ↔ VA décodée ; image noyau
   contiguë). Adresses **identiques à l'oracle**.

## Pipeline dump-only complet → ISF

```
carve_kallsyms.py  <guest.raw>  System.map                      # kallsyms  (ce dépôt)
# BTF + bannière : extraits du dump (in-process par wsl2profile ; sinon carve direct)
btf2json --btf kernel.btf --map System.map --banner "<banner>"  > out.isf.json
fix_isf_metadata.py  out.isf.json                               # métadonnées schema-valides
```

Résultat : **ISF « Valid »**, **31 ready / 1 degraded / 1 broken** (sur 33 plugins
vol3) — à parité avec l'oracle sauf un plugin :

- `linux.kallsyms.Kallsyms` **degraded** : `kallsyms_seqs_of_names` absent — il
  n'existe **pas** dans ce noyau (l'oracle est degraded pour la même raison).
- `linux.boottime.Boottime` **broken** : `tk_core` typé `void`. `tk_core` est une
  struct **anonyme** ; **btf2json v0.1** ne résout pas son type (cf. son log
  « 6 symbols reference missing types »). Limite de **btf2json**, pas du carveur.
- `swapper_pg_dir` (seul symbole oracle manquant) : dérivé des tables de pages/CR3,
  **pas** un symbole kallsyms → hors périmètre du carveur (l'obtenir depuis la
  `WSL2Layer` lors de l'intégration in-process). Son absence ne casse aucun plugin.

## Intégration in-process — **FAIT**

Le cœur du carveur vit dans `plugins/windows/kallsyms.py` (sans dépendance, offsets
relatifs au buffer) et est partagé par le CLI **et** `windows.wsl2profile`, qui le
lance **in-process** sur une fenêtre ±11 Mo lue via la `WSL2Layer` (aucun `.raw`).
Le plugin écrit désormais les 3 fichiers `<vm>.banner.txt` + `.vmlinux.btf` +
`.System.map`. Ancrage kallsyms : le **BTF noyau validé** (contenu = vrais noms de
types, pas un en-tête sur de la .rodata sortie) — fiable et proche des tables ;
repli `swapper/0` puis bannière. Prouvé bout-en-bout sur `dump.raw` (35 Go) :
`wsl2profile` (3,7 s) → `make-isf.sh` → ISF « Valid » → `linux.pslist` liste 181
procs dont `sleep` PID 1029. Recette utilisateur : `notes/isf-from-dump.md`.

Reste optionnel : `swapper_pg_dir` (dérivé du DTB du layer, non-kallsyms) ; le
`tk_core` de `linux.boottime` (limite btf2json).

## Voie B — pakunoda (référence / oracle)

`windows.wsl2extract` → `.raw` ; `pakunoda extract .raw` → **ISF entier**. Sert
d'**oracle** de debug (`pakunoda extract -d` imprime les adresses réelles des
tables) — **pas** une dépendance de l'outil final.
