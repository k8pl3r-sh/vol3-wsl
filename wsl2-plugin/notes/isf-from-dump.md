# Créer l'ISF Volatility 3 d'un invité WSL2 — 100 % depuis le dump

Guide utilisateur : produire le profil (ISF) d'un noyau WSL2 **uniquement** à partir
d'une image mémoire de l'hôte Windows — sans la machine WSL live, sans `dwarf2json`,
sans télécharger le noyau. Trois fichiers sont carvés du dump, `btf2json` les
assemble en ISF.

```
dump hôte (.raw)
   │  vol … windows.wsl2profile           (carve in-process via la WSL2Layer)
   ├── <vm>.banner.txt      bannière noyau (clé de matching)
   ├── <vm>.vmlinux.btf     BTF noyau (types)           ── contenu validé
   └── <vm>.System.map      kallsyms (symboles+adresses) ── carveur pur-Python
          │  make-isf.sh  =  btf2json  +  fix_isf_metadata.py
          └── wsl2.isf.json   profil Volatility 3 (« Valid », 32/33 plugins)
                 │  vol -s <sym> … linux.pslist
                 └── processus de l'invité WSL2
```

## Prérequis

- Volatility 3 installé dans le venv du projet (`.venv`), lancé via `vol` — **hors**
  de `vol3-wsl/` (sinon le paquet `volatility3/` local masque l'installé).
- `btf2json` déjà buildé : `wsl2-plugin/tools/btf2json/target/release/btf2json.exe`
  (sinon `cargo build --release` dans `wsl2-plugin/tools/btf2json`).
- Un dump mémoire de l'hôte (ici `wsl2-plugin/samples/dump.raw`).

## Étape 1 — extraire les 3 fichiers (in-process)

```bash
vol -o OUT -p ./wsl2-plugin/plugins -f dump.raw windows.wsl2profile.WSL2Profile
```

Sortie (dans `OUT/`, préfixées par les 8 premiers hex du GUID de la VM) :

```
Artefact                GPA           Taille (o)   Fichier
banner                  0x141627cd8   166          459bcf75.banner.txt
kernel BTF              0x337b67af4   6050732      459bcf75.vmlinux.btf
System.map (kallsyms)   0x33780c5c8   186385       459bcf75.System.map
```

- Sélection de VM : par défaut `vmmemWSL` ; sinon `--pid <PID vmmem>`.
- `--shifted` : écrit le `System.map` en adresses **runtime** (KASLR) au lieu de
  canoniques (link-time, défaut — convention `nm vmlinux`). Le défaut fonctionne
  avec le `WSL2Stacker` (voir étape 3).
- Si le BTF est annoté **« CONTENU NON VALIDE »** ou le System.map **N/A** :
  l'image noyau (.rodata) n'est pas résidente dans ce dump (acquisition
  incomplète / pages sorties). Ré-acquérir avec l'invité actif.

## Étape 2 — assembler l'ISF

En une commande (btf2json + normalisation des métadonnées) :

```bash
bash ./wsl2-plugin/tools/make-isf.sh OUT        # -> OUT/wsl2.isf.json
```

Ou manuellement, pour comprendre les deux appels :

```bash
BTF=OUT/*.vmlinux.btf ; MAP=OUT/*.System.map
# la bannière doit garder son \n final (clé de matching) :
BANNER=$(cat OUT/*.banner.txt; printf x); BANNER="${BANNER%x}"

# 1) btf2json : BTF (types) + System.map (symboles) + bannière -> ISF
./wsl2-plugin/tools/btf2json/target/release/btf2json.exe \
    --btf $BTF --map $MAP --banner "$BANNER" > OUT/wsl2.isf.json

# 2) normaliser les métadonnées : btf2json v0.1 émet un bloc `metadata` hors du
#    schéma vol3 (kind btf/symdb + hash) et un producer que linux.hidden_modules
#    refuse ; ce script le remet en forme (stdlib, ~1 s).
python ./wsl2-plugin/tools/fix_isf_metadata.py OUT/wsl2.isf.json
```

Vérifier (optionnel, nécessite `pakunoda`) :

```bash
pakunoda validate OUT/wsl2.isf.json      # -> « Valid with warnings », 31 ready / 1 degraded / 1 broken
```

- `linux.kallsyms` **degraded** : `kallsyms_seqs_of_names` n'existe pas dans ce
  noyau 6.6 (l'oracle `pakunoda` est degraded pareil) — normal.
- `linux.boottime` **broken** : `tk_core` (struct anonyme) typé `void` — limite de
  **btf2json v0.1** (cf. son log « 6 symbols reference missing types »), pas du
  carveur. Les 31 autres plugins (pslist, pstree, bash, elfs, …) fonctionnent.

## Étape 3 — analyser l'invité

Placer l'ISF sous un dossier de symboles `linux/` (Volatility le matche par
bannière), puis lancer un plugin Linux — le `WSL2Stacker` reconstruit la
`WSL2Layer` et applique l'ISF (KASLR résolu par scan) :

```bash
mkdir -p sym/linux && cp OUT/wsl2.isf.json sym/linux/
vol -p ./wsl2-plugin/plugins -s sym -f dump.raw linux.pslist
```

Résultat (extrait, dump de test) : **181 processus** de l'invité, dont le repère
`sleep` PID 1029 sous `bash` :

```
PID    PPID   COMM
1      0      mini_init
253    248    systemd
700    699    bash
1029   700    sleep        <-- repère
```

## Comprendre les plugins « degraded » et « broken »

Un ISF « Valid » ne veut pas dire « tous les plugins marchent » : chaque plugin
déclare les **symboles** et **types** dont il a besoin, et `pakunoda validate` (ou
`vol`) vérifie leur présence. D'où le décompte `ready / degraded / broken`.

### `linux.kallsyms` — **degraded** (`kallsyms_seqs_of_names` absent)

Le plugin qui *réinterprète* la table kallsyms veut 8 symboles de tables
(`kallsyms_num_syms`, `_names`, `_markers`, `_token_table`, `_token_index`,
`_offsets`, `_relative_base`, `_seqs_of_names`). Le carveur en fabrique **7** ; le
8ᵉ, `kallsyms_seqs_of_names`, **n'existe pas** dans ce noyau 6.6 WSL2 (table
introduite puis conditionnée par config ; ici non compilée). L'oracle `pakunoda`
est *degraded* pour exactement la même raison — c'est donc le maximum atteignable,
pas un défaut. « degraded » = le plugin tourne mais avec une fonctionnalité en
moins.

### `linux.boottime` — **broken** (`tk_core` typé `void`)

`linux.boottime` lit l'horloge noyau via le symbole `tk_core` — une variable dont
le **type** est une `struct` **anonyme** (`static struct { seqcount…; struct
timekeeper timekeeper; } tk_core;`). Dans notre ISF, `tk_core` a la bonne
**adresse** mais son **type** est `void` :

```json
"tk_core": { "address": …, "type": { "kind": "base", "name": "void" } }
```

La faute n'est ni au dump ni au carveur (l'adresse est correcte), mais à
**btf2json v0.1** : il ne résout pas le type d'un symbole pointant une struct
anonyme et retombe sur `void` (son log le dit : « 6 symbols reference missing
types »). L'oracle, lui, s'appuie sur `dwarf2json` qui nomme la struct anonyme
(`unnamed_73f164be8ea6dcbf`) et la relie — d'où `boottime` *ready* côté pakunoda.
Corriger cela demanderait de patcher btf2json (résolution des types anonymes) ou
d'écrire un mini-parseur BTF pour ce seul symbole — hors périmètre du carveur
kallsyms. Les **31** autres plugins (pslist, pstree, psaux, bash, elfs, lsof,
maps, mountinfo, …) fonctionnent.

## pakunoda — l'oracle de référence (debug uniquement)

`pakunoda` est un extracteur d'ISF Linux tiers (pip). Dans ce projet il ne sert
**pas** en production — c'est un **oracle** : une implémentation de référence,
connue-bonne, contre laquelle on valide notre carveur maison.

- `pakunoda extract <raw> -o out.isf.json -d` : décode kallsyms/BTF avec des
  diagnostics *timestampés*. On y a lu les vraies adresses (`token_index
  0x33780c5c8`, `num_syms 186378 @ 0x3375a26a8`, `relative_base
  0xffffffffb4000000`, slide KASLR `0x33000000`), ce qui a permis de corriger
  l'ancrage et le décodage de `carve_kallsyms.py` — **sans** en dépendre au final.
- `pakunoda validate <isf>` : vérifie le schéma vol3 + l'état des 33 plugins.
- Comparaison symbole-à-symbole : notre `System.map` matche l'ISF pakunoda sur
  **115934/115943** symboles (les écarts = doublons de noms `T`/`t` et
  `swapper_pg_dir`, non-kallsyms).

Méthode générale, réutilisable : quand on réimplémente un décodeur bas-niveau,
s'adosser à un outil mûr comme *ground truth* accélère énormément le debug, tout
en gardant l'outil final autonome.

## Variante — carver un `.raw` déjà exporté

Si tu as exporté l'espace GPA en `.raw` (`windows.wsl2extract`, offset == GPA), le
même cœur kallsyms tourne en CLI autonome :

```bash
python ./wsl2-plugin/tools/carve_kallsyms.py [--shifted] guest.raw System.map
```

`carve_kallsyms.py` et le plugin partagent **un seul** décodeur
(`plugins/windows/kallsyms.py`, sans dépendance). Détails de l'algorithme et des
correctifs : `notes/kallsyms-options.md`.
