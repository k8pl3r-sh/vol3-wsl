# WSL1 — journal de détection (démarche & ancrage technique)

But : détecter/énumérer le sous-système **WSL1** et ses **pico processes** depuis
une image mémoire hôte, **sans** aucun mécanisme WSL2 (pas de VM/GPA/ISF Linux).

## Décision d'architecture

WSL1 = couche de compatibilité `lxcore.sys` + pico processes (processus NT
minimaux). Les « processus Linux » sont des `_EPROCESS` **natifs** de l'hôte →
on lit tout avec la pile Windows standard et l'**ISF Windows** (auto via PDB).
Aucune couche custom, aucun symbole à fabriquer. C'est l'**opposé** de WSL2.

## Marqueur pico retenu : `_EPROCESS.PicoContext`

Inspection de l'ISF `nt` en cache
(`volatility3/symbols/windows/ntkrnlmp.pdb/…json.xz`) sur le noyau de référence :

```
_EPROCESS.PicoContext   offset 1600   type void*     <-- présent
_EPROCESS.Flags2        offset  496   type unsigned long   (brut, pas de bitfields nommés)
_EPROCESS.Flags3        offset 1532   type unsigned long   (brut)
_EPROCESS.Peb           offset  736   type _PEB*      (NULL pour un pico/minimal)
```

Choix : **`PicoContext != NULL`** comme marqueur.
- Robuste : c'est un **champ pointeur** (pas un bit à deviner). `Flags3` est un
  `unsigned long` **non éclaté** en bitfields dans l'ISF → on devrait masquer un bit
  `Minimal` dont la position varie par build. Bien moins fiable.
- Sémantiquement exact : `PicoContext` non-nul ⇔ processus géré par un **pico
  provider** (lxcore pour WSL1). Les processus **minimaux** système (System,
  Registry, MemCompression) ne sont **pas** pico → `PicoContext` NUL → exclus
  naturellement. `Flags3.Minimal` les aurait, lui, faussement inclus.

Garde : `proc.has_member("PicoContext")` (les noyaux antérieurs au support pico
n'ont pas le champ → on n'énumère rien).

## Signaux de détection (plugin `windows.wsl1`)

1. **Pilotes** `lxcore.sys` / `lxss.sys` via `modules.Modules.list_modules`
   (`BaseDllName.get_string()`, `DllBase`, `SizeOfImage`).
2. **Pico processes** : `list_pico_processes` (ci-dessus).
3. **Distros WSL1** : clé registre `Software\Microsoft\Windows\CurrentVersion\Lxss`
   (via `hivelist` + `get_subkeys`/`get_values`), filtrée sur `Version == 1`
   (WSL2 = `Version == 2`). Même clé que le wsl2-plugin, filtre différent.

## Validation — ✅ de bout en bout

**Dump WSL1 actif** (`samples/dump_wsl1.raw`, distro WSL1 avec un `sleep 10000000`) :
- `windows.wsl1.WSL1` : `lxss.sys` @ `0xf804222c0000` + `LXCORE.SYS` @
  `0xf804222d0000` détectés, **5 pico processes**.
- `windows.wsl1pico.WSL1Pico` : les 5 pico listés —

  ```
  PID     PPID    COMM    PicoContext       PEB           Threads
  1988    11612   init    0xaa043ca10190    NULL (pico)   2
  13980   13964   init    0xaa043ca06140    NULL (pico)   2
  11396   1988    init    0xaa043ca0e4e0    NULL (pico)   1
  2668    13976   bash    0xaa043ca098f0    NULL (pico)   1
  18900   5868    sleep   0xaa043ca09aa0    NULL (pico)   1   <- repère
  ```
  → tous `PicoContext != NULL` et `PEB = NULL` : marqueur pico **confirmé sur données
  réelles**. Équivalent WSL1 du `sleep 1029` de WSL2.

**Contraste — dump hôte WSL2** (`../wsl2-plugin/samples/dump.raw`) : `lxss.sys` +
`LXCORE.SYS` **présents** (WSL1 installé) mais **0 pico** (aucun process WSL1 actif)
→ dégradation correcte, exit 0. Confirme que `PicoContext != NULL` ne remonte que de
vrais pico (pas de faux positif sur les minimaux système).

## Détails d'implémentation à connaître

- **En-têtes de colonnes ASCII obligatoires** : ils deviennent des champs de
  `namedtuple` (via `TreeGrid.sanitize_name`) → un accent (« Élément ») produit
  `_l_ment`, rejeté (`Field names cannot start with an underscore`). Les *valeurs*
  de cellules peuvent rester en français.
- **Éviter les caractères hors cp1252** dans les cellules/prints (tiret cadratin
  `—`, `✓`, guillemets courbes…) : ils crashent une console Windows cp1252. On s'en
  tient à l'ASCII + accents Latin-1.

## RE de `PicoContext` (via `windows.wsl1probe`, sur `dump_wsl1.raw`)

Le probe dumpe la région `PicoContext` (0x800 o) de chaque pico + suit les
pointeurs. Invariants retrouvés (build Win 26100) :

- **`PicoContext + 0x08` → `_EPROCESS`** (back-pointer) — **vérifié 5/5** :
  `*(PicoContext+8) & 0xffffffffffff == EPROCESS`. Intégré à `wsl1pico` (colonne
  `PicoCtx->EPROC`) : confirme le binding pico, `MISMATCH` = falsification possible.
- **`PicoContext + 0x00` → objet lxcore *partagé*** : pointeur **identique**
  (`0xffffaa04404992c0`) et champs identiques pour les 5 pico → provider/global, pas
  d'état par-processus. `+0x10 = 13` (constante de cet objet, pas un PID).
- **Parent NT ≠ parent Linux** : NT re-parente les pico vers le launcher — dans le
  dump, `init 1988` a pour parent `wsl.exe (11612)`, et `sleep 18900` a pour parent
  `5868` (un broker), **pas** `bash`. `wsl1pico` niche pico-sous-pico (`init 11396`
  sous `init 1988`) et résout le nom du parent NT.

**PID Linux — non pinné.** Il n'est pas un champ trivial de la 1ʳᵉ page ; il est
derrière des pointeurs *par-processus* (≠ `+0x0` partagé) vers le `LXP_PROCESS`.
Le layout varie par build et le PDB Windows ne contient pas les types de lxcore →
on ne devine pas. `wsl1probe` fournit les dumps `<pid>_<comm>.picoctx.bin` pour
poursuivre le RE. Piste : suivre `+0x20`/`+0xc0`… et corréler (init d'instance,
ordre de création).

## Limites

L'état « Linux » fin (PID Linux, table des fds, VFS) est dans les structures
**non documentées** de `lxcore.sys`, pointées par `PicoContext`. Les décoder =
reverse de lxcore, par build. Le plugin s'en tient à la **vue NT fiable** + la
détection + le back-pointer vérifié. Détails et pistes : `COURS.md` §V.
