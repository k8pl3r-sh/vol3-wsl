# Phase 4 — Autonomie : ISF 100 % depuis le dump (dead-box) — VALIDÉ ✅

Objectif : prouver qu'on peut analyser l'invité WSL2 **sans jamais accéder à la machine d'origine**
(ni à un ISF pré-fait) — en carvant les symboles depuis le dump lui-même.

## 1. Le BTF est bien dans le dump

Recherche d'une tranche distinctive du BTF (extrait live) dans le dump brut :
```
BTF magic         : 9feb0100 (0xeB9F, v1)
tranche @0x10000  : TROUVÉE à l'offset physique hôte 0x4ddfb7af4
```
→ la matière première (types) est capturée.

## 2. Outil : pakunoda

`pip install pakunoda` (Python, fonctionne sur 3.14). Commandes : `probe`, `extract`, `info`,
`validate`. Il **scanne une image mémoire Linux brute** pour `btf|kallsyms|banner|dtb` et génère un ISF
Volatility 3. → il faut lui fournir l'**espace GPA de l'invité**, pas le dump hôte (où les tables noyau
sont éparpillées).

## 3. Chaîne testée

```
vol … layerwriter.LayerWriter --list                       # WSL2Layer = memory_layer2 (nom reconstruit)
vol -o . … layerwriter.LayerWriter --layers memory_layer2  # export GPA → memory_layer2.raw (16,8 Go)
pakunoda probe   memory_layer2.raw                          # BTF (kernel_fingerprint) + kallsyms + banner + dtb
pakunoda extract memory_layer2.raw -o wsl2.isf.json         # ISF dump-only
```

**probe** : BTF noyau @GPA `0x337b67af4` (magic_ok, header_valid, string_section_valid,
kernel_fingerprint) + BTF de modules ; bannière @ `0x3375a2600`/`0x337400100`/… (mêmes GPA que via
`wsl2walk`).

**extract** : ISF 36,6 Mo — **115 943 symboles**, 15 780 types, noyau 6.6.87 — **32/33 plugins Vol3
prêts** (seul `linux.kallsyms` dégradé : `kallsyms_seqs_of_names` absent). ~18 s.

## 4. Validation bout-en-bout (le point clé)

`linux.pstree` sur le **dump Windows d'origine**, avec **uniquement** l'ISF pakunoda (dossier symboles
isolé `paku/`, `--clear-cache`) :
```
init-systemd(Ub) → … → bash(700) → sleep(1029)   ← repère retrouvé
+ systemd, systemd-journald/udevd/resolved/timesyncd/logind …   (181 process)
```
→ **dump Windows seul → analyse Linux complète**, sans la machine WSL, sans ISF préalable.

## 5. Bilan des 3 voies d'autonomie

- **A. pakunoda sur GPA exporté** — ✅ validé ici. Friction : export ~17 Go.
- **B. Carve BTF+btf2json maison** — BTF trivial à carver ; kallsyms = travail (pakunoda le fait déjà).
- **C. Bibliothèque d'ISF pré-générés** depuis les binaires noyau officiels Microsoft — meilleur pour
  l'opérationnel (pas de carve par cas), attention à la bannière de build (cf. GUIDE §5).

## 6. Améliorations futures

- **Carve in-process** au-dessus de la `WSL2Layer` (éviter le `.raw` de 17 Go) : scanner le BTF
  (`0x337b67af4`) + les tables kallsyms directement via le layer, puis `btf2json`/pakunoda-en-lib.
- **Nom de layer stable** : `memory_layer2` est régénéré par la reconstruction → exposer le nom
  déterministe `wsl2_<guid8>` jusqu'au bout, ou fournir un plugin `windows.wsl2dump` dédié.
- Fichier temporaire `memory_layer2.raw` (16,8 Go) : dans le scratchpad de session, supprimable.
