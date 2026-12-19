# Phase 1 — WSL2TranslationLayer (cœur VALIDÉ ✓)

## Fichiers

- `plugins/windows/wsl2_layer.py` : `WSL2Layer(SegmentedLayer)` + helpers
  (`find_vmmem_process`, `guest_segments_from_vads`, `build_wsl2_layer`).
- `plugins/windows/wsl2walk.py` : `windows.wsl2walk.WSL2Walk` — validation (scan bannière en GPA).

## Architecture (confirmée empiriquement)

```
LinuxIntel (guest VA → GPA)            ← à empiler (Phase 1b), FOURNI
  └─ WSL2Layer (GPA → vmmem VA)         ← SegmentedLayer, 2 segments
       └─ process layer de vmmemWSL     ← FOURNI (add_process_layer), fait VA→phys→fichier
            └─ WindowsIntel32e → FileLayer
```

**Pas de reverse EPT/vid.sys** : la RAM invitée est la fenêtre VA de `vmmemWSL`, dont les page
tables encodent déjà l'éparpillement des pages hôte. Volatility les suit tout seul.

## Segments validés (dump de référence)

```
GPA 0x0          → VA 0x1ab03440000   len 3,88 GiB   (RAM basse, sous trou PCI)
GPA 0x100000000  → VA 0x1abfb440000   len 11,68 GiB  (RAM haute)
```

Dérivés dynamiquement des VAD de `vmmemWSL` (les 2 plus grandes, **commit > 0** — le VAD réservé
NOACCESS de 4 Go est exclu). Nom de layer déterministe : `wsl2_459bcf75`.

## Preuve

`windows.wsl2walk` scanne la bannière **à travers le layer** (équivalent de `banners` en espace GPA) :
bannière trouvée à GPA `0x141627cd8`, `0x337400100`, `0x3375a2600`, `0x338a6a6a0` →
chaîne `GPA → vmmem VA → page tables vmmem → hôte → fichier` prouvée. (Cohérent avec memmap :
la page bannière hôte `0x3b8840000` ↔ vmmem VA `0x1ae32840000` ↔ GPA `0x337400000`.)

## Pièges rencontrés

- Filtrer les VAD sur **commit_charge > 0** (sinon le VAD réservé NOACCESS de 4 Go pollue).
- Flag CLI : `max_hits` → `--max-hits` (underscore converti en tiret).
- Options globales (`-v`) **avant** le nom du plugin.
- Layer placé sous `plugins/windows/` (pas `layers/`) pour l'auto-import hors-tree.

## Reste à faire

- **Phase 1b** : trouver le CR3 invité (`swapper_pg_dir`) et empiler `LinuxIntel` sur `WSL2Layer`.
- **Phase 1c** : automagic/stacker `WSL2Stacker` pour que `linux.*` tournent via `--layer-name wsl2_…`.
- **Phase 2** : ISF via BTF (btf2json/pakunoda) depuis l'Ubuntu qui tourne → `linux.pstree`.
