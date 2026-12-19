# Phase 3 — Finale : `linux.*` sur l'invité WSL2 (FAIT ✓)

## Résultat

```
vol -p ./wsl2-plugin/plugins -s ./wsl2-plugin/symbols -f samples/dump.raw linux.pstree
```
liste les **152 processus** de l'invité WSL2 depuis l'image mémoire **Windows** :
```
init → systemd → init-systemd(Ub) → … → bash(700) → sleep(1029)   ← notre repère
+ systemd-journald / udevd / resolved / logind, kworkers, jbd2/sdd-8, …
```

## Le glu : `WSL2Stacker` (plugins/windows/wsl2_layer.py)

`exclusion_list = ["mac","windows"]` (tourne pour les plugins `linux.*`, jamais pour `windows.*`),
`stack_order = 33`. Sur le FileLayer brut :
1. **Bootstrap Windows** (car l'automagic Windows est exclue pour un plugin linux) :
   `WindowsIntelStacker.stack` (couche + DTB hôte) → `PDBUtility.pdbname_scan` (guid/age/mz_offset du
   noyau) → `PDBUtility.load_windows_symbol_table` (symboles nt) → `context.module(nt, win, kvo)`.
2. `build_wsl2_layer` : trouve `vmmemWSL`, construit son process layer + `WSL2Layer` (GPA→VA).
3. **Construit `LinuxIntel` nous-mêmes** via `LinuxIntelStacker.stack(context, wsl2_layer)` et le retourne.

## Bug clé résolu — VMCOREINFO vs find_aslr

Par défaut le **`LinuxIntelVMCOREINFOStacker` (ordre 34)** gagnait sur `LinuxIntelStacker (35)`. Il
calcule le KASLR depuis la note VMCOREINFO en **supposant un ISF non-relocalisé (link-time)**. Or notre
ISF vient de **kallsyms** → adresses **runtime** (KASLR du boot d'extraction déjà appliqué). Résultat :
double comptage du shift → symboles faux → `pstree` **vide**.

**Fix** : notre stacker appelle lui-même `LinuxIntelStacker.stack`, dont le `find_aslr` **par scan**
calcule le shift **relatif** (il localise `init_task` dans le dump via la signature `swapper/0` et le
compare à l'adresse ISF). Comme le résultat est un `intel.Intel`, les stackers linux natifs bailent
(`isinstance(layer, intel.Intel)` → None) → pas de re-traitement par VMCOREINFO.

## KASLR / reboot — PROUVÉ robuste

`find_aslr` a loggé : `Linux ASLR shift values determined: physical 302000000 virtual 0`. Le shift est
**calculé dynamiquement depuis le dump**, indépendamment des adresses de l'ISF. Donc l'ISF est
réutilisable sur **n'importe quel boot** du même build noyau (banner identique). Un reboot ⇒ nouveau
KASLR ⇒ recalculé. (Seul un changement de **version** du noyau impose un nouvel ISF.)

## Sélection de VM (plusieurs VM Hyper-V / WSL)

- Tous les distros WSL2 partagent **une** utility VM (`vmmemWSL`, un noyau) → un `WSL2Layer` les couvre
  tous ; la distinction distro est **interne** (visible via `linux.pslist` etc.).
- Défaut : `vmmemWSL`. Override (Docker `CmZygote`, vraie VM Hyper-V…) via variable d'env :
  - `VOL_WSL2_VMID=<guid-partition>` (ex. `459bcf75-eceb-4e7e-ada4-8de44a583810`)
  - ou `VOL_WSL2_PID=<pid vmmem>`
  `windows.wsl2` liste les GUID/PID ; nom de layer déterministe `wsl2_<guid8>`.

## Rappels d'usage

- Toujours passer `-s ./wsl2-plugin/symbols` (pour que l'ISF + sa bannière soient trouvés).
- Options globales (`-s`, `-vv`) **avant** le nom du plugin.
- Lancer via `vol.exe` (jamais `python -m ...` depuis `vol3-wsl/`).
