# Phase 2 — ISF via BTF (FAIT ✓)

## Outil : btf2json (vobst)

Rust pur (btf-rs, goblin — aucune dépendance C/libbpf) → build Windows OK.
Cloné + buildé dans `tools/btf2json` (`cargo build --release` → `target/release/btf2json.exe`).
CLI : `--btf <fichier BTF|vmlinux> --map <System.map> --banner "<banner>"` → ISF sur stdout.
`--banner` **obligatoire** avec un BTF brut. (pakunoda : page PyPI ne charge pas, non retenu.)

## Entrées récupérées depuis l'Ubuntu **live** (même boot que le dump)

Script `scratchpad/guest_pull.sh` via `wsl -d Ubuntu -u root` :
- `symbols/vmlinux.btf` = `/sys/kernel/btf/vmlinux` (5,8 Mo, types)
- `symbols/kallsyms.txt` = `/proc/kallsyms` (kptr_restrict relâché → 129k adresses réelles)
- `symbols/System.map` = `awk '{print $1,$2,$3}' kallsyms.txt` (190 777 lignes)
- `symbols/banner.txt` = `/proc/version` (166 o, banner exact avec `\n`)

## Génération

```
btf2json --btf symbols/vmlinux.btf --map symbols/System.map --banner "$(cat banner.txt)" \
  > symbols/linux/wsl2-6.6.87.2.json      # 28 Mo, format 6.2.0
```
(En pratique via PowerShell `[IO.File]::WriteAllText` pour éviter l'UTF-16 de `>`.)

Contenu : 180 167 symboles, 15 662 types. `init_task` @ `0xffffffffb620c940`,
`init_top_pgt` @ `0xffffffffb6232000`, banner en `constant_data` (base64).
`swapper_pg_dir=0` → **sans importance** : `LinuxIntelStacker` préfère `init_top_pgt`.

## Patch schéma Volatility (REQUIS pour tout ISF btf2json)

`schemas/schema-6.2.0.json` **et** `schema-6.3.0.json` :
`"^(dwarf|symtab|system-map)$"` → `"^(btf|symdb|dwarf|symtab|system-map)$"`.

## Cross-check (même boot)

`linux_banner` VA `0xffffffffb55a2600` (kallsyms) ↔ GPA `0x3375a2600` (trouvée par `WSL2Layer`) :
octets bas `5a2600` identiques. KASLR du dump = celui des symboles.

## Comment vol construira LinuxIntel (automagic/linux.py stack())

Sur un layer donné : scan banner → charge l'ISF matché → `find_aslr` (localise init_task) →
`dtb = virtual_to_physical(init_top_pgt + kaslr_shift)` → construit `LinuxIntel32e`.
→ **Il suffit de lui présenter `WSL2Layer`.**

## Reste (Phase 1c) : la glu

`WSL2Stacker(StackerLayerInterface)` qui, depuis l'image Windows, construit
`WindowsIntel → vmmem proc layer → WSL2Layer` et le retourne, pour que `LinuxIntelStacker`
empile `LinuxIntel32e` dessus → `vol -f dump -s ./wsl2-plugin/symbols linux.pstree` fonctionne.
(Alternative : plugin qui appelle `LinuxIntelStacker.stack(context, wsl2_layer)` directement.)

## Pièges

- Python **Windows** ne comprend pas les chemins `/c/...` (Git Bash) → utiliser `C:/...`.
- PowerShell `>` écrit de l'UTF-16 → `[IO.File]::WriteAllText`.
- Options globales (`-s`, `-v`) avant le nom du plugin.
