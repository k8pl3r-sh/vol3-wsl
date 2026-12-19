# Phase 0 — Détection (FAIT ✓)

Plugin : `plugins/windows/wsl2.py` → `windows.wsl2.WSL2`. Symboles Windows uniquement, aucun ISF.

## Résultat sur le dump de référence (win26200 / WSL2 6.6.87)

| VM | Type | vmmem PID | EPROCESS | Worker | Threads | Running |
|---|---|---|---|---|---|---|
| WSL | WSL2 | 32440 | `0xbd068e6350c0` | vmwp.exe (31084) | 40 | ✓ |
| CmZygote | Docker (WSL2/HCS) | 19500 | `0xbd06e57f2080` | – (14296 absent) | 0 | ✓ |

Chaîne confirmée : `wslservice.exe(5480) → vmcompute.exe(5900) → vmwp.exe(31084) → vmmemWSL(32440)`.

## v0.2 — VMs + distros (FAIT ✓)

Le plugin liste maintenant une **hiérarchie VM → distros** :
- VMs via `vmmem*` (+ GUID de partition extrait du cmdline `vmwp.exe`).
- Distros via le registre `Lxss` (nom, version, flavor, basepath, uid) de chaque hive `ntuser.dat`.
- État *running* + rattachement distro↔VM corrélés via `wslhost.exe --distro-id {…} --vm-id {…}`.
- Réutilise `PsList`, `CmdLine.get_cmdline`, `HiveList.list_hives`.

Distros trouvés : **Ubuntu** `{77f36a42-2889-429f-8ac6-c0a4e7d8bc1a}` (24.04, uid 1000, running dans la VM),
**docker-desktop** `{4d193a77-…}` (enregistré, non lancé via WSL).

## Ancres pour la suite

- **vmmemWSL EPROCESS = `0xbd068e6350c0`** (PID 32440) — process backing de la RAM invitée.
- **GUID partition Hyper-V = `459bcf75-eceb-4e7e-ada4-8de44a583810`** (cmdline vmwp) — semence pour le
  nommage déterministe du layer WSL2 (glossaire §13).
- **Fenêtre RAM invitée dans vmmemWSL (VADs)** : base VA `0x1ab03440000`, ~15,56 GiB (= 50 % de l'hôte,
  plafond WSL2 par défaut), **2 segments** (trou PCI @4 Go) :
  - `GPA 0x0 … 0x0F7FFFFFF`  → VA `0x1ab03440000 + GPA` (RAM basse)
  - `GPA 0x100000000 …`      → VA `0x1abfb440000 + (GPA - 0x100000000)` (RAM haute)
  → Ces 2 VADs = les GPA Ranges (GPAR). Hypothèse Phase 1 : layer = table 2-segments au-dessus du
  process layer de vmmemWSL. **À valider** (banner/CR3 invité).
- Pilotes hôte : `Vid.sys` @ `0xf8014d360000`, `winhvr.sys` @ `0xf8014d450000`.
- Hôte : KernelBase `0xf80175c00000`, DTB `0x1ae000`, build 26100/26200.

## Lancer

```
vol -p ./wsl2-plugin/plugins -f samples/dump.raw windows.wsl2.WSL2
```

## Pistes d'amélioration (plus tard)

- Ajouter taille de RAM invitée résidente, ID de partition Hyper-V (nommage déterministe du futur layer).
- Robustesse : psscan (process unlinkés), corrélation grand-parent vmcompute.exe.

## Structure plugin hors-tree (piège résolu)

`plugins/windows/__init__.py` et `plugins/linux/__init__.py` **doivent** contenir le snippet
d'override (`__path__` étendu sur tous les roots) sinon les plugins natifs sont masqués. Pas de
`__init__.py` à la racine `plugins/`. `-p` préfixe nos chemins à `volatility3.plugins.__path__`.
