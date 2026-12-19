# Environnement de dev — vol3-wsl

## Cibles (machine de test = cette machine)

- **Hôte Windows** : build `10.0.26200.9168`
- **Noyau WSL2** : `6.6.87.2-1` (branche `microsoft-standard-WSL2` 6.6.x) — WSL 2.6.1.0
- **Distro invitée** : Ubuntu (WSL2). `vmmemWSL` = process backing de l'invité.
- **Repère planté dans l'invité** : `sleep 1000000` (process connu à retrouver via `linux.pstree` une fois le layer OK).
- RAM hôte : 31,1 GB → dump ≈ 31 GB. C: ~80 GB libres.

## Volatility3

- Clone : `vol3-wsl/volatility3` (branche par défaut, v2.28.2).
- Venv : `vol3-wsl/.venv` (Python 3.14.6, install éditable `pip install -e ./volatility3`).
- Binaire : `vol3-wsl/.venv/Scripts/vol.exe`

### ⚠️ Piège : shadowing du paquet

Ne **jamais** lancer `python -m volatility3.cli` **depuis `vol3-wsl/`** : le dossier `volatility3/`
(racine du clone, sans `__init__.py`) masque le paquet installé → `ImportError: cannot import name
'classproperty' from 'volatility3' (unknown location)`.

✅ Utiliser le script `vol.exe`, ou lancer depuis un cwd qui ne contient pas de dossier `volatility3`.

```bash
# OK
/c/Users/kpr/Workspace/vol3-wsl/.venv/Scripts/vol.exe -f <dump> windows.info
# avec plugins hors-tree
/c/Users/kpr/Workspace/vol3-wsl/.venv/Scripts/vol.exe -p ./wsl2-plugin/plugins -f <dump> windows.wsl2
```

## Outils d'acquisition (`wsl2-plugin/tools/`)

- `winpmem_mini_x64_rc2.exe` — signé Velocidex (Authenticode **valide**), sortie **raw** directe. Primaire.
  - sha256 `a4d516b6fcaf3b5b1d4ee709ce86f8eabf1d8028b3a83101479b7568b933d21b`
  - `winpmem_mini_x64_rc2.exe <sortie.raw>` (en Administrateur)
- `go-winpmem_amd64_1.0-rc2_signed.exe` — exe **non** signé Authenticode (le pilote embarqué l'est),
  conteneur + étape `extract`. Secours si le pilote du mini est bloqué (driver blocklist Win11).
  - sha256 `86691bb4af2c17dd9ec4834c04a99ad51e04f780a07d1b05bc382a5d1892e0c4`
  - `go-winpmem…_signed.exe acquire --nosparse --progress <sortie.raw>`

## Dump de test attendu

`wsl2-plugin/samples/win26200_wsl6.6.87_20260902.raw` (gitignored).
