# Plan d'action — publication vol3-wsl (14e Volatility Plugin Contest)

> Plan de travail interne (en français), versionné avec le projet. Script du labo : `lab/New-WslLab.ps1`.
> Date limite du concours : **31 décembre 2026** (aucun fuseau précisé → viser le 28).
> Envoi : e-mail à `contest@volatilityfoundation.org`. Envoyer tôt = avantage en cas d'égalité.

## État au 18/12/2026

- [x] Dépôt git initialisé (`main`, commit `ff1f088`, auteur K8pl3r, remote `git@github.com:k8pl3r-sh/vol3-wsl.git`)
- [x] Code, README, WRITEUP, sorties des plugins en anglais ; licence MIT ; en-têtes SPDX
- [x] WSL1 revalidé sur `wsl1-plugin/samples/dump_wsl1.raw` (5 pico, `sleep` PID 18900)
- [x] Dépôt GitHub créé (privé) + push — https://github.com/k8pl3r-sh/vol3-wsl
- [ ] ICLA demandé / signé
- [ ] WSL2 revalidé sur un dump neuf (l'ancien `wsl2-plugin/samples/dump.raw` a disparu)
- [ ] Échantillons mémoire publiables (petits)
- [ ] Bug `.raw` extrait corrigé ou documenté
- [ ] Test sur Volatility 3 dernière version, **schémas non modifiés**

## Étape 0 — Tout de suite (5 min, bloquant)

1. Écrire à `contest@volatilityfoundation.org` : « Please send me the Individual
   Contributor License Agreement for the 14th Volatility Plugin Contest ». Le délai
   de réponse est inconnu, c'est le chemin critique.
2. Créer `k8pl3r-sh/vol3-wsl` en **privé** sur github.com (vide, sans README), puis :
   ```powershell
   git -C C:\Users\kpr\Workspace\vol3-wsl push -u origin main
   ```

## Étape 1 — Labo de test et petits dumps (½ journée)

**VirtualBox ne convient pas pour WSL2** : Hyper-V est actif sur l'hôte, VirtualBox
tourne donc par-dessus (NEM) et `VBoxManage list hostinfo` affiche
`nested HW virtualization: no`. Or WSL2 a besoin de la virtualisation imbriquée.

**Choix retenu : une VM Hyper-V** (le module est présent, le Ryzen 9600X supporte
l'imbrication AMD sous Windows 11).

1. Télécharger l'ISO **Windows 11 Enterprise Evaluation** (90 jours, gratuit) depuis
   le Microsoft Evaluation Center.
2. Dans un PowerShell **administrateur** :
   ```powershell
   New-VM -Name wsl-lab -Generation 2 -MemoryStartupBytes 4GB -NewVHDPath "D:\VMs\wsl-lab.vhdx" -NewVHDSizeBytes 60GB -SwitchName "Default Switch"
   Set-VMProcessor -VMName wsl-lab -Count 2 -ExposeVirtualizationExtensions $true
   Set-VMMemory -VMName wsl-lab -DynamicMemoryEnabled $false
   Set-VMKeyProtector -VMName wsl-lab -NewLocalKeyProtector; Enable-VMTPM -VMName wsl-lab
   Add-VMDvdDrive -VMName wsl-lab -Path "C:\chemin\Win11_Eval.iso"
   Set-VMFirmware -VMName wsl-lab -FirstBootDevice (Get-VMDvdDrive -VMName wsl-lab)
   ```
   Mémoire **fixe à 4 Go** pour que le dump reste petit.
3. Dans la VM : installer Windows, puis `wsl --install -d Ubuntu`. Limiter WSL2 avec
   `%UserProfile%\.wslconfig` :
   ```ini
   [wsl2]
   memory=1GB
   processors=1
   ```
4. **Scénarios** (un dump par scénario, avec un processus témoin) :
   - WSL2 : `sleep 1029 &` + quelques commandes bash (historique pour `linux.bash`).
   - WSL1 : `wsl --set-version Ubuntu 1`, puis `sleep 10000000 &`.
   - Négatif : aucun WSL actif (pour montrer l'absence de faux positif).
5. **Acquisition** depuis l'intérieur de la VM avec winpmem (déjà dans
   `wsl2-plugin/tools/`) : `winpmem_mini_x64_rc2.exe C:\dump.raw`, puis copier sur l'hôte.
   Taille attendue : environ 4 Go par dump, compressible avec 7z.
   *Alternative pour WSL1 seul :* une VM VirtualBox suffit (pas besoin de l'imbrication),
   acquisition par `VBoxManage debugvm <vm> dumpvmcore --filename dump.elf`.

## Étape 2 — Revalidation complète WSL2 (1-2 h)

Sur le nouveau dump, dans l'ordre :
```bash
vol -p wsl2-plugin/plugins -f dump.raw windows.wsl2.WSL2
vol -v -p wsl2-plugin/plugins -f dump.raw windows.wsl2walk.WSL2Walk --max-hits 4
vol -o out -p wsl2-plugin/plugins -f dump.raw windows.wsl2profile.WSL2Profile
bash wsl2-plugin/tools/make-isf.sh out
vol -p wsl2-plugin/plugins -s sym -f dump.raw linux.pstree     # chercher le sleep 1029
vol -p wsl2-plugin/plugins -s sym -f dump.raw linux.bash
vol -o out -p wsl2-plugin/plugins -f dump.raw windows.wsl2extract.WSL2Extract
```
Mettre à jour les chiffres du README et du WRITEUP (nombre de processus, plugins OK/33).

## Étape 3 — Corrections techniques (½ journée)

1. **Schémas vol3** : faire un `git checkout volatility3/schemas/` dans le clone
   (2 fichiers patchés pour accepter `btf`/`symdb`), ou mieux, tester dans un venv
   neuf : `pip install volatility3` (dernière version). L'ISF produit par
   `make-isf.sh` doit passer **sans** ce patch.
2. **`.raw` extrait** : `linux.pslist` échoue sur `wsl2-459bcf75.raw` (ISF kallsyms en
   adresses runtime + stacker VMCOREINFO). Pistes : produire un System.map canonique
   (défaut `deshift`) et vérifier que l'ISF utilisé est bien celui-là, ou documenter
   « analyser via le dump hôte ». Mettre à jour la section *Known issues*.
3. Optionnel mais apprécié du jury : remplacer `VOL_WSL2_PID` / `VOL_WSL2_VMID` par
   une option de configuration, ou au minimum l'afficher dans `windows.wsl2`.
4. Ajouter un mini test (`tests/test_kallsyms.py`) sur un buffer synthétique.
5. Lancer `ruff check` et `ruff format --check` (règles du projet Volatility).

## Étape 4 — Dossier de soumission (2-3 h)

Contenu exigé par le règlement (règle 5) :

| Élément | Source |
|---|---|
| Code source | lien GitHub (accès donné au jury si privé) ou archive zip du tag |
| Échantillon mémoire | dumps de l'étape 1 compressés + lien de téléchargement |
| Mode d'emploi | `README.md` + READMEs des plugins |
| Write-up (motivation, pourquoi gagner) | `WRITEUP.md` + un e-mail court qui le résume |
| ICLA signé | PDF reçu à l'étape 0 |

À trancher : **une seule entrée** (suite WSL1 + WSL2) ou **deux entrées** séparées. Le
règlement demande de le préciser. Recommandation : une seule entrée, plus forte (WSL1
et WSL2 dans le même récit).

Avant l'envoi :
- Relire `WRITEUP.md` : chiffres à jour, section 8 avec le *known issue*, références.
- `git tag -a v1.0.0 -m "Volatility Plugin Contest 2026 submission"` puis `git push --tags`.
- Passer le dépôt en public si tu le souhaites (non obligatoire pour le concours).

## Calendrier proposé

| Date | Tâche |
|---|---|
| 18-19/12 | Étape 0 (ICLA, push) |
| 20-21/12 | Étape 1 (VM Hyper-V, 3 dumps) |
| 22/12 | Étape 2 (revalidation WSL2) |
| 23-24/12 | Étape 3 (corrections) |
| 26-27/12 | Étape 4 (dossier) |
| **28/12** | **Envoi** (3 jours de marge) |
