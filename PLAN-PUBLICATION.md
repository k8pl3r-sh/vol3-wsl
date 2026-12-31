# Plan d'action — publication vol3-wsl (14e Volatility Plugin Contest)

> Plan de travail interne (en français), versionné avec le projet.
> Date limite : **31 décembre 2026** (aucun fuseau précisé).
> Envoi : e-mail à `contest@volatilityfoundation.org`.

## État au 31/12/2026

- [x] Code, README, WRITEUP et sorties des plugins en anglais ; licence MIT
- [x] Labo reproductible : `lab/New-WslLab.ps1` (VM Hyper-V jetable, 4 Go, sans réseau)
- [x] WSL1 et WSL2 revalidés sur un dump neuf, comparé à la vérité terrain
- [x] Tests avec Volatility 3 2.28.2 et ses schémas **non modifiés**
- [x] Tests unitaires : `wsl2-plugin/tests/`
- [x] `.raw` extrait : l'échec sur `wsl2-459bcf75.raw` venait d'un export interrompu
      (6,3 Go sur 16,8). Un export interrompu se nomme maintenant `.partial.raw`.
- [x] Échantillon mémoire compressé, avec profil Linux et vérité terrain
- [x] ICLA reçu
- [ ] ICLA rempli et signé
- [ ] `git push`, puis accès du jury (dépôt public, invitation ou archive)
- [ ] Échantillon mis en ligne, lien ajouté à l'e-mail
- [ ] E-mail envoyé (une seule entrée, suite WSL1 + WSL2)

## Après le concours

- Signaler à Volatility : `linux.kallsyms` (`TypeError` dans `kernel_symbol`),
  `linux.boottime` (`tk_core` absent du noyau 6.18), `linux.pagecache.RecoverFs`
  (`page.index`).
- Remplacer `VOL_WSL2_PID` / `VOL_WSL2_VMID` par une option de configuration.
- Retrouver les offsets lxcore des PID Linux sous WSL1 (Lewis et al., 2018).
