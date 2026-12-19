# Notes de recherche — Plugin Volatility3 WSL2

> État de l'art rassemblé avant développement. Voir aussi `../../glossaire` fourni par l'utilisateur.

## Objectif

Depuis une **image mémoire d'un hôte Windows** où tourne une instance **WSL2**, permettre
à Volatility3 d'exécuter ses **plugins Linux** (`linux.pstree`, `linux.bash`, etc.) contre la
mémoire de l'invité Linux WSL2.

Pile visée (rappel glossaire) :

```
linux.pstree (plugin, inchangé, agnostique)
   └─ LinuxIntel (fourni)            VA invité → GPA
        └─ WSL2TranslationLayer (À DÉVELOPPER)   GPA → offset fichier hôte
             └─ WindowsIntel32e / Physical (fourni)  lecture brute du dump hôte
                  └─ memory.dmp
```

## Ce qui est déjà fourni par Volatility3 (rien à réécrire)

- `framework/layers/intel.py` : `Intel`, `Intel32e` (traduction x86-64), et **`LinuxIntel`** pour la
  pagination Linux invitée (VA → GPA). Réutilisable tel quel sur n'importe quel layer physique valide.
- `framework/layers/physical.py` : lecture brute du fichier.
- `framework/plugins/linux/*` : ~tous les plugins Linux (pstree, bash, lsof, etc.).
- Le mécanisme `TranslationLayerInterface` (`mapping()`, `is_valid()`) que notre layer doit implémenter.
- `LayerStacker` / `Automagic` pour l'empilement automatique (méthode `stack()` à écrire).

## Le point dur : GPA → SPA (niveau hyperviseur Hyper-V)

WSL2 = VM Hyper-V légère (« utility VM ») pilotée par `vmmem`/`vmmemWSL`. La mémoire physique
invitée (GPA) est backée par des pages de l'hôte (SPA). La table de correspondance est gérée par
**VID.sys** (Virtualization Infrastructure Driver), pas documentée publiquement.

### Méthode de reconstruction hors-ligne (d'après Hyper-V Internals / Gerhart, base de LiveCloudKd)

Structures à retrouver dans la mémoire de la **partition racine** (hôte) :

| Signature | Structure | Rôle |
|-----------|-----------|------|
| `Prtn`    | Partition handle (`VM_PROCESS_CONTEXT`) | racine, pointeurs vers memory block + tableau GPAR. Taille dépend de la build (ex. 0x3EF0 sur WS2019). |
| `Mb  `    | `MEMORY_BLOCK` (MBlock) | tableau d'entrées de **16 octets** : `{GPA (8o), SPA (8o)}`. |
| `scrP`    | descripteur process `vmmem` dans le partition handle | lien vers le backing |

- **GPAR object** (Guest Physical Address Range) : `GpaIndexStart` @ offset `0x100`,
  `GpaIndexEnd` @ offset `0x108`.
- **Full VM** : `SPA = HostSPA_index + (GPA - GpaIndexStart) * PAGE_SIZE`.
- **Container / WSL** : `SourceAddress = VmmMemGpaOffset + GPA` — le backing vit dans l'espace
  d'adressage du process `vmmem`.

⚠️ **Tous ces offsets sont dépendants de la build Windows** et non documentés → reverse engineering
`vid.sys` / `winhvr.sys` à faire sur **une build cible fixée**. C'est la partie recherche la plus longue.

### Prior art / références réutilisables

- **Hyper-V Internals** (Gerhart / A. Khudyaev) — série de blog, notamment
  « Hyper-V memory internals. Guest OS memory access » (2019). Source primaire des structures VID.
- **LiveCloudKd** + driver **hvmm.sys** — lit la RAM invitée depuis la partition racine (live).
  Réimplémente `VsmmLookupMemoryBlockByHandle`. Code = référence directe des structures.
- **MemProcFS** (Ulf Frisk) — module `hvmm` : parse les partitions Hyper-V (live et, en partie, dump).
  Attention licence (AGPL) si on s'en inspire code-à-code.
- **Papier** « WSL2 Forensics: Detection, Analysis & Revirtualization » (Boigner, 2022, DL ACM) —
  détection/acquisition/analyse d'instances WSL2 (PDF ACM en 403, thèse à retrouver).
- Papier historique « Memory forensics and the Windows Subsystem for Linux » (couvre surtout WSL1).

**Constat** : aucun plugin **Volatility3 post-mortem** public pour WSL2 trouvé → travail original.
Les outils existants (LiveCloudKd, MemProcFS) font majoritairement de l'analyse **live** depuis la
racine, pas de la traduction depuis un dump statique.

## Dépendances côté symboles (indépendant du layer)

- **ISF Linux** : JSON généré par `dwarf2json` depuis le **kernel WSL2 exact** + symboles DWARF.
  Kernel source public : `microsoft/WSL2-Linux-Kernel` (GitHub). Il faut la **version exacte** du
  kernel de l'invité (ex. `5.15.x microsoft-standard-WSL2` ou `6.6.x`) avec `CONFIG_DEBUG_INFO`.
- **CR3 invité** : base des page tables Linux, souvent retrouvée par scan `swapper_pg_dir`.
- **KASLR** : décalage kernel aléatoire à gérer pour localiser les structures.

## Découpage incrémental proposé (à valider)

- **Phase 0 — Détection** : plugin `windows.wsl2` qui, avec les symboles Windows classiques, liste
  les partitions Hyper-V / process `vmmem` trouvés dans le dump. Faisable rapidement, sert de socle.
- **Phase 1 — WSL2TranslationLayer** : GPA → offset hôte, sur **une build Windows fixée** (RE des
  structures VID). Cœur de la recherche.
- **Phase 2 — Stacking + bout-en-bout** : `stack()` automatique → `linux.pstree --layer-name wsl2_...`
  fonctionne. Nommage **déterministe** du layer (dérivé de l'ID de partition) pour la persistance CLI.

## Sources

- https://hvinternals.blogspot.com/2019/09/hyper-v-memory-internals-guest-os-memory-access.html
- https://blog.quarkslab.com/a-virtual-journey-from-hardware-virtualization-to-hyper-vs-virtual-trust-levels.html
- https://dl.acm.org/doi/fullHtml/10.1145/3538969.3544439 (WSL2 Forensics, Boigner)
- https://github.com/volatilityfoundation/volatility3
- https://github.com/microsoft/WSL2-Linux-Kernel
