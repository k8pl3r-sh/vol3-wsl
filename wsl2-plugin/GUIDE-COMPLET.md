# Analyser un invité WSL2 depuis une image mémoire Windows avec Volatility 3
### Dossier technique complet — démarche, jargon et justifications

> **En une phrase** : à partir d'un dump de RAM d'un hôte Windows où tourne WSL2, ce projet permet
> d'exécuter les plugins **Linux** de Volatility 3 (`linux.pstree`, `linux.bash`, `linux.lsof`, …)
> contre la mémoire de l'**invité Linux**, sans avoir à reverser l'EPT/`vid.sys` de Hyper-V.

Ce document est autoportant : il explique *pourquoi* le problème est difficile, *tout le vocabulaire*
nécessaire, *ce qu'on a fait à chaque étape et pourquoi*. Les notes de travail détaillées (journal des
phases) sont dans `notes/`, le mode d'emploi rapide dans `README.md`.

---

## Sommaire

1. [Résumé exécutif](#1-résumé-exécutif)
2. [Le problème : pourquoi c'est difficile](#2-le-problème--pourquoi-cest-difficile)
3. [Glossaire — tout le jargon](#3-glossaire--tout-le-jargon)
4. [La pile complète (schéma)](#4-la-pile-complète)
5. [La démarche phase par phase (avec les « pourquoi »)](#5-la-démarche-phase-par-phase)
6. [Décisions de conception & justifications](#6-décisions-de-conception--justifications)
7. [Le point subtil : VMCOREINFO vs find_aslr, et le KASLR](#7-le-point-subtil--vmcoreinfo-vs-find_aslr-et-le-kaslr)
8. [Pièges rencontrés](#8-pièges-rencontrés)
9. [Limites & portée](#9-limites--portée)
10. [Reproduire — tutoriel pas à pas](#10-reproduire--tutoriel-pas-à-pas) → **[`PAS-A-PAS.md`](PAS-A-PAS.md)**
11. [Références](#11-références)

---

## 1. Résumé exécutif

WSL2 n'est pas une émulation : c'est une **vraie VM Linux légère** (« utility VM ») pilotée par
l'hyperviseur **Hyper-V**. Quand on capture la mémoire physique de l'hôte Windows, les pages de RAM de
cet invité Linux **sont dans le dump** — mais illisibles de façon cohérente sans deux briques :

1. une **traduction d'adresses** entre l'espace de l'invité et le fichier de dump ;
2. des **symboles** décrivant les structures du noyau Linux invité.

Ce projet fournit ces deux briques sous forme d'un plugin/layer Volatility 3 hors-arbre :

- **`windows.wsl2`** — détecte les VMs Hyper-V et les distros WSL (sans symboles Linux).
- **`WSL2Layer` + `WSL2Stacker`** — construisent l'espace mémoire de l'invité et l'insèrent dans la
  pile Volatility, si bien que **tous** les plugins `linux.*` fonctionnent contre l'invité.
- **Un ISF** (table de symboles) généré depuis le **BTF** du noyau, sans recompilation.

Résultat validé : `linux.pstree` sur un dump Windows de 33 Go liste les 152 processus de l'invité WSL2,
jusqu'au `sleep 1000000` planté comme repère, et `linux.bash` reconstitue l'historique shell.

---

## 2. Le problème : pourquoi c'est difficile

### 2.1 « Voir » des octets ≠ « interpréter » de la mémoire

Un scan de signatures (`banners.Banners`) retrouve la chaîne « Linux version … » dans le dump. Ça
prouve seulement que **des pages de l'invité sont présentes**. Ça ne permet pas de lister des
processus : pour ça il faut *parcourir des structures* (partir du symbole `init_task`, suivre une liste
chaînée de `task_struct`, déréférencer des pointeurs). Chaque pointeur est une **adresse** qu'il faut
savoir traduire en octet réel.

### 2.2 Le double fossé d'adressage

Un pointeur du noyau invité est une **adresse virtuelle** (VA). Pour le lire dans le dump, il faut
traverser **deux** niveaux de pagination imbriqués :

```
VA invité  ──(page tables Linux)──►  GPA  ──(EPT/Hyper-V)──►  SPA (= offset fichier du dump)
```

- **VA → GPA** : la pagination classique du noyau Linux. Volatility sait déjà le faire (`LinuxIntel`).
- **GPA → SPA** : la virtualisation Hyper-V. **C'est le trou.** L'adresse « physique » que voit
  l'invité (GPA) n'est **pas** l'adresse physique de l'hôte (SPA) : l'hyperviseur mappe les GPA vers
  des pages hôtes éparpillées, via une table de type EPT (Intel) / NPT (AMD) gérée par `vid.sys`.
  Cette table n'est **pas documentée** publiquement.

### 2.3 Le second fossé : les symboles

Même avec la bonne adresse, Volatility doit connaître la **disposition** des structures de *ce* noyau
précis (offset de `pid`, `comm`, `tasks`… dans `task_struct`). C'est l'**ISF**. Or il n'existe **aucun
serveur de symboles public pour Linux** (contrairement à Windows via Microsoft). Il faut le fabriquer.

### 2.4 Pourquoi Windows « marche » tout seul, pas Linux

Le dump **est** une image physique Windows native : les trois briques (couche physique + traduction
`WindowsIntel32e` + symboles nt téléchargés automatiquement via le GUID du PDB) existent d'office. Pour
l'invité WSL2, il manque exactement la traduction GPA→SPA **et** l'ISF Linux. Tout le projet consiste à
fabriquer ces deux pièces manquantes.

---

## 3. Glossaire — tout le jargon

### 3.1 Forensique mémoire — bases

- **Dump / image mémoire** : copie brute de la RAM physique, ici capturée avec **WinPMEM** (33 Go).
- **Adresse physique / virtuelle** : le CPU manipule des adresses **virtuelles** ; la **pagination**
  (page tables) les traduit en **physiques**. Un dump brut = l'espace physique tel quel.
- **Page table / DTB (Directory Table Base)** : racine des tables de pages d'un contexte. Sur x86-64
  c'est le registre **CR3**. Sous Windows, chaque process a son DTB (`DirectoryTableBase` dans
  l'`EPROCESS`). Volatility en a besoin pour « voir » l'espace virtuel d'un process.
- **KASLR** (*Kernel Address Space Layout Randomization*) : à chaque boot, le noyau est chargé à un
  décalage aléatoire. Les adresses réelles = adresses de référence + un *shift* qu'il faut retrouver.

### 3.2 Volatility 3 — l'architecture

- **Layer (couche)** : objet qui répond à `read(offset, length)`. On les **empile** : un *physical
  layer* lit le fichier ; un *translation layer* traduit des adresses d'un espace vers un autre en
  s'appuyant sur la couche du dessous.
- **`TranslationLayerInterface`** : l'interface d'un layer de traduction (`mapping()`, `is_valid()`).
  Notre `WSL2Layer` l'implémente (via la classe utilitaire `SegmentedLayer`).
- **`SegmentedLayer`** : layer défini par une liste de **segments** `(logique, mappé, longueur)` au-
  dessus d'une couche de base. Idéal pour une carte linéaire par morceaux — exactement notre GPA→VA.
- **`LinuxIntel` / `LinuxIntel32e`** : layers **fournis** qui font VA invité → GPA (pagination Linux
  x86-64, 4/5 niveaux). Réutilisables tels quels au-dessus de n'importe quelle couche « physique »
  valide — y compris notre `WSL2Layer`.
- **`LayerStacker` / stacking** : mécanisme qui, à partir du fichier, essaie tous les *stackers*
  connus pour construire une pile cohérente.
- **Stacker (`StackerLayerInterface`)** : classe avec une méthode `stack(context, layer_name)` qui
  tente de poser une couche sur une autre. Deux attributs clés :
  - `stack_order` : ordre d'essai (plus petit = plus tôt).
  - `exclusion_list` : liste d'OS de plugins pour lesquels ce stacker **ne** tourne **pas**
    (ex. le stacker Windows a `["mac","linux"]` → il ne tourne pas pour un plugin `linux.*`).
- **Automagic** : composants qui remplissent la config avant l'exécution du plugin (le `LayerStacker`
  en fait partie ; `pdbscan` trouve le noyau Windows ; `LinuxSymbolFinder` associe la bannière à l'ISF).
- **`Context`** : registre central des layers et tables de symboles d'une **session**. ⚠️ **Non
  persistant** entre deux commandes `vol` (chaque exécution repart de zéro) — d'où l'importance du
  **nommage déterministe** des couches.
- **`RequirementInterface`** : un plugin *déclare* ses besoins (`ModuleRequirement`,
  `TranslationLayerRequirement`, `SymbolTableRequirement`, `VersionRequirement`…) au lieu de parser des
  arguments. L'automagic les satisfait.
- **`TreeGrid`** : format de sortie de tous les plugins (grille typée, hiérarchie possible). Un plugin
  ne fait pas de `print()`, il retourne un `TreeGrid` ; le *renderer* (CLI/JSON…) l'affiche.
- **Module** : une table de symboles *liée* à une couche à un offset (le `kernel_virtual_offset`). Les
  plugins reçoivent un « kernel » de ce type.

### 3.3 Virtualisation Hyper-V / WSL2

- **Hyper-V** : hyperviseur de type 1 de Microsoft. WSL2 (et Docker Desktop) tournent comme des
  **utility VMs** légères au-dessus.
- **Partition** : une VM Hyper-V, identifiée par un **GUID**. La partition « racine » = l'hôte Windows.
- **`vid.sys`** (*Virtualization Infrastructure Driver*) : pilote hôte qui gère les partitions et la
  table **GPA→SPA** de chaque VM. Structures non documentées (base des projets LiveCloudKd/MemProcFS).
- **GPA / SPA** : *Guest Physical Address* (ce que l'invité croit être sa RAM physique) / *System
  Physical Address* (la vraie RAM hôte = offset dans le dump).
- **EPT / SLAT** : *Extended Page Tables* / *Second Level Address Translation* — le mécanisme matériel
  qui virtualise la « physique » invitée.
- **`vmmem` / `vmmemWSL`** : process hôte « minimal » dont le **working set contient la RAM de
  l'invité**. `vmmemWSL` = la VM WSL2 ; `vmmemCmZygote` = Docker Desktop.
- **`vmwp.exe`** (*Virtual Machine Worker Process*), **`vmcompute.exe`** (*Host Compute Service*, HCS),
  **`wslservice.exe` / `wslhost.exe` / `wslrelay.exe`** : la chaîne de contrôle côté hôte. Le GUID de
  partition se lit dans la ligne de commande de `vmwp.exe`.
- **Modèle mono-VM de WSL2** : **tous** les distros WSL2 partagent **une seule** utility VM
  (`vmmemWSL`, un seul noyau). « Plusieurs WSL » = plusieurs distros *dans* cette VM ; la distinction se
  fait *à l'intérieur* de l'invité (namespaces), pas au niveau des VMs.

### 3.4 Noyau Linux & symboles

- **`task_struct`** : structure décrivant un processus/thread Linux. La liste chaînée `tasks` relie
  tous les processus depuis **`init_task`**.
- **`init_task` / `swapper` (« swapper/0 »)** : la tâche « idle » du CPU0, point d'ancrage de
  l'énumération. Son champ `comm` vaut littéralement `swapper/0` — signature utilisée pour la localiser.
- **`init_top_pgt` / `swapper_pg_dir`** : le PGD (page global directory) du noyau — le **DTB** de
  l'invité. Sur x86-64 récent c'est `init_top_pgt`.
- **ISF** (*Intermediate Symbol Format*) : JSON décrivant types + adresses des symboles du noyau, que
  Volatility charge pour interpréter la mémoire.
- **DWARF / `dwarf2json`** : la voie classique — compiler le noyau avec infos de debug DWARF puis
  convertir en ISF. Lourd (recompilation).
- **BTF** (*BPF Type Format*) : infos de types **embarquées dans le noyau lui-même**
  (`/sys/kernel/btf/vmlinux`) quand `CONFIG_DEBUG_INFO_BTF=y`. Beaucoup plus léger que DWARF.
- **`kallsyms` / `System.map`** : la table **noms → adresses** des symboles. `kallsyms`
  (`/proc/kallsyms`) donne les adresses **runtime** (KASLR appliqué) ; un `System.map` de build donne
  les adresses **link-time**. Distinction cruciale — voir §7.
- **`btf2json`** : outil qui produit un ISF Volatility 3 depuis **BTF + System.map**, sans recompiler.

---

## 4. La pile complète

```
┌───────────────────────────────────────────────┐
│  linux.pstree / linux.pslist / linux.bash …    │  plugins Linux STANDARD (inchangés)
├───────────────────────────────────────────────┤
│  LinuxIntel32e            VA invité → GPA        │  FOURNI — DTB via find_aslr (KASLR dynamique)
├───────────────────────────────────────────────┤
│  WSL2Layer                GPA → VA de vmmemWSL   │  À NOUS — SegmentedLayer, 2 segments (VADs)
├───────────────────────────────────────────────┤
│  process layer vmmemWSL   VA hôte → phys hôte    │  FOURNI — page tables de vmmemWSL (add_process_layer)
├───────────────────────────────────────────────┤
│  WindowsIntel32e          VA hôte → phys hôte    │  FOURNI
├───────────────────────────────────────────────┤
│  FileLayer                le dump brut           │  FOURNI
└───────────────────────────────────────────────┘
```

**L'idée-clé** : au lieu de reverser l'EPT, on a remarqué que la RAM de l'invité est **déjà lisible**
comme une fenêtre d'adresses **virtuelles** dans le process `vmmemWSL`. Or Volatility sait déjà lire
l'espace virtuel d'un process (ses page tables encodent l'éparpillement des pages hôtes). Notre layer
n'a donc plus qu'à faire une petite translation **GPA → VA de vmmemWSL**, et le reste est fourni.

---

## 5. La démarche phase par phase

L'approche a été **incrémentale et vérifiable** : chaque phase produit un résultat testable sur le dump
réel avant de passer à la suivante. Cibles de test : hôte Windows build 26100/26200, noyau
`6.6.87.2-microsoft-standard-WSL2`, distro Ubuntu, repère `sleep 1000000`.

### Phase 0 — Détection *(pourquoi : établir le terrain, sans dépendre des symboles Linux)*

Plugin **`windows.wsl2`**. Avec les seuls symboles Windows, il localise les empreintes de WSL2 :

- la chaîne `wslservice.exe → vmcompute.exe → vmwp.exe → vmmemWSL` (via `windows.pslist`) ;
- le **GUID de partition** extrait de la cmdline de `vmwp.exe`
  (`459bcf75-eceb-4e7e-ada4-8de44a583810`) — futur nom déterministe du layer ;
- les **distros** WSL lues dans le registre `…\CurrentVersion\Lxss` (Ubuntu, docker-desktop), avec
  l'état *running* corrélé via `wslhost.exe --distro-id … --vm-id …`.

*Pourquoi commencer là* : ça donne les **ancres** (le process `vmmemWSL`, PID 32440, EPROCESS
`0xbd068e6350c0`) sans aucun ISF, et ça valide qu'on lit correctement le dump hôte.

### Phase 1 — Le translation layer *(le cœur ; pourquoi : c'était réputé le plus dur)*

Le glossaire du projet prévoyait un **reverse de l'EPT/`vid.sys`**. On a d'abord **regardé les VADs**
(régions mémoire) de `vmmemWSL` avec `windows.vadinfo` — et surprise : seulement **2 grosses régions
`PAGE_READWRITE` contiguës** (~3,88 GiB + ~11,68 GiB = **15,56 GiB = 50 % de la RAM hôte** = le plafond
mémoire WSL2 par défaut). Le découpage en deux correspond au **trou PCI classique à 4 Go** :

```
GPA 0x0          → VA 0x1ab03440000   (RAM basse, sous le trou PCI)
GPA 0x100000000  → VA 0x1abfb440000   (RAM haute)
```

**Conclusion décisive** : la RAM invitée est la fenêtre VA de `vmmemWSL`, et ses page tables encodent
déjà l'éparpillement des pages hôtes. Donc **pas besoin de reverser l'EPT** : un `SegmentedLayer` à 2
segments GPA→VA au-dessus du *process layer* de `vmmemWSL` suffit.

**Validation sans ISF** (`windows.wsl2walk`) : on scanne la bannière Linux *à travers* le layer et elle
ressort à des **GPA cohérentes** (`0x337400000`…). La chaîne `GPA → VA vmmem → page tables → hôte →
fichier` est prouvée. Recoupement : la page bannière hôte `0x3b8840000` ↔ VA vmmem `0x1ae32840000` ↔
GPA `0x337400000`.

### Phase 2 — Les symboles (ISF via BTF)

#### btf2json vs dwarf2json — et *pourquoi* aucune recompilation

Volatility a besoin d'un **ISF** : un JSON décrivant (a) la **disposition des types** du noyau (offset
de chaque champ dans `task_struct`, etc.) et (b) l'**adresse des symboles** (`init_task`,
`init_top_pgt`…). Deux outils produisent un ISF, depuis des sources différentes :

**`dwarf2json` (la voie classique)**
- Entrée : un **`vmlinux` ELF contenant les infos de debug DWARF**, produites uniquement si le noyau a
  été compilé avec `CONFIG_DEBUG_INFO=y`. DWARF décrit *tout* (types, offsets, variables, fonctions).
- Le problème : un noyau de **production est *strippé*** — pas de DWARF. Pour en avoir, il faut soit un
  **paquet de debug** (`linux-image-*-dbgsym`) — **inexistant** pour le noyau Microsoft WSL2 —, soit
  **recompiler** le noyau avec les symboles de debug (sources au tag exact, `make`, 30–60 min, un
  `vmlinux` avec DWARF). *C'est ça*, « la recompilation » qu'on évite.

**`btf2json` (notre voie)**
- Entrée : le **BTF** + un **System.map** (adresses) + la **bannière**.
- Le **BTF** (*BPF Type Format*) est une description **compacte des types** que le noyau **embarque en
  lui-même** à la compilation dès `CONFIG_DEBUG_INFO_BTF=y` (par défaut sur les noyaux récents, **dont
  WSL2**). Inventé pour eBPF/CO-RE (accès aux structs par nom, portable entre versions), il contient
  **exactement** ce qu'il faut à Volatility : **layouts de structs et offsets de champs**.
- **Pourquoi aucune recompilation** : l'info de types (BTF) est **déjà dans le noyau qu'on analyse**
  (`/sys/kernel/btf/vmlinux` sur un système vivant, ou la section `.BTF` de l'image strippée). On
  l'**extrait**, on ne la **reconstruit** pas.
- Ce que le BTF **n'a pas** : les **adresses** (BTF = types seuls) → d'où le **System.map/kallsyms** en
  complément. Résumé : **BTF = les types, kallsyms = les adresses.**

| | dwarf2json | btf2json |
|---|---|---|
| Source des **types** | DWARF (noyau compilé en debug) | **BTF** (déjà dans le noyau) |
| Source des **adresses** | DWARF / System.map | **System.map / kallsyms** |
| Nécessite noyau debug / **recompilation** | **Oui** (ou paquet dbgsym) | **Non** |
| Vitesse | ~18 s | ~1,5 s |
| Complétude | Exhaustive | Très bonne (types retenus par le BTF) |

Seul « manque » possible du BTF : de rares types non retenus (notre avertissement « 6 symbols reference
missing types » sur 190 k — négligeable). DWARF est exhaustif, mais au prix de la recompilation.

#### Récupérer les fichiers — y compris **sans accès à la machine WSL** (dead-box)

Dans *ce* projet on avait la machine, donc chemin le plus court : extraire depuis l'**invité qui
tournait** (une fois, en root). Voir `PAS-A-PAS.md` pour les commandes exactes. En résumé : `BTF` +
`kallsyms→System.map` + bannière (`/proc/version`), puis `btf2json`.

⚠️ **Mais en forensique réelle, le poste d'analyse n'a *pas* la machine WSL** (analyse « dead-box », on
n'a que le dump). Trois façons d'obtenir l'ISF **sans la cible** :

1. **Carver BTF + kallsyms depuis le dump lui-même** — ✅ **validé sur ce projet.** Le blob BTF
   (`/sys/kernel/btf/vmlinux`) et les tables kallsyms **sont en mémoire noyau** → présents dans notre
   `WSL2Layer`. Recette : `layerwriter` exporte l'espace GPA de la `WSL2Layer` → **`pakunoda extract`**
   carve BTF+kallsyms et génère l'ISF → `linux.pstree` sur le dump d'origine (repère `sleep` retrouvé).
   pakunoda a produit **115 943 symboles, 32/33 plugins prêts**, **sans jamais toucher la machine WSL**.
   Recette exacte : `PAS-A-PAS.md` § « Variante 100 % dump-only ».
2. **Rebâtir depuis les sources publiques, à la version du dump.** La **bannière** (lue dans le dump)
   donne la version (`6.6.87.2-microsoft-standard-WSL2`) ; Microsoft publie les sources à ce tag. On
   compile (config WSL2 = `CONFIG_DEBUG_INFO_BTF` déjà activé) → `vmlinux` (`.BTF` + `System.map`) →
   `btf2json`. Aucun accès à la cible.
3. **Une bibliothèque d'ISF pré-générés** (ci-dessous) — l'idéal opérationnel.

#### Pré-générer une bibliothèque d'ISF (depuis le repo noyau) — *« on ne peut pas tout générer en avance ? »*

**Oui, et c'est même la bonne approche pour la forensique réelle.** Principe des « symbol packs » : pour
chaque version de noyau WSL2, produire l'ISF **une fois**, à l'avance, et le déposer dans
`symbols/linux/`. Volatility choisit le bon **automatiquement par la bannière** → l'analyste n'a plus
rien à générer par cas, ni accès à aucune machine.

*Comment (en CI, hors ligne)* : pour chaque tag `linux-msft-wsl-<version>` → obtenir un `vmlinux` avec
section `.BTF` + `System.map` → `btf2json --btf vmlinux --map System.map` → ISF indexé par bannière.

⚠️ **Le piège de la bannière** (crucial) : la bannière inclut des **métadonnées de build** (version gcc,
`user@host` de compilation, **timestamp** `#1 SMP … <date>`). Un noyau **recompilé soi-même** aura donc
une bannière **différente** du binaire officiel Microsoft → Volatility **ne matchera pas**. Deux parades :
- **Partir du binaire noyau *officiel* Microsoft** (qui porte la vraie bannière + le BTF) plutôt qu'un
  rebuild : en extraire `vmlinux` (`scripts/extract-vmlinux` depuis le `bzImage`) puis `btf2json`. Le
  binaire WSL2 est livré par `wsl --update` (fichier `kernel` sous `%ProgramFiles%\WSL` /
  `%SystemRoot%\System32\lxss\tools`).
- Ou **forcer la bannière** : `btf2json --banner "<bannière exacte du dump>"` — la bannière n'est que la
  *clé de matching* ; tant que **types** et **adresses** correspondent au noyau, on la fixe à celle du dump.

**Bonus** : un ISF bâti depuis un `vmlinux`/System.map officiel a des adresses **link-time** (non
relocalisées) — *plus robuste* que notre ISF kallsyms (runtime) : il marche avec **les deux** mécanismes
KASLR de Volatility (`find_aslr` *et* VMCOREINFO). Voir §7.

#### Le patch de schéma (obligatoire pour tout ISF btf2json), reproductible

Volatility valide chaque ISF contre un schéma JSON. btf2json déclare sa source de symboles avec
`kind: btf`, or le schéma n'autorise que `dwarf|symtab|system-map` → l'ISF est **rejeté**. Il faut
ajouter `btf` (et `symdb`) au motif. **Reproductible pour n'importe quel analyste** :

```bash
# 1) localiser le(s) schéma(s) contenant le motif :
grep -rl "dwarf|symtab|system-map" volatility3/volatility3/schemas/
#    → schema-6.2.0.json  et  schema-6.3.0.json

# 2) patcher (idempotent) :
sed -i 's/(dwarf|symtab|system-map)/(btf|symdb|dwarf|symtab|system-map)/g' \
    volatility3/volatility3/schemas/schema-6.2.0.json \
    volatility3/volatility3/schemas/schema-6.3.0.json
```

À la main : ouvrir le schéma, chercher `"pattern": "^(dwarf|symtab|system-map)$"`, remplacer par
`"^(btf|symdb|dwarf|symtab|system-map)$"`. Le champ `metadata.format` de l'ISF (ici `6.2.0`) indique
quel schéma s'applique — patcher les deux par sécurité. (btf2json fournit ce patch dans son README ;
c'est un point de friction connu, de futurs Volatility pourraient accepter `btf` nativement.)

### Phase 3 — L'intégration (le stacker)

**But** : que `vol -f dump linux.pstree` fonctionne « tout seul » (et tous les `linux.*`), sans que
l'analyste connaisse notre tuyauterie.

#### Comment Volatility choisit ses stackers (et le nœud du problème)

Avant d'exécuter un plugin, `choose_os_stackers(plugin)` déduit la « catégorie » du plugin de son
module : `plugin.__module__.split(".")[2]` → `"linux"` pour `linux.pstree`, `"windows"` pour
`windows.pslist`. Puis il ne garde que les stackers dont l'`exclusion_list` **ne contient pas** cette
catégorie. Valeurs des stackers natifs :

| Stacker | `stack_order` | `exclusion_list` | tourne pour `linux.*` ? |
|---|---|---|---|
| Elf / Lime / Qemu / AVML (physiques) | 10 | — | oui |
| WindowsCrashDump | 11 | — | oui |
| Vmware | 20 | — | oui |
| **`LinuxIntelVMCOREINFOStacker`** | **34** | `["mac","windows"]` | oui |
| **`LinuxIntelStacker`** | **35** | `["mac","windows"]` | oui |
| MacIntelStacker | 35 | `["windows","linux"]` | non |
| **`WindowsIntelStacker`** | **40** | `["mac","linux"]` | **NON (exclu)** |
| `pdbscan` (symboles nt) | — | `["linux","mac"]` | **NON (exclu)** |

**Le nœud** : pour un plugin `linux.*`, **toute l'automagic Windows est exclue** (stacker + pdbscan). Or
notre invité vit *dans* un hôte Windows : sans couche Windows, impossible d'atteindre `vmmemWSL`.

#### Contourner l'exclusion

L'`exclusion_list` ne filtre que l'**ensemble auto-exécuté** (`choose_os_stackers`). Elle **n'empêche
pas** d'**appeler soi-même** les classes Windows en tant que *classmethods*. Notre **`WSL2Stacker`** —
bien présent dans l'ensemble linux (`exclusion_list=["mac","windows"]`) — invoque donc **manuellement**
le bootstrap Windows :

```
WSL2Stacker.stack(FileLayer)                      # notre stacker (ordre 33)
  ├─ WindowsIntelStacker.stack(FileLayer)         # → WindowsIntel32e (+ DTB hôte)   [appel direct]
  ├─ PDBUtility.pdbname_scan(win) → GUID/age/mz    # localise ntoskrnl               [appel direct]
  ├─ PDBUtility.load_windows_symbol_table(...)     # → symboles nt (télécharge le PDB)[appel direct]
  ├─ context.module(nt, win, kvo)                  # → module noyau Windows utilisable
  ├─ build_wsl2_layer(...)                         # → process layer vmmemWSL + WSL2Layer
  └─ LinuxIntelStacker.stack(WSL2Layer)            # → LinuxIntel32e (KASLR par scan) [appel direct]
     ⇒ retourne LinuxIntel
```

#### Comment fonctionne l'empilement, et *pourquoi* `stack_order = 33`

`stack_layer` part du `FileLayer` (`initial_layer`), puis **boucle** : il essaie les stackers **triés
par `stack_order` croissant** sur `initial_layer` ; le **premier** qui retourne une couche gagne, ce
stacker est **retiré** de la liste, `initial_layer` devient la nouvelle couche, et on recommence —
jusqu'à ce qu'aucun ne s'applique.

Le choix **33** est délicat :
- **< 34** : passer **avant** `LinuxIntelVMCOREINFOStacker` (34) et `LinuxIntelStacker` (35). Sinon, sur
  le `FileLayer` brut, VMCOREINFO/LinuxIntel bâtiraient une couche Linux directement sur la *physique
  hôte* (la bannière y est !) → DTB erroné, résultat cassé. À 33, **notre** stacker consomme le
  `FileLayer` en premier.
- **> 20** : après les stackers physiques bas niveau (Elf/Lime/Qemu=10, Vmware=20) qui, de toute façon,
  renvoient `None` sur une image Windows brute.
- Et **notre stacker construit lui-même `LinuxIntel` et le retourne** (au lieu de la `WSL2Layer` brute).
  Comme le résultat est une couche `intel.Intel`, quand la boucle réessaie VMCOREINFO(34) et
  LinuxIntel(35) dessus, ils **bailent** aussitôt (`isinstance(layer, intel.Intel) → None`, lignes 35 et
  261 de `automagic/linux.py`) → **pas de double traitement**, et c'est le bon mécanisme KASLR qui gagne
  (voir §7).

**Garde-fous** : `WSL2Stacker.stack` retourne `None` (et laisse la main aux stackers natifs) si la
couche de base est déjà un `intel.Intel`, si l'OS n'est pas Windows, ou s'il n'y a aucun `vmmem` → un
dump Linux natif ou une analyse Windows normale ne sont **jamais** perturbés.

Résultat : `linux.pstree`, `linux.pslist`, `linux.bash`, `linux.lsof`… fonctionnent tous sur l'invité.

---

## 6. Décisions de conception & justifications

| Décision | Pourquoi |
|---|---|
| **Clean-room** (doc publique, pas de copie de code AGPL type MemProcFS) | Éviter les contraintes de licence, et comprendre les mécanismes plutôt que copier. |
| **`SegmentedLayer` au-dessus du process layer de vmmem**, pas de reverse EPT | La découverte de la fenêtre VA contiguë de `vmmemWSL` rend le reverse inutile pour WSL2 → bien plus simple et robuste. |
| **Segments dérivés dynamiquement des VADs** (2 plus grandes, `commit_charge>0`) | Générique (pas de valeurs en dur) ; exclut le VAD de réservation `PAGE_NOACCESS` de 4 Go. |
| **ISF via BTF (`btf2json`)**, pas `dwarf2json` | Pas de recompilation du noyau : on exploite le BTF déjà présent + kallsyms de l'invité live. |
| **Nommage déterministe `wsl2_<guid8>`** | Le `Context` n'est pas persistant entre deux `vol` ; un nom dérivé du GUID de partition est reproductible d'une commande à l'autre. |
| **Plugin/layer sous `plugins/windows/`** (pas `layers/`) | Seul le chemin `--plugin-dirs` est auto-importé hors-arbre → c'est ce qui **enregistre** la classe `WSL2Stacker` pour le stacking. |
| **`__init__.py` d'override dans les sous-dossiers** | Sinon un `__init__.py` vide **masque** les plugins natifs (`windows.*`) → le snippet étend `__path__` sur tous les roots. |
| **`exclusion_list=["mac","windows"]` sur `WSL2Stacker`** | Il ne doit s'activer que pour les plugins `linux.*` ; jamais perturber l'analyse Windows normale. |
| **`stack_order=33`** | Avant les stackers Linux (34/35) pour qu'ils s'empilent sur notre couche, après les stackers physiques bas niveau. |
| **Le stacker construit lui-même `LinuxIntel`** | Pour forcer le bon mécanisme de KASLR (voir §7). |
| **Sélection de VM par variable d'env** (`VOL_WSL2_VMID`/`VOL_WSL2_PID`) | Un stacker générique ne peut pas prendre de flag CLI propre ; l'env est le moyen pragmatique et documenté. Défaut = `vmmemWSL`. |

---

## 7. Le point subtil : VMCOREINFO vs find_aslr, et le KASLR

C'était le **bug le plus instructif** du projet, et il répond à la question « et si la VM redémarre,
le KASLR marche encore ? ».

**Deux façons pour Volatility de trouver le DTB + le décalage KASLR de l'invité :**

- **`LinuxIntelVMCOREINFOStacker`** (ordre 34) : lit la note **VMCOREINFO** de l'invité, qui contient le
  `KERNELOFFSET`. Il calcule le shift en **supposant que l'ISF est *non relocalisé*** (adresses
  link-time, KASLR=0).
- **`LinuxIntelStacker`** (ordre 35) : sa méthode **`find_aslr` par scan** cherche la signature
  `swapper/0` dans le dump, localise `init_task`, et calcule le shift **relatif** = (adresse trouvée
  dans le dump) − (adresse dans l'ISF).

**Le piège** : notre ISF vient de **kallsyms**, donc ses adresses sont **runtime** (le KASLR du boot où
on l'a extrait est *déjà* dedans). VMCOREINFO, qui suppose un ISF link-time, **ajoute** alors le KASLR
du dump par-dessus → **double comptage** → symboles faux → `pstree` **vide**.

**La solution** : `find_aslr` par scan est **auto-cohérent** — il compare l'ISF (quel que soit son
offset) à ce qui est *réellement* dans le dump, et en déduit le bon shift. On force donc son usage :
notre `WSL2Stacker` appelle lui-même `LinuxIntelStacker.stack`. Comme le résultat est une couche
`intel.Intel`, les stackers Linux natifs (dont VMCOREINFO) **bailent** dessus
(`isinstance(layer, intel.Intel)` → `None`) et ne le re-traitent pas.

**Preuve de robustesse au KASLR/reboot** : le log a montré
`Linux ASLR shift values determined: physical 302000000 virtual 0`. Le shift est **calculé
dynamiquement depuis le dump**, indépendamment de l'ISF. Conséquence :

> **L'ISF est réutilisable sur n'importe quel boot du même *build* de noyau** (même bannière). Un reboot
> ⇒ nouveau KASLR ⇒ recalculé automatiquement. Seul un **changement de version** du noyau WSL2 impose de
> régénérer l'ISF.

---

## 8. Pièges rencontrés

- **Shadowing du paquet** : ne jamais lancer `python -m volatility3.cli` depuis `vol3-wsl/` — le dossier
  `volatility3/` (racine du clone) masque le paquet installé (`ImportError: classproperty`). Utiliser
  `vol.exe`.
- **`__init__.py` hors-arbre** : les sous-dossiers de plugins doivent contenir le snippet d'override
  (`__path__` étendu), sinon les plugins natifs disparaissent.
- **VADs de vmmem** : filtrer sur `commit_charge > 0` pour exclure la réservation `PAGE_NOACCESS` de 4 Go.
- **Options CLI** : les options globales (`-s`, `-v`, `--stackers`) vont **avant** le nom du plugin ;
  les noms d'options avec underscore deviennent des tirets (`max_hits` → `--max-hits`).
- **Python Windows vs chemins Git-Bash** : le Python Windows ne comprend pas `/c/...` (utiliser `C:/...`).
  À l'inverse, `vol.exe` lancé depuis Git Bash reçoit des chemins `/c/...` correctement convertis par MSYS.
- **PowerShell `>`** écrit de l'UTF-16 → corrompt un JSON/ISF ; utiliser `[IO.File]::WriteAllText`.
- **Schéma Volatility** : patcher `schema-6.2.0.json`/`6.3.0.json` pour accepter `kind: btf`.
- **Bannière exacte** : l'ISF doit embarquer la bannière **au octet près** (avec le `\n` final) pour être
  matché — on la prend depuis `/proc/version`.

---

## 9. Limites & portée

- **Validé pour WSL2** (layout PC « below/above 4 GB », 2 segments). Une **vraie VM Hyper-V complète**
  (non-WSL) pourrait avoir un layout GPA différent → il faudrait alors lire les objets **GPAR** de
  `vid.sys` (signatures `Prtn`/`Mb  `) pour reconstruire la carte, au lieu de l'inférer des VADs.
- **ISF lié au build du noyau** : réutilisable sur reboots, mais un changement de version du noyau WSL2
  impose un nouvel ISF (nouvelle bannière).
- **Pages non résidentes** : seules les pages présentes en RAM au moment de la capture sont lisibles
  (WSL2 utilise de la mémoire dynamique ; certaines pages invité peuvent être comprimées/évincées).
- **VMCOREINFO désactivé de fait** pour notre chemin (ISF runtime). Un ISF *link-time* le réactiverait.
- **Dépendances optionnelles** (`yara`, `pycryptodome`) absentes → certains plugins non liés sont
  indisponibles ; sans effet sur `linux.*`.

---

## 10. Reproduire — tutoriel pas à pas

Le déroulé **complet, commenté, avec le code et les commandes Windows/Linux** (dans l'ordre, sans les
impasses) est dans un fichier dédié : **[`PAS-A-PAS.md`](PAS-A-PAS.md)**.

Version ultra-condensée :

1. **Acquérir** (Windows, admin, WSL2 lancé) : `winpmem_mini_x64_rc2.exe host.raw`
2. **Détecter** : `vol -p ./wsl2-plugin/plugins -f host.raw windows.wsl2.WSL2`
3. **ISF** : obtenir BTF + System.map (invité live, dump *dead-box*, ou repo noyau — cf. §5 Phase 2),
   `btf2json --btf … --map … --banner "…" > symbols/linux/wsl2-<version>.json`, puis patcher le schéma.
4. **Analyser** : `vol -p ./wsl2-plugin/plugins -s ./wsl2-plugin/symbols -f host.raw linux.pstree`
   (multi-VM : `VOL_WSL2_VMID=<guid>` / `VOL_WSL2_PID=<pid>`, défaut `vmmemWSL`).

---

## 11. Références

- Volatility 3 — https://github.com/volatilityfoundation/volatility3
- btf2json (V. Obst) — https://github.com/vobst/btf2json — blog : https://blog.eb9f.de/2024/11/10/btf2json.html
- Hyper-V Internals (Gerhart) — structures VID / accès mémoire invité :
  https://hvinternals.blogspot.com/2019/09/hyper-v-memory-internals-guest-os-memory-access.html
- WinPMEM (Velocidex) — https://github.com/Velocidex/WinPmem
- Noyau WSL2 — https://github.com/microsoft/WSL2-Linux-Kernel
- WSL2 Forensics: Detection, Analysis & Revirtualization (Boigner, 2022) — dl.acm.org 10.1145/3538969.3544439

---

*Journal détaillé par phase : `notes/phase0-detection.md`, `phase1-layer.md`, `phase2-isf.md`,
`phase3-finale.md`. Mode d'emploi : `README.md`. Environnement & cibles : `notes/dev-setup.md`.*
