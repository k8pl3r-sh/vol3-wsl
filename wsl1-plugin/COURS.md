# Cours — WSL1, *pico processes* & analyse mémoire

Comprendre **WSL1** et pourquoi son analyse forensique n'a **rien à voir** avec
WSL2. Fil rouge : le `wsl1-plugin` de ce dépôt.

- Pour les **fondamentaux Volatility** (Context, Layers, Objects, EPROCESS, VAD,
  `vollog`, page-table walk…), voir le cours du wsl2-plugin :
  [`../wsl2-plugin/COURS.md`](../wsl2-plugin/COURS.md). Ici on ne réexplique **que**
  ce qui est spécifique à WSL1.

## Sommaire

- **I.** WSL1 vs WSL2 — deux architectures opposées
- **II.** L'architecture WSL1 (couche de compat, pico process, pico provider, `PicoContext`)
- **III.** Traduction des appels système Linux → NT (aperçu)
- **IV.** L'analyse mémoire WSL1 avec Volatility (détection, code, ce qu'on voit)
- **V.** Limites & pistes

---

# I. WSL1 vs WSL2 — deux architectures opposées

C'est **le** point à intégrer : même *objectif utilisateur* (« faire tourner Linux
sur Windows »), mais deux mécanismes radicalement différents — donc deux
forensiques différentes.

| | **WSL1** | **WSL2** |
|---|---|---|
| Noyau Linux | **aucun** | **vrai** noyau Linux |
| Isolation | processus NT (**pico**) dans l'hôte | **VM** Hyper-V légère (utility VM) |
| Traduction | syscalls Linux → NT par `lxcore.sys` | syscalls exécutés par le vrai noyau |
| « Où » est Linux | dans des structures **noyau NT** (lxcore) | dans la **RAM invitée** (GPA) de la VM |
| Adressage à reconstruire | **aucun** (c'est de la mémoire NT native) | GPA→SPA (fenêtre de `vmmemWSL`) |
| Symboles à fabriquer | **aucun** (ISF Windows auto via PDB) | ISF Linux (BTF + kallsyms) |
| Objet « processus Linux » | `_EPROCESS` avec `PicoContext != NULL` | `task_struct` dans le noyau invité |
| Plugin Volatility | `windows.*` (natif) + notre détection | `linux.*` sur une pile de couches reconstruite |

**Corollaire forensique** : pour WSL1, on **n'a pas** de fenêtre GPA à mapper, pas
de `WSL2Layer`, pas de `LinuxIntel`, pas de BTF/kallsyms à carver. Tout est déjà
dans les **structures Windows**, lisibles avec l'ISF Windows que Volatility charge
tout seul (via le PDB du noyau, cf. cours WSL2 §II.4). D'où un plugin **beaucoup
plus simple**, mais dont la richesse « Linux » est limitée (voir §V).

---

# II. L'architecture WSL1

## II.1 La couche de compatibilité — `lxcore.sys` / `lxss.sys`

WSL1 est une **implémentation du personnalité Linux au-dessus du noyau NT**. Deux
pilotes noyau la portent :

- **`lxcore.sys`** — le cœur (« LXSS core ») : il **implémente la surface d'appels
  système Linux** et la traduit en opérations NT (fichiers via handles NT, mémoire
  via le gestionnaire VM de NT, processus/threads via les *pico processes*, réseau
  via AFD/TDI, etc.). Il maintient l'état « Linux » (PID Linux, table des
  descripteurs, montages VFS `lxfs`/`drvfs`…).
- **`lxss.sys`** — le pilote de façade/session (enregistrement du sous-système,
  interface avec le service **LxssManager** en espace utilisateur). Le partage
  exact des rôles varie selon les versions ; retenir : **lxcore fait le gros
  œuvre**, lxss est la façade.

Ces deux `.sys` chargés dans `PsLoadedModuleList` = **signature forte de WSL1**
(c'est le 1ᵉʳ signal du plugin).

## II.2 Le *pico process* — un processus NT minimal

Un « processus Linux » de WSL1 n'est **pas** émulé : c'est un **vrai processus
NT**, mais d'un genre spécial, le **pico process** (introduit avec Windows 10) :

- C'est un **processus minimal** (`PsCreateMinimalProcess`) : **pas de PEB**, **pas
  de `ntdll`**, pas d'image PE utilisateur au sens classique. Son `_EPROCESS.Peb`
  est donc **NULL**.
- Il n'exécute pas de code Win32 : quand son thread fait un `SYSCALL`, le noyau NT
  ne suit **pas** la table d'appels système habituelle (SSDT) — il **route** l'appel
  vers un **pico provider** (§II.3).

Ainsi WSL1 fait tourner un binaire Linux (ELF) **directement** sur le CPU, avec
l'ordonnanceur et la MMU de NT, mais en **détournant** ses syscalls vers lxcore.

> À ne pas confondre : d'autres processus **minimaux** existent (System, Registry,
> Memory Compression). Ceux-là ne sont **pas** des pico (pas de provider) — ils ont
> un `PicoContext` **NULL**. C'est pourquoi `PicoContext != NULL` isole proprement
> WSL1 (§IV.2).

## II.3 Le *pico provider* & le routage des appels système

Un **pico provider** est un pilote qui s'enregistre via
**`PsRegisterPicoProvider`** en fournissant un jeu de *callbacks* (dispatch des
syscalls, des exceptions, des fautes, terminaison…). Le noyau stocke ces routines
dans un global **`PspPicoProviderRoutines`**.

Séquence, pour un thread de pico process :

```
Thread pico exécute une instruction SYSCALL (ex. Linux write(), n° 1)
      │
   nt!KiSystemCall64  ── voit que le processus est un pico process
      │                   (a un provider) -> NE consulte PAS la SSDT
      ▼
   provider->SystemCall(callback)   ==  lxcore!LxpSyscallDispatch (le "SSDT Linux")
      │
   lxcore traduit l'appel Linux -> opérations NT
   (ex. write(fd) -> NtWriteFile sur le handle NT associé au fd Linux)
```

`lxcore` embarque donc l'équivalent d'une **table d'appels système Linux** et la
logique de chaque appel, exprimée en primitives NT.

## II.4 `EPROCESS.PicoContext` — le fil qui relie tout

Quand lxcore crée un pico process, il attache **son** contexte privé (sa structure
« processus Linux » : PID Linux, fds, etc.) au champ **`_EPROCESS.PicoContext`**.
Conséquences :

- **`PicoContext != NULL` ⇔ pico process** (le marqueur qu'on exploite).
- Le pointeur mène aux **structures internes de lxcore** — malheureusement
  **non documentées** et dépendantes de la version (voir §V).

Sur le noyau de référence (inspecté dans l'ISF), le champ existe :
`_EPROCESS.PicoContext` à l'offset **1600**, un `void*`.

## II.5 Cycle de vie — LxssManager, `/init`, fork

- **LxssManager** (service Windows, `svchost`) gère les *instances* et les distros ;
  au lancement d'une distro WSL1, il démarre un **`/init`** (le PID 1 côté Linux),
  lui-même un **pico process**.
- `/init` *fork/exec* le shell (`bash`) et la suite — chaque `fork` Linux crée un
  **nouveau pico process** (via lxcore). Côté NT, ils apparaissent comme des
  `_EPROCESS` `PicoContext != NULL`, chaînés par parenté (`InheritedFromUniqueProcessId`)
  jusqu'à `/init` / la chaîne LxssManager.
- Il y a **un `/init` par instance** WSL1 (une distro peut avoir sa propre instance).

---

# III. Traduction des appels système Linux → NT (aperçu)

Pour comprendre ce que lxcore « range » en mémoire, quelques correspondances
typiques (conceptuelles) :

| Concept Linux | Réalisation WSL1 (NT) |
|---|---|
| `fork()` / `execve()` | création d'un **pico process**, mise en place de l'espace mémoire NT |
| descripteur de fichier (fd) | **handle NT** (fichier, pipe, socket) dans une table gérée par lxcore |
| système de fichiers `/` | VFS lxcore : **lxfs/wslfs** (métadonnées Linux sur NTFS) ; `/mnt/c` = **drvfs** (redirige vers le volume NTFS) |
| `mmap`, `brk` | gestionnaire de **VM NT** (VAD — cf. cours WSL2 §II.2) |
| signaux | émulés par lxcore via APC/exceptions NT |
| `/proc`, `/sys` | **synthétisés** par lxcore à la volée |

Point clé : ces états vivent dans des **structures NT** (VAD, handles, objets) et
dans les **structures privées de lxcore** — pas dans un « noyau Linux » séparé.

---

# IV. L'analyse mémoire WSL1 avec Volatility

## IV.1 Pourquoi aucun mécanisme WSL2 n'est réutilisé

Puisque les pico processes **sont** des `_EPROCESS` natifs dans l'espace de l'hôte,
on lit tout avec la **pile de couches Windows standard** (FileLayer → Intel hôte)
et l'**ISF Windows** auto-chargé. Donc **pas** de `WSL2Layer`, **pas** de
`LinuxIntel`, **pas** de carveur BTF/kallsyms. Le plugin ne fait « que » **repérer
et enrichir** les objets Windows pertinents.

## IV.2 Les trois signaux de détection

Le plugin `windows.wsl1.WSL1` combine trois signaux **indépendants** :

1. **Pilotes** `lxcore.sys` / `lxss.sys` dans `PsLoadedModuleList` — le plus fort,
   indépendant de la version.
2. **Pico processes** — `_EPROCESS.PicoContext != NULL` (les processus Linux
   effectivement présents).
3. **Distros WSL1 enregistrées** — clé registre `…\CurrentVersion\Lxss`, filtrée
   sur `Version == 1` (les WSL2 portent `Version == 2`). Signal *persistant* même
   si aucun process ne tourne.

**Validé de bout en bout** sur `samples/dump_wsl1.raw` (distro WSL1 active) :
`lxss.sys`+`LXCORE.SYS` détectés et **5 pico processes** listés — 3× `/init`, un
`bash` (PID 2668) et le repère **`sleep` (PID 18900)**, tous `PEB = NULL (pico)` et
`PicoContext != NULL`. (Sur un hôte WSL2, mêmes pilotes mais **0 pico** —
dégradation correcte.) C'est l'équivalent WSL1 du `sleep 1029` qui a validé WSL2.

## IV.3 Le code — helpers réutilisables

Détection des pilotes (via `modules.Modules.list_modules`) :

```python
_LXSS_DRIVERS = ("lxcore.sys", "lxss.sys")

def find_lxss_drivers(context, kernel_module_name):
    for mod in modules.Modules.list_modules(context, kernel_module_name):
        name = mod.BaseDllName.get_string()
        if name.lower() in _LXSS_DRIVERS:
            yield name, int(mod.DllBase), int(mod.SizeOfImage), mod.FullDllName.get_string()
```

Énumération des pico processes (le cœur) :

```python
def list_pico_processes(context, kernel_module_name):
    for proc in pslist.PsList.list_processes(context, kernel_module_name):
        if not proc.has_member("PicoContext"):   # noyau sans notion de pico
            return
        if int(proc.PicoContext) != 0:            # <-- le marqueur WSL1
            yield proc
```

`windows.wsl1pico.WSL1Pico` déroule ensuite chaque pico process et affiche
PID/PPID/COMM (vue NT), `PicoContext`, `PEB` (NULL = confirmation pico), threads,
date de création, actif. Comme un pico process **est** un `_EPROCESS`, on lit ses
champs exactement comme au cours WSL2 §IV.6 (types + couche + offset).

## IV.4 Ce que voient — et ne voient pas — les plugins Windows sur un pico

Puisque le pico process est un `_EPROCESS` :

- ✔ `windows.pslist` / `pstree` les **listent** (mais sans les étiqueter « pico »).
- ✔ `windows.handles` montre leurs **handles NT** (= les fds Linux sous-jacents).
- ✔ `windows.memmap` / VAD montrent leur **mémoire** (l'ELF Linux mappé, le tas…).
- ✘ `windows.dlllist` est ~**vide** : pas de `ntdll`/DLL (processus minimal, pas de PEB).
- ✘ `windows.cmdline` est souvent vide/atypique (pas de `RTL_USER_PROCESS_PARAMETERS`
  classique).

Autrement dit : la **vue NT** (processus, mémoire, handles, threads) est
**pleinement** accessible ; c'est la **sémantique Linux** (nom Linux du process,
PID Linux, chemins Linux des fds) qui manque — elle est dans lxcore (§V).

---

# V. Limites & pistes

## Ce qu'on a reversé de `PicoContext` (build Win 26100)

À l'aide de `windows.wsl1probe` (dump brut + suivi de pointeurs sur le dump réel) :

- **`PicoContext + 0x08` → `_EPROCESS`** (back-pointer) — **vérifié sur les 5 pico**
  (`*(PicoContext+8) & mask == EPROCESS`). Exposé par `wsl1pico` (colonne
  `PicoCtx->EPROC = OK`) : confirme le binding pico ↔ lxcore et **détecte une
  falsification** (un pico forgé donnerait `MISMATCH`).
- **`PicoContext + 0x00` → objet lxcore *partagé*** — pointeur **identique** pour
  tous les pico (et champs identiques) : c'est le **provider/global** de lxcore, pas
  un objet par-processus. Utile pour confirmer le provider, pas pour le PID.
- **Le parent NT ≠ le parent Linux** : NT re-parente les pico vers leur *launcher*
  (`wsl.exe`/broker), donc l'arbre NT ne reflète **pas** `fork()`/`bash→sleep`.

## Ce qui reste dur (le PID Linux)

- **L'état Linux fin est dans lxcore, non documenté.** Le **PID Linux**, la **table
  des fds** et le **VFS** vivent dans une sous-structure **par-processus** atteinte
  via d'autres pointeurs de `PicoContext` — pas un champ trivial de la 1ʳᵉ page. Le
  layout **varie par build** ; le pinner proprement demande les **symboles de
  lxcore.sys** (absents du PDB Windows) ou un RE multi-hop dédié. On **ne devine
  pas** un PID dans un outil forensique → le plugin s'en tient à la **vue NT fiable**
  + le back-pointer vérifié ; `wsl1probe` fournit les dumps pour continuer le RE.
  C'est l'équivalent WSL1 de ce que BTF/kallsyms donnaient « gratuitement » en WSL2.

## Pistes

- **PID Linux** : suivre les pointeurs *par-processus* de `PicoContext` (≠ `+0x0`
  partagé) jusqu'au `LXP_PROCESS`, y localiser le champ PID par corrélation
  (init d'une instance, ordre de création), pour une build donnée → mapping
  « PID NT ↔ PID Linux » et « handle NT ↔ fd Linux ».
- **Pico provider** : résoudre `PspPicoProviderRoutines` et confirmer lxcore (utile
  s'il existe plusieurs providers).
- **Corrélation** : croiser les pico avec les distros `Lxss` (Version==1) et le
  service **LxssManager** pour reconstruire l'arbre d'instances.

## Pour aller plus loin

- Fondamentaux Volatility (Context, Layers, Objects, EPROCESS, VAD, `vollog`) :
  [`../wsl2-plugin/COURS.md`](../wsl2-plugin/COURS.md).
- Code : `plugins/windows/{wsl1,wsl1pico,wsl1probe}.py`. Usage : `README.md` ;
  journal de RE : `notes/detection.md`.
- Références : doc Microsoft « Pico Process Overview », « WSL » ; articles de reverse
  sur `lxcore.sys` (état non officiel, à recouper).
