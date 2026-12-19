# Cours — Mémoire, structures Windows/Linux & Volatility 3

Un cours pour **comprendre les mécanismes** sous le projet `vol3-wsl` (analyser un
invité WSL2 depuis une image mémoire de l'hôte Windows). On part du silicium
(adresses, pagination) et on remonte jusqu'aux classes Volatility.

- Complément de [`GUIDE-COMPLET.md`](GUIDE-COMPLET.md) (le *quoi/pourquoi* du projet)
  et de [`notes/isf-from-dump.md`](notes/isf-from-dump.md) (la recette ISF).
- Ce cours = le *comment ça marche dessous*. Fil rouge : le code du projet.

## Sommaire

- **I. La mémoire** — physique vs virtuelle, pagination x86-64, DTB/CR3, KASLR, GPA vs SPA
- **II. Structures Windows** — EPROCESS, VAD, tables de pages, PDB
- **III. Structures Linux** — task_struct, sections noyau, kallsyms, BTF, banner
- **IV. Volatility 3** — Context, Requirements, Layers, Symbols, Objects, Plugins, Scanners, Automagic/Stackers, `vollog`
- **V. Étude de cas** — le carveur kallsyms, l'ancre BTF, `boottime`/`tk_core`, pakunoda

---

# I. La mémoire, des adresses physiques aux adresses virtuelles

## I.1 Physique vs virtuelle — le problème de base

La RAM physique est un grand tableau d'octets adressés par des **adresses
physiques** (PA). Mais un programme ne manipule jamais de PA : il voit des
**adresses virtuelles** (VA), et le CPU (via la MMU) traduit VA→PA à chaque accès.

Pourquoi cette indirection ?
- **Isolation** : chaque processus a son propre espace VA ; deux processus peuvent
  utiliser la même VA sans se marcher dessus (elles pointent des PA différentes).
- **Non-contiguïté** : une plage VA contiguë peut être éclatée sur des pages
  physiques dispersées (voire absentes = *paged out*).
- **Protections** : lecture/écriture/exécution par page.

**Conséquence forensique n°1** : un dump mémoire brut, c'est de la mémoire
**physique**. Pour retrouver « la VA X du processus P », il faut **rejouer** la
traduction VA→PA — donc lire les tables de pages du processus. C'est *exactement*
le travail d'une *translation layer* Volatility (Partie IV).

## I.2 La pagination x86-64 — le *page-table walk*

Sur x86-64, la MMU traduit par pages de 4 Kio via **4 niveaux** de tables. Une VA
canonique 48 bits se découpe ainsi :

```
 47        39 38        30 29        21 20        12 11         0
+-----------+-----------+-----------+-----------+-------------+
|  PML4 idx | PDPT idx  |  PD  idx  |  PT  idx  |  offset 4K  |
|   9 bits  |  9 bits   |  9 bits   |  9 bits   |   12 bits   |
+-----------+-----------+-----------+-----------+-------------+
```

Le registre **CR3** contient la PA physique de la table racine (PML4). Le walk :

```
CR3 --> PML4[idx1] --> PDPT[idx2] --> PD[idx3] --> PT[idx4] --> page physique
                                        │                          + offset
                    (chaque entrée = 8 octets : PA du niveau suivant + flags)
```

**Que veulent dire ces sigles ?** Ce sont les 4 niveaux de tables (des tableaux de
512 entrées de 8 octets, chacun tenant dans une page de 4 Kio) :

| Sigle | Nom complet | Rôle |
|---|---|---|
| **CR3** | *Control Register 3* | registre CPU qui pointe la **PA physique de la PML4** du contexte courant. C'est **le** point d'entrée du walk ; sa valeur (masquée) = le **DTB** (Windows) / **PGD** (Linux). Chaque processus a son CR3. |
| **PML4** | *Page Map Level 4* | table racine (niveau 4). 512 entrées → PDPT. |
| **PDPT** | *Page Directory Pointer Table* | niveau 3. 512 entrées → PD (ou page de 1 Gio si `PS`). |
| **PD** | *Page Directory* | niveau 2. 512 entrées → PT (ou page de 2 Mio si `PS`). |
| **PT** | *Page Table* | niveau 1. 512 entrées → la page physique finale de 4 Kio. |

Et **`idx`** (index) : chaque tranche de **9 bits** de la VA sélectionne **une**
entrée (0–511) dans la table du niveau correspondant (2⁹ = 512). D'où le découpage
`9+9+9+9+12` : `idx1` indexe la PML4, `idx2` la PDPT, `idx3` le PD, `idx4` la PT, et
les 12 derniers bits = l'offset **dans** la page. « PA physique de la PML4 » = où
commence, en RAM réelle, le tableau racine — c'est CR3 qui la donne.

Chaque **entrée** (PTE/PDE/…) contient la PA de la table suivante et des *flags* :
`P` (Present — sinon la page est absente/*paged out*), `R/W`, `U/S`
(user/superviseur), `PS` (Page Size : si mis en PD → page de **2 Mio**, en PDPT →
**1 Gio**, ce qui court-circuite les niveaux inférieurs).

Point crucial : **pour lire une table de pages, il faut lire de la mémoire
physique**. La MMU lit les entrées *dans la RAM physique*. Donc rejouer un walk
en forensique = lire des octets physiques (dans le dump) à chaque niveau. Une
*translation layer* lit sa *couche de base* (physique) pour résoudre chaque VA.

Le walk, en pseudo-Python (c'est *exactement* ce que fait la couche `Intel` de
Volatility en lisant sa couche de base) :

```python
def virt_to_phys(va, cr3, phys):          # phys = la couche physique (dump)
    idx = [(va >> 39) & 0x1ff, (va >> 30) & 0x1ff,   # PML4, PDPT
           (va >> 21) & 0x1ff, (va >> 12) & 0x1ff]    # PD,   PT
    table = cr3 & ~0xfff                    # base physique de la PML4
    for level, i in enumerate(idx):
        entry = int.from_bytes(phys.read(table + i * 8, 8), "little")  # lit 8 o PHYSIQUES
        if not (entry & 1):                 # bit Present = 0 -> page absente (paged out)
            raise PageFault(va)
        if entry & 0x80 and level < 3:      # bit PS -> grande page (2 MiB / 1 GiB)
            base = entry & ~0xfff
            keep = 12 + 9 * (3 - level)      # bits d'offset conservés
            return (base & ~((1 << keep) - 1)) | (va & ((1 << keep) - 1))
        table = entry & 0x000ffffffffff000  # PA du niveau suivant (masque bits de flags)
    return table | (va & 0xfff)             # PT -> page 4 KiB + offset
```

Retenir : chaque niveau **relit la couche physique** ; le bit `Present` explique
pourquoi certaines VA sont illisibles (`InvalidAddressException` chez Volatility) ;
`PS` gère les grandes pages. C'est la brique de base des couches `intel.*`.

## I.3 Le DTB / CR3 — un espace d'adressage par processus

La valeur de CR3 (appelée **DTB**, *Directory Table Base*, dans le monde Windows)
définit **l'espace d'adressage courant**. Changer de processus = charger un
nouveau CR3. Chaque processus a donc sa propre racine de tables de pages.

- Windows : `EPROCESS.Pcb.DirectoryTableBase` stocke le DTB du processus.
- Linux : `task_struct.mm.pgd` (ou `init_mm.pgd` pour le noyau).

En forensique, pour lire l'espace d'un processus donné, Volatility construit une
*translation layer* paramétrée par **son DTB**. Dans le projet,
`proc.add_process_layer()` fait exactement ça pour `vmmemWSL` (Partie II.5).

## I.4 KASLR / ASLR — le décalage aléatoire

Pour gêner l'exploitation, l'OS **randomise** l'adresse de base du code au boot :
- **ASLR** (user) : bibliothèques/pile/tas à des VA aléatoires.
- **KASLR** (kernel) : le noyau est *lié* (linked) à une base fixe mais **chargé**
  à une base décalée d'un *slide* aléatoire.

Sur x86-64 le noyau Linux est lié à `_text = 0xffffffff81000000`. Au runtime il est
à `0xffffffff81000000 + slide`. Dans notre dump, `slide = 0x33000000`, donc
`_text` runtime = `0xffffffffb4000000`.

**Conséquence** : les adresses lues dans le noyau *live* (ex. kallsyms) sont
*runtime* = liées + slide.

### Qu'est-ce qu'une adresse « canonique » et pourquoi la préférer ?

« Canonique » = **l'adresse telle que l'éditeur de liens l'a fixée** à la
compilation (*link-time*), **avant** tout décalage KASLR. C'est ce que contient un
`System.map` de distribution (`/boot/System.map-…`) ou la sortie de `nm vmlinux` :
KASLR est un phénomène *runtime*, il n'apparaît pas dans ces fichiers. Sur x86-64,
`_text` canonique vaut **toujours** `0xffffffff81000000`.

On la préfère pour deux raisons : (1) elle est **reproductible** (indépendante du
boot) donc un ISF canonique se compare/réutilise ; (2) c'est la **convention**
qu'attend Volatility, qui recalcule lui-même le slide KASLR à l'analyse (en
alignant l'ISF sur le dump, cf. `find_aslr`, Partie IV.9).

### Comment le carveur dé-shifte (mécanisme exact)

Il n'a pas besoin qu'on lui *donne* le slide : il le **déduit**. Les symboles
`_stext`/`_text` décodés depuis kallsyms sont en *runtime* ; leur valeur canonique
est connue (`0xffffffff81000000`). Donc :

```python
slide = m[b"_stext"][1] - 0xFFFFFFFF81000000     # ex. 0xffffffffb4000000 - … = 0x33000000

def canon(addr):
    # ne dé-shifte QUE les vraies adresses noyau ; les symboles percpu absolus
    # (adresses basses < KBASE_LO) sont indépendants du KASLR -> inchangés
    return addr - slide if addr >= KBASE_LO else addr
```

Vérif sur `init_task` : runtime `0xffffffffb620c940 − 0x33000000 =
0xffffffff8320c940` → **exactement** la valeur canonique (celle de l'oracle). Le
`System.map` produit est donc en adresses `nm vmlinux`-compatibles. (`--shifted`
désactive ce dé-shift et garde les adresses runtime — voir IV.3.) Détails : III.3
et V.1.

## I.5 La mémoire dans une VM — GPA vs SPA (le double fossé)

Dans une machine virtuelle, il y a **deux** niveaux de traduction :

```
 VA invité  --(tables de pages de l'invité)-->  GPA  --(EPT/SLAT)-->  SPA
 (guest VA)                            (guest phys)          (system/host phys)
```

- **GPA** (*Guest Physical Address*) : ce que l'invité croit être « sa RAM
  physique ». En réalité c'est une abstraction.
- **SPA** (*System Physical Address*) : la vraie RAM de l'hôte.

### EPT / SLAT — la « deuxième couche » de pagination

Sans virtualisation, la MMU traduit VA→PA (I.2). Avec virtualisation, l'invité
croit produire des adresses « physiques » (GPA), mais ce ne sont **pas** de vraies
adresses hôte. Il faut donc une **seconde** traduction GPA→SPA. C'est le rôle de :

- **EPT** (*Extended Page Tables*, Intel) / **NPT** (*Nested Page Tables*, AMD),
  génériquement **SLAT** (*Second Level Address Translation*).

Concrètement, l'hyperviseur maintient **un deuxième jeu de tables de pages** (même
principe qu'en I.2 : PML4/PDPT/PD/PT, mais indexées par la GPA au lieu de la VA) qui
mappe GPA→SPA. À chaque accès mémoire de l'invité, le matériel fait donc un
**double walk imbriqué** : il traduit VA→GPA avec les tables *de l'invité*, puis
**chaque** adresse physique rencontrée (les bases de tables comprises) est
elle-même re-traduite GPA→SPA par l'EPT. Le pointeur racine de l'EPT (l'**EPTP**)
joue pour la VM le rôle que CR3 joue pour un processus.

**Conséquence forensique** : un dump de **l'hôte** contient des **SPA**. Pour lire
la mémoire de l'**invité**, il faut refaire : VA invité → GPA (tables invité) → SPA
(EPT). Or l'EPT vit dans des structures hyperviseur non documentées (`vid.sys` côté
Hyper-V) : la reconstituer hors-ligne est réputé pénible. C'est le « second fossé »
que ce projet **contourne** (I.6).

## I.6 Le cas WSL2 — pourquoi pas d'EPT à reverser

Découverte clé du projet (cf. `notes/phase0/1`) : la RAM de l'invité WSL2 est une
grande fenêtre **virtuelle** *dans l'espace du processus hôte* `vmmemWSL`. Windows
adosse cette fenêtre à des pages physiques hôte dispersées — **mais les tables de
pages de `vmmemWSL` encodent déjà cette dispersion**. Donc :

```
GPA  ---(map linéaire trivial)-->  VA de vmmemWSL  ---(tables de pages de vmmem)-->  SPA
     WSL2Layer (SegmentedLayer)                    couche de processus vmmem (Volatility)
```

On n'a donc **pas** besoin de reverser l'EPT : il suffit d'un mince mapping
GPA→(VA vmmem) **au-dessus** de la couche de processus vmmem que Volatility sait
déjà résoudre. C'est tout le rôle de `WSL2Layer` (Partie IV.4).

---

# II. Les structures du noyau Windows

Volatility « comprend » Windows grâce à ces structures. Le projet les exploite
pour trouver l'invité.

## II.1 EPROCESS et la liste des processus

Chaque processus Windows est un objet noyau **`_EPROCESS`**. Champs utilisés ici :

| Champ | Rôle |
|---|---|
| `UniqueProcessId` | le PID |
| `InheritedFromUniqueProcessId` | PID du parent |
| `ImageFileName` | nom court (16 octets) — ex. `vmmemWSL` |
| `ActiveProcessLinks` | `_LIST_ENTRY` (liste doublement chaînée de tous les EPROCESS) |
| `Pcb.DirectoryTableBase` | le **DTB** (CR3) du processus |
| `VadRoot` | racine de l'arbre **VAD** (voir II.2) |

La **liste des processus** est un `_LIST_ENTRY` **circulaire doublement chaîné** :
chaque EPROCESS pointe suivant/précédent via son membre `ActiveProcessLinks`. Côté
usage, on appelle simplement :

```python
for p in pslist.PsList.list_processes(context, kernel_module_name):
    name = utility.array_to_string(p.ImageFileName)   # lit les 16 octets -> str
    pid  = int(p.UniqueProcessId)
```

### Sous le capot — le `container_of` (à comprendre absolument)

Le point subtil : les pointeurs `Flink/Blink` de la liste pointent **le membre
`ActiveProcessLinks`**, *au milieu* de la struct `_EPROCESS`, pas son début. Pour
retrouver l'EPROCESS englobant, on **soustrait l'offset du membre**. Volatility le
fait ainsi (extrait réel de `pslist.list_processes`) :

```python
ps_aph = kernel.get_symbol("PsActiveProcessHead").address      # tête de liste (symbole)
list_entry = kernel.object("_LIST_ENTRY", offset=ps_aph)

reloff = kernel.get_type("_EPROCESS").relative_child_offset("ActiveProcessLinks")
eproc  = kernel.object("_EPROCESS",
                       offset=list_entry.vol.offset - reloff,   # <-- container_of
                       absolute=True)

for forward in (True, False):                    # on déroule dans les 2 sens (robustesse)
    for proc in eproc.ActiveProcessLinks.to_list("_EPROCESS", "ActiveProcessLinks",
                                                 forward=forward):
        ...                                       # chaque proc est un _EPROCESS
```

- `relative_child_offset("ActiveProcessLinks")` = offset du membre dans la struct
  (vient de l'ISF) ; `list_entry.vol.offset - reloff` = l'astuce **`container_of`**
  (identique à `CONTAINING_RECORD` en C).
- `.to_list(...)` déroule la chaîne et *yield* des objets `_EPROCESS`.
- **`.vol`** est le « méta » de tout objet Volatility : `p.vol.offset` (où il est),
  `p.vol.layer_name` (dans quelle couche), `p.vol.type_name` (son type). On y
  reviendra en IV.6.

Ce même motif `list_head` + `container_of` régit **aussi la liste des tâches
Linux** (III.1) — le comprendre une fois, c'est le comprendre partout.

`array_to_string` (de `volatility3.framework.objects.utility`) convertit un champ
tableau d'octets en chaîne — un petit exemple de *lecture d'objet* (Partie IV.6).

## II.2 Le VAD (*Virtual Address Descriptors*) — en profondeur

Le noyau ne stocke pas « la liste des pages » d'un processus, mais un **arbre
binaire équilibré** de **plages** de VA réservées/engagées : les **VAD**
(`_MMVAD`), racinés par `EPROCESS.VadRoot`. Chaque nœud décrit une plage `[start,
end]`, un type de mémoire, des protections, et le *commit charge*.

> **Portée : le VAD est par PROCESSUS, pas global à l'hôte.** Chaque `_EPROCESS` a
> son **propre** `VadRoot` décrivant **son** espace d'adressage virtuel. Il n'y a
> pas de « VAD de l'hôte ». Ici on lit spécifiquement les VAD de `vmmemWSL` : ce
> sont *ses* plages VA, et l'une d'elles (immense) est la fenêtre qui contient la
> RAM de l'invité. (Analogie Linux : les VAD ↔ les `vm_area_struct`/VMA d'un
> `mm_struct`, eux aussi par processus.)

### Un nœud VAD, champ par champ

Volatility « étend » le type brut `_MMVAD` avec des **méthodes** (classe
`MMVAD_SHORT` dans `symbols/windows/extensions/`) car la disposition des champs
varie selon les versions de Windows. Points clés du code réel :

**Les bornes sont des *VPN*, pas des octets.** Un **VPN** (*Virtual Page Number*)
est le **numéro de page** d'une adresse = `adresse >> 12` (÷ 4096, car une page
fait 4 Kio = 2¹² octets). Stocker un VPN plutôt qu'une adresse économise 12 bits et
reflète que la mémoire est gérée **par page**. Pour repasser en adresse, on décale
de 12 bits : `adresse = VPN << 12`. C'est le `StartingVpn << 12` du code (à ne pas
confondre avec les *index* de tables de I.2, qui sont d'autres tranches de bits) :

```python
def get_start(self) -> int:                 # 1er octet accessible de la plage
    if self.has_member("StartingVpn"):
        if self.has_member("StartingVpnHigh"):          # Win10+ : VPN sur 64 bits
            return (self.StartingVpn << 12) | (self.StartingVpnHigh << 44)
        return self.StartingVpn << 12                    # VPN -> adresse (×4096)
    elif self.has_member("Core"):                        # variante _MMVAD -> .Core
        ...

def get_end(self) -> int:                   # dernier octet accessible (inclusif)
    return ((self.EndingVpn + 1) << 12) - 1
```

`has_member(...)` est essentiel : le **même** code marche sur Win7/8/10/11 en
testant quels champs existent dans l'ISF (`StartingVpn` vs `Core.StartingVpn` vs
`StartingVpnHigh`). C'est la robustesse « profil-agnostique » de Volatility.

**Le *commit charge* = nombre de pages réellement engagées** (physiques promises,
pas seulement réservées) — c'est ce qui distingue la vraie RAM d'une réservation :

```python
def get_commit_charge(self):
    if self.has_member("CommitCharge"):        return self.CommitCharge
    elif self.has_member("u1"):                return self.u1.VadFlags1.CommitCharge
    elif self.has_member("u"):                 return self.u.VadFlags.CommitCharge
    elif self.has_member("Core"):              return self.Core.CommitCharge
```

### Le parcours de l'arbre lit les *pool tags*

`traverse()` n'est pas un simple parcours d'arbre : à chaque nœud il lit le **pool
tag** (une étiquette de 4 octets posée *juste avant* l'objet dans le pool noyau)
pour savoir dans quel **type** caster le nœud, puis descend gauche/droite :

```python
def get_tag(self):
    vad_address = self.vol.offset
    vad_address -= 12 if _is_64bit else 4      # le tag précède l'objet en mémoire
    return self._context.object(... "bytes", offset=vad_address, length=4).decode()

def traverse(self, visited=None, depth=0):
    tag = self.get_tag()
    if   tag in ("VadS", "VadF"):        target = "_MMVAD_SHORT"   # short : pas de fichier mappé
    elif tag and tag.startswith("Vad"):  target = "_MMVAD"         # full  : peut mapper un fichier
    ...
    yield self.cast(target)                                        # caste au bon type
    yield from self.get_left_child().dereference().traverse(visited, depth + 1)
    yield from self.get_right_child().dereference().traverse(visited, depth + 1)
```

À retenir : (1) le **pool tag** identifie le type d'objet en mémoire (technique
générale de forensique Windows) ; (2) `cast()` réinterprète les mêmes octets sous
un type plus précis ; (3) `dereference()` suit un pointeur vers l'objet enfant.

### Application dans le projet — trouver la RAM invitée

La **RAM de l'invité WSL2** apparaît comme un (ou deux) **énorme(s) VAD engagé(s)**
dans `vmmemWSL`. Le code garde les gros VAD *commit* et rejette la gigantesque
réservation `PAGE_NOACCESS` (commit = 0, qui n'est *pas* de la RAM) :

```python
for vad in proc.get_vad_root().traverse():
    start, end = vad.get_start(), vad.get_end()
    length = end - start + 1
    if length < _MIN_GUEST_SEGMENT:  continue    # < 1 GiB -> pas la RAM invitée
    if vad.get_commit_charge() <= 0: continue    # réservation NOACCESS -> pas de RAM
    big.append((start, length))
big.sort()                                        # par VA croissante
```

Les deux plus grands VAD engagés = *low RAM* (→ GPA 0) et *high RAM* (→ GPA 4 Gio,
au-dessus du trou PCI). D'où les **segments** GPA→VA (Partie II.5). Note : lire
`get_start()` sur un nœud « smeared » (dump incohérent) peut lever
`InvalidAddressException` — d'où le `try/except` dans le vrai code.

## II.3 Les tables de pages Windows

Comme en I.2 : chaque processus a ses tables de pages, racinées par son DTB.
Volatility construit une *Intel layer* (Partie IV.4) paramétrée par le DTB pour
traduire les VA du processus → PA hôte → offset fichier. Pour un processus, on
n'appelle pas ça à la main : `proc.add_process_layer()` crée et enregistre cette
couche et renvoie son nom.

## II.4 Les symboles Windows — PDB, RSDS, `PdbSignatureScanner`

Windows « marche tout seul » sous Volatility parce que Microsoft **publie les
symboles** (PDB) et que le noyau contient sa propre signature de debug :
- Dans l'image du noyau (`ntoskrnl`) se trouve un enregistrement **RSDS** :
  `GUID` + `age` + nom de PDB (`ntkrnlmp.pdb`).
- Volatility **scanne** le dump pour ce RSDS (`PdbSignatureScanner`), en extrait
  `GUID/age`, puis **télécharge/charge** l'ISF correspondant depuis le *symbol
  server* Microsoft (ou un cache).

Dans le projet, comme on lance un plugin *linux*, l'automagic Windows est désactivée
— on refait donc ce bootstrap **à la main** (Partie IV.9) :

```python
win_layer = WindowsIntelStacker.stack(context, file_layer_name, cb)   # couche Intel hôte
for res in pdbutil.PDBUtility.pdbname_scan(context, win_name, 0x1000, _NT_PDBS):
    kernel = res                                                       # trouve GUID/age/MZ
nt_table = pdbutil.PDBUtility.load_windows_symbol_table(context, kernel["GUID"], …)
module   = context.module(nt_table, layer_name=win_name, offset=kernel["mz_offset"])
```

## II.5 Dans le projet — trouver `vmmemWSL` et ses segments GPA

Enchaînement (`wsl2_layer.py`) :
1. `find_vmmem_process` déroule la liste EPROCESS, garde `vmmemWSL` (ou un PID/VMID
   explicite ; le GUID de partition Hyper-V se lit dans la cmdline du parent
   `vmwp.exe`).
2. `proc.add_process_layer()` → couche VA vmmem → PA hôte → fichier.
3. `guest_segments_from_vads` → 2 gros VAD → `[(gpa, va, length)]`
   (`gpa=0` pour le low, `gpa=0x1_0000_0000` pour le high).
4. `WSL2Layer` mappe GPA→VA vmmem au-dessus de la couche vmmem.

---

# III. Les structures du noyau Linux

Côté invité, Volatility a besoin de *symboles* + *types* Linux. Voici ce qu'il y a
en mémoire.

## III.1 `task_struct`, `init_task`, la liste des tâches

Chaque tâche (processus/thread) Linux est une **`struct task_struct`**. La tâche
racine, statique dans le noyau, est **`init_task`** (le *swapper*, PID 0). Champs
clés : `pid`, `comm[16]` (nom court), `tasks` (un `list_head` doublement chaîné),
`mm` (espace mémoire → `mm.pgd` = tables de pages), `cred` (uid/gid).

- `linux.pslist` part de **`init_task`** (adresse fournie par l'ISF) et déroule la
  liste `tasks` — **exactement** le motif `container_of` vu en II.1, côté Linux :

  ```python
  kernel = context.modules["kernel"]
  init = kernel.object_from_symbol("init_task")     # adresse via l'ISF (kallsyms)
  for task in init.tasks:                            # déroule le list_head 'tasks'
      #   'tasks' pointe le membre au milieu de task_struct -> Volatility applique
      #   container_of (offset du membre) pour rendre chaque task_struct entière
      print(int(task.pid), utility.array_to_string(task.comm))
  ```

  Windows `_LIST_ENTRY.ActiveProcessLinks` et Linux `list_head.tasks` sont le
  **même** mécanisme (liste circulaire + `container_of`) — d'où des plugins
  `pslist` structurellement jumeaux.
- **`init_task.comm` vaut `"swapper/0"`** : cette chaîne, unique et présente dans le
  `.data` du noyau, sert d'**ancre** fiable pour localiser l'image noyau en RAM
  (le carveur s'en sert, Partie V.1).

## III.2 L'image noyau en mémoire — sections & KASLR

Le vmlinux chargé expose des **sections** contiguës :

```
_text/_stext ── .text (code) ── .rodata (constantes: BTF, kallsyms, linux_banner) ── .data ── .bss
0xffffffff81000000 (link-time)          + slide KASLR au runtime
```

Deux régions nous intéressent, toutes deux dans `.rodata`, **contiguës** :
- **BTF** (types) et **kallsyms** (symboles) — voisines, à quelques Mo l'une de
  l'autre.
- **`linux_banner`** — juste avant les tables kallsyms.

## III.3 kallsyms — la table des symboles embarquée

Le noyau embarque **sa propre table de symboles** (pour les stack traces, `/proc/
kallsyms`, etc.). C'est notre source d'adresses. Structure (noyau 6.6 x86-64,
`CONFIG_KALLSYMS_BASE_RELATIVE` + `ABSOLUTE_PERCPU`), dans l'ordre mémoire :

```
num_syms | names | markers | [seqs] | token_table | token_index | offsets[] | relative_base
```

- **`token_table`** : 256 petits *tokens* (bouts de chaînes) séparés par `\0`. Les
  noms sont **compressés** en séquences de tokens (compression par sous-chaînes).
- **`token_index`** : 256 `u16` = offset de chaque token dans `token_table` ;
  strictement croissant, `idx[0]=0`. **Toujours 512 octets** (256×2) → sert de
  repère structurel.
- **`names`** : pour chaque symbole, `[longueur][octets-tokens…]` ; le 1ᵉʳ octet
  décodé est le **type** (`T`,`t`,`D`,`d`,`r`,`A`…), le reste le **nom**.
- **`markers`** : offsets tous les 256 symboles (accélère la recherche).
- **`offsets[num_syms]`** (`s32`) + **`relative_base`** (`u64`) : encodent les
  adresses. Décodage (ABSOLUTE_PERCPU) : `offset ≥ 0 → addr = offset` (symboles
  percpu absolus, bas) ; `offset < 0 → addr = relative_base − 1 − offset`.
- **`num_syms`** (`u32`) : nombre de symboles ; placé juste avant `names`, lui-même
  juste après `linux_banner`.

Le **décodage** (extrait simplifié de `kallsyms.py`) — deux étapes :

```python
# a) décompresser un nom : [longueur][indices de tokens…], 1er octet décodé = type
def decode_one(mm, pos, tokens):
    length = mm[pos]; pos += 1
    if length & 0x80:                          # longueur étendue (gros noyaux)
        length = (length & 0x7f) | (mm[pos] << 7); pos += 1
    buf = bytearray()
    for _ in range(length):
        buf += tokens[mm[pos]]                 # chaque octet -> un token (sous-chaîne)
        pos += 1
    return chr(buf[0]), bytes(buf[1:]), pos    # (type 'T'/'t'/'D'…, nom, position suivante)

# b) offset s32 -> adresse (CONFIG_KALLSYMS_BASE_RELATIVE + ABSOLUTE_PERCPU)
def sym_addr(off, relative_base):
    return off if off >= 0 else (relative_base - 1 - off)
#   off >= 0  -> symbole percpu absolu (adresses basses : 0, 0x1000, …)
#   off <  0  -> adresse noyau = relative_base - 1 - off   (le gros des symboles)
```

Le carveur (`plugins/windows/kallsyms.py`) enchaîne : trouve `token_index` (repère
de 512 o commençant par `\0\0`), valide contre `token_table`, décode tous les
`names`, calcule les adresses via `offsets[]`+`relative_base`, **dé-shift** le KASLR
(retranche le slide) → `System.map` **canonique**. Détail des 3 bugs corrigés (pas
de parité du scan, ordre du layout, alignement des marqueurs) :
`notes/kallsyms-options.md`.

## III.4 BTF — les types embarqués

kallsyms donne des **adresses** ; il manque les **types** (à quoi ressemble une
`task_struct` : offsets des champs, tailles). Depuis le noyau 5.2, le vmlinux
embarque **BTF** (*BPF Type Format*) — à l'origine pour eBPF, réutilisé par
Volatility. Structure :

```
[header 24 o] [type section] [string section]
 magic 0xeB9F   suite de descripteurs   noms (NUL-séparés) référencés par offset
 version 1      de types (struct, union,
                enum, ptr, array, …)
```

- Chaque type référence son nom par un **offset** dans la *string section*.
- La *string section* d'un **vrai** BTF noyau = noms ASCII (`long unsigned int\0
  char\0…`). Un en-tête BTF au-dessus de `.rodata` **paginée-out** donne un corps
  poubelle : c'est le test `_btf_looks_real` du plugin (Partie V.2).

Lire l'en-tête (24 octets) — c'est ainsi qu'on localise et mesure le blob :

```python
import struct
# magic(2) version(1) flags(1) hdr_len(4) type_off type_len str_off str_len
magic, ver, _fl, hdr_len, t_off, t_len, s_off, s_len = struct.unpack_from("<HBBIIIII", mm, off)
assert magic == 0xEB9F and ver == 1 and hdr_len == 24     # signature "\x9f\xeb\x01\x00"
total = hdr_len + s_off + s_len                            # taille totale (strings = dernière section)
str_section = mm[off + hdr_len + s_off : off + hdr_len + s_off + s_len]
# un vrai BTF : str_section = b"\x00long unsigned int\x00char\x00…" (dense en lettres)
```

`btf2json` convertit BTF (types) + `System.map` (symboles) + banner → **ISF**.

## III.5 `linux_banner` — la clé d'identification

Chaîne `"Linux version 6.6.87.2-microsoft-standard-WSL2 (…) …\n"`. Rôles :
- **Matching** : Volatility scanne le dump pour cette chaîne et choisit l'ISF dont
  le symbole `linux_banner` porte la même valeur (`constant_data`, base64).
- **Ancre** : `num_syms` est juste après elle en mémoire (pont offset↔VA du carveur).
- Attention : il en existe **plusieurs copies** (buffers de log) ; seule celle
  jouxtant `num_syms` est la vraie (le carveur teste chaque candidate).

## III.6 Pourquoi Linux « ne marche pas tout seul »

Windows : symboles publiés + signature RSDS dans le dump → auto. Linux : **pas** de
PDB, pas de symbol server universel ; le vmlinux distro n'est pas dans le dump. Il
faut donc **fabriquer** l'ISF. La force du projet : tout (BTF + kallsyms + banner)
est **dans le dump** → ISF 100 % dump-only, sans la machine live.

## III.7 `dwarf2json` vs `btf2json` — deux façons de fabriquer l'ISF

Les deux produisent le **même** format (ISF JSON vol3) mais tirent les **types** de
sources différentes :

| | **dwarf2json** (officiel) | **btf2json** (ce projet) |
|---|---|---|
| Source des **types** | **DWARF** — les infos de debug d'un `vmlinux` **compilé avec symboles** (ou paquets `-dbg`) | **BTF** — les types **embarqués dans le noyau** (présents depuis 5.2, à l'origine pour eBPF) |
| Source des **symboles** | table ELF / `System.map` | `System.map` (ici : carvé de kallsyms) |
| Complétude des types | **référence** — très complète, nomme même les structs anonymes | bonne mais **des trous** (ex. type d'un symbole pointant une struct anonyme → `tk_core`, V.3) |
| Disponibilité | exige le `vmlinux` **debug** (gros ; **absent** du dump) | BTF est **dans le noyau, donc dans le dump** |
| Taille | DWARF = énorme (centaines de Mo) | BTF ≈ 6 Mo |
| Maturité | mûr, canonique | plus jeune |

**Pourquoi ce projet utilise btf2json** : `dwarf2json` supposerait qu'on ait le
`vmlinux` avec debug du noyau WSL2 exact — introuvable dans une image mémoire. BTF,
lui, est **présent dans le dump** → c'est ce qui rend possible l'ISF *100 %
dump-only*. Le prix à payer : quelques types que DWARF résoudrait et pas BTF (d'où
`linux.boottime` *broken*, V.3).

Note sur les métadonnées : le plugin `hidden_modules` **exige** un producer
`dwarf2json >= 0.8.0`. `fix_isf_metadata.py` réécrit donc le champ `producer` en
`dwarf2json` (BTF fournit l'info équivalente) — un *shim* de compatibilité assumé,
le même que fait l'oracle pakunoda.

---

# IV. Volatility 3 — l'architecture et les classes

## IV.1 Vue d'ensemble — le flux d'une commande

```
vol -f dump.raw linux.pslist
   │
   1. Context           (le hub : layers + symboles + config + modules)
   2. Automagic         (remplit la config, EMPILE les couches via des Stackers)
   3. Layers            (FileLayer -> Intel/Segmented -> … : traduction d'adresses)
   4. Symbols           (charge l'ISF ; résout noms/types)
   5. Plugin.run()      (déroule init_task via la pile de couches + l'ISF)
   6. Renderer          (TreeGrid -> tableau texte/CSV/JSON)
```

## IV.2 Le `Context` — le hub central

`interfaces.context.ContextInterface` (l'instance concrète : `context.Context`).
C'est **l'état partagé** de toute l'analyse. Il porte :

| Attribut | Contenu |
|---|---|
| `context.layers` | conteneur de **couches** (`LayerContainer`) — `add_layer`, `[name]`, `free_layer_name`, `del_layer` |
| `context.symbol_space` | l'espace de **symboles** (tables d'ISF chargées) |
| `context.config` | l'arbre de **configuration** (`HierarchicalDict`) — clés `chemin/param` |
| `context.modules` | les **modules** (un ISF *ancré* à une couche+offset) |

Méthodes utiles vues dans le code :
- `context.module(table, layer_name, offset)` → un **Module** (Partie IV.6).
- `context.object(type, layer, offset)` → lit un objet typé.
- `context.config[path_join(layer, "param")] = …` → pose un paramètre de config
  qu'une couche lira à sa création.

C'est le premier argument passé partout (`self.context` dans un plugin).

## IV.3 La configuration — `Requirements` & `ConfigTree`

Un plugin (ou une couche) **déclare ses besoins** via `get_requirements()`. Chaque
*requirement* est typé ; l'**automagic** les remplit (interactivement ou par
déduction), et le résultat vit dans `context.config`.

Types vus dans le projet (`configuration.requirements`) :

| Requirement | Usage |
|---|---|
| `ModuleRequirement` | « il me faut un noyau » (Windows/Linux) — le plugin |
| `IntRequirement` | un entier (`--pid`) |
| `BooleanRequirement` | un booléen (`--shifted`) |
| `VersionRequirement` | dépendance de version sur un composant (`PsList >= 3.0.0`) |
| `TranslationLayerRequirement` | « il me faut une couche de traduction » (base_layer de `WSL2Layer`) |
| `ListRequirement` | une liste typée (`segments` : ints) |

Exemple (plugin `wsl2profile`) :

```python
@classmethod
def get_requirements(cls):
    return [
        requirements.ModuleRequirement(name="kernel", architectures=["Intel32","Intel64"]),
        requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(3,0,0)),
        requirements.IntRequirement(name="pid", optional=True),
        requirements.BooleanRequirement(name="shifted", default=False, optional=True),
    ]
```

On lit ensuite `self.config["kernel"]`, `self.config.get("shifted")`, etc.

> **C'est quoi `--shifted` ?** Un booléen de *notre* plugin `wsl2profile`. Par
> défaut (`False`), le `System.map` produit est **canonique** (dé-shifté, adresses
> *link-time* type `nm vmlinux` — voir I.4). Avec `--shifted`, on **désactive** le
> dé-shift et on garde les adresses **runtime** (KASLR appliqué, telles quelles en
> mémoire). « shifted » = *décalé par le KASLR*. On laisse canonique par défaut car
> c'est ce qu'attend Volatility (qui recalcule le slide à l'analyse) ; `--shifted`
> n'est utile que pour comparer/déboguer avec les adresses réellement en RAM.

## IV.4 Les Layers (couches) — le cœur de la traduction d'adresses

C'est **l'idée centrale** de Volatility 3 : une **pile de couches**, chacune
traduisant un espace d'adressage vers celui du dessous, jusqu'au fichier.

Interfaces (`interfaces.layers`) :
- **`DataLayerInterface`** — une source d'octets : `read(offset, length, pad=False)`,
  `write`, `is_valid`, `maximum_address`, `minimum_address`, et **`scan(context,
  scanner)`** (Partie IV.8).
- **`TranslationLayerInterface`** (hérite de la précédente) — ajoute la traduction :
  `mapping(offset, length)` renvoie les tronçons `(offset, length, mapped_offset,
  mapped_length, base_layer)` ; `dependencies` liste les couches de base.

Implémentations utiles :
- **`layers.physical.FileLayer`** — le dump brut : `offset == offset fichier`. La
  base de tout.
- **`layers.intel.Intel` / `Intel32e`** — **rejoue le page-table walk** (I.2) :
  paramétrée par un DTB, elle traduit VA→PA en **lisant sa couche de base**
  (physique). Les variantes OS (Windows/Linux Intel) ne changent que des détails.
- **`layers.segmented.SegmentedLayer`** — un mapping **linéaire par morceaux** :
  une liste `(logical, mapped, length)` traduit `logical → mapped` sans lire de
  tables. C'est la **base de `WSL2Layer`** :

```python
class WSL2Layer(segmented.SegmentedLayer):
    def _load_segments(self):
        # [(gpa, va_vmmem, length, length)] : GPA -> VA de vmmem, linéaire
        self._segments = [...]
```

**La pile complète du projet** (résolution d'une VA invité, de haut en bas) :

```
LinuxIntel   guest VA  --walk tables invité (lit la couche dessous)-->  GPA
  └ WSL2Layer         GPA  --map linéaire segmenté-->                    VA de vmmem
      └ couche vmmem  VA vmmem  --walk tables de vmmem-->                PA hôte
          └ FileLayer PA hôte  --identité-->                            offset fichier
```

### Comment un `read()` cascade (le cœur du mécanisme)

Une couche de traduction ne stocke pas d'octets : elle **traduit puis délègue**.
`read(offset, length)` s'appuie sur `mapping(offset, length)` qui renvoie les
tronçons `(offset, length, mapped_offset, mapped_length, base_layer)`, puis lit
**la couche de base** pour chaque tronçon. Schématiquement :

```python
class TranslationLayer:
    def read(self, offset, length, pad=False):
        out = b""
        for off, ln, mapped_off, mapped_ln, base in self.mapping(offset, length):
            out += self._context.layers[base].read(mapped_off, mapped_ln, pad)  # délègue !
        return out
    # SegmentedLayer.mapping : cherche le segment (logical<=offset<logical+len)
    #   et renvoie mapped = mapped_base + (offset - logical)   (map linéaire)
    # Intel.mapping        : rejoue le page-table walk (I.2) pour obtenir la PA
```

Donc un `layer.read(va, n, pad=True)` tout en haut de la pile déclenche, **en
cascade**, un `read` sur chaque couche du dessous, jusqu'au `FileLayer` qui lit
enfin les octets du fichier :

```
LinuxIntel.read(guest_va)   → mapping = walk tables invité → GPA
   WSL2Layer.read(GPA)      → mapping = segment linéaire   → VA vmmem
      vmmemLayer.read(VA)   → mapping = walk tables vmmem   → PA hôte
         FileLayer.read(PA) → offset fichier                → octets !
```

Deux détails utiles en pratique :
- **`pad=True`** : les trous (pages non mappées/résidentes) sont remplis de zéros
  au lieu de lever une exception — c'est ce que le carveur exploite pour traiter la
  fenêtre GPA comme un `.raw` clairsemé (`layer.read(lo, hi-lo, pad=True)`).
- **`layer.maximum_address` / `minimum_address`** bornent l'espace — on s'en sert
  pour clamper la fenêtre de lecture : `hi = min(layer.maximum_address, anchor + 11*MB)`.

C'est la matérialisation directe de I.2 et I.5.

## IV.5 Les Symbols — ISF, tables de symboles, résolution

Un dump d'octets est muet : rien ne dit *où* est `init_task` ni *à quoi* ressemble
une `task_struct`. Il manque deux informations, fournies par les **symboles** et
les **types** :

- **Symbole** = une **association nom → adresse** (+ éventuellement un type). Ex.
  `init_task @ 0xffffffff8320c940`. C'est ce que produit kallsyms / `nm vmlinux` /
  un `System.map`. Ça répond à « **où** est cette variable/fonction ? ».
- **Type** = la **forme d'une structure** : sa taille et, pour chaque champ, son
  **offset** et son propre type. Ex. `task_struct` : `pid` à l'offset 0x9a8,
  `comm` (char[16]) à 0xaf0, `tasks` (list_head) à 0x9c0… Ça répond à « **comment**
  interpréter les octets à cette adresse ? ». C'est ce que fournit BTF/DWARF.

> Analogie : le **symbole** est l'**adresse** d'une maison ; le **type** est son
> **plan** (où sont les pièces). Il faut les deux pour « visiter » : l'adresse pour
> s'y rendre, le plan pour savoir que l'octet à +0xaf0 est le champ `comm`.

Volatility réunit les deux dans un **ISF** (*Intermediate Symbol Format*, JSON) —
`symbols` (les adresses) + `user_types`/`base_types`/`enums` (les formes) :

```json
{ "symbols":   { "init_task": { "address": …, "type": {…} }, … },
  "user_types":{ "task_struct": { "size":…, "fields": { "comm": {"offset":…,"type":…}, … } } },
  "base_types":{ "int": {"size":4,…}, … }, "enums": {…},
  "metadata":  { "producer": {…}, "linux": {…}, "format": "6.2.0" } }
```

- `interfaces.symbols.SymbolSpaceInterface` (= `context.symbol_space`) contient des
  **`SymbolTableInterface`**. L'ISF est chargé par `IntermediateSymbolTable` ;
  côté noyau, `symbols.windows.WindowsKernelIntermedSymbols` /
  `symbols.linux.LinuxKernelIntermedSymbols`.
- Résolution : `module.get_symbol("init_task").address`, `module.get_type(
  "task_struct")`. Le **matching** de l'ISF au dump se fait par la **bannière**
  (III.5) ; le **décalage KASLR** est appliqué au chargement (Partie V / `find_aslr`).

C'est précisément ce que le projet **fabrique** : `btf2json` (types depuis BTF) +
`System.map` (symboles depuis kallsyms) + banner → ISF.

## IV.6 Les Objects — lire une struct en mémoire

Un **Object** (`interfaces.objects.ObjectInterface`) = un **type** (venu de l'ISF)
appliqué à une **(couche, offset)**. Créer un objet et lire ses champs :

```python
kernel = context.modules["kernel"]                 # un Module = ISF ancré (couche+base)

# 1) par symbole : l'ISF donne l'adresse, on lit le type là-bas
init_addr = kernel.get_symbol("init_task").address
task = kernel.object("task_struct", offset=init_addr)   # objet Linux

# 2) accès aux champs = suit les offsets décrits par l'ISF, lit, interprète
pid  = int(task.pid)                                # lit un int au bon offset
comm = utility.array_to_string(task.comm)           # tableau d'octets -> "swapper/0"

# 3) le "méta" de tout objet : .vol
task.vol.offset       # où il est en mémoire
task.vol.layer_name   # dans quelle couche
task.vol.type_name    # son type pleinement qualifié ("…!task_struct")
```

Concepts d'objet à connaître :
- **Module** : `context.module(table, layer_name, offset)` associe un ISF à une
  couche + un offset de base (ex. `context.module(nt_table, win_name, mz_offset)`
  en II.4). `kernel.object(type, offset)` et `kernel.object_from_symbol(sym)`
  produisent des objets ; `get_symbol` / `get_type` interrogent l'ISF.
- **Pointeurs** : `obj.SomePointer.dereference()` suit le pointeur et rend l'objet
  pointé (vu dans le `traverse()` du VAD : `get_left_child().dereference()`).
- **`cast(type)`** : réinterprète les *mêmes* octets sous un autre type (le VAD
  caste `_MMVAD_SHORT` → `_MMVAD` selon le pool tag).
- **`has_member("X")`** : teste si un champ existe dans ce profil — la clé de la
  compatibilité multi-versions (II.2).

Les *templates* de types viennent des `user_types`/`base_types` de l'ISF. **Si un
type manque** (ex. `tk_core` → `{"kind":"base","name":"void"}`), l'objet n'a pas de
forme lisible → le plugin qui en dépend est *broken* (Partie V.3). C'est le lien
direct entre « qualité de l'ISF » et « plugins qui marchent ».

### Du champ de struct aux octets du fichier — la chaîne complète

C'est le point qui relie tout. **Un objet est « associé à une couche »** : il porte
un triplet `(type, layer_name, offset)`. Le `layer_name` dit **dans quel espace
d'adressage** vit l'objet ; l'`offset` est une adresse **dans cet espace**. Lire un
champ ne « cherche » pas l'objet : ça calcule une adresse et appelle `read` **sur
cette couche**, qui **cascade** (IV.4).

Décomposons `comm = task.comm` pour l'invité WSL2 :

```
task.vol = (type="…!task_struct", layer_name="wsl2…_LinuxIntel", offset=0xffffffff8320c940)

1. TYPE   : l'ISF dit que .comm est à l'offset 0xaf0, taille 16 (char[16])
2. ADRESSE: addr = task.vol.offset + 0xaf0        = 0xffffffff8320caf0   (une VA INVITÉ)
3. READ   : context.layers[task.vol.layer_name].read(0xffffffff8320caf0, 16)
            │  c'est un read sur la couche LinuxIntel -> il CASCADE :
            ├─ LinuxIntel.mapping : walk des tables INVITÉ         VA invité → GPA
            ├─ WSL2Layer.mapping  : segment linéaire               GPA       → VA vmmem
            ├─ vmmemLayer.mapping : walk des tables de vmmem       VA vmmem  → PA hôte
            └─ FileLayer.read     : identité                        PA hôte   → offset fichier
4. OCTETS : b"swapper/0\x00\x00\x00\x00\x00\x00\x00"  -> array_to_string -> "swapper/0"
```

Les trois idées à retenir :
- **L'« association à la bonne couche » = le champ `vol.layer_name` de l'objet.**
  Un `task_struct` de l'invité est ancré à la couche `LinuxIntel` (VA invité) ; un
  `_EPROCESS` de l'hôte serait ancré à la couche noyau Windows (VA hôte). Le *même*
  offset lu sur *deux* couches différentes donne deux octets différents — d'où
  l'importance de l'ancrage.
- **Lire un champ = `layer.read(offset_objet + offset_champ, taille)`** sur cette
  couche. L'objet ne « descend » pas la pile lui-même : c'est **la couche** qui
  traduit-et-délègue à chaque niveau (IV.4). L'objet ne connaît que *sa* couche.
- **Suivre un pointeur** (`dereference()`) lit d'abord la valeur du pointeur (via ce
  même `read`), puis crée un **nouvel** objet à `(type_pointé, même layer, valeur
  lue)` — et on recommence. Dérouler une liste chaînée, c'est répéter
  read+container_of, chaque `read` retraversant toute la pile de couches.

Autrement dit : **types** = quels offsets/tailles lire ; **couche** = comment
transformer une adresse en octets ; **objet** = la colle qui tient les deux
ensemble.

## IV.7 Les Plugins — `PluginInterface`, `run`, `TreeGrid`, renderers

Un plugin hérite de `interfaces.plugins.PluginInterface` et fournit :
- `get_requirements()` (IV.3),
- `run()` → renvoie un **`renderers.TreeGrid`** (colonnes typées + générateur de
  lignes),
- (idiome) un `_generator()` qui *yield* les lignes `(indentation, (col1, col2, …))`.

Accès disponibles : `self.context`, `self.config`, et **`self.open(nom)`** (crée un
fichier de sortie, respecté par `vol -o <dir>`). Extrait de `wsl2profile` :

```python
def run(self):
    return renderers.TreeGrid(
        [("Artefact", str), ("GPA", format_hints.Hex), ("Taille (o)", int),
         ("Fichier / note", str)],
        self._generator())

def _generator(self):
    …
    fh = self.open(f"{tag}.System.map")     # -> <outdir>/<tag>.System.map
    for line in kallsyms.format_system_map(records):
        fh.write(line.encode("ascii", "replace"))
    fh.close()
    yield (0, ("System.map (kallsyms)", format_hints.Hex(gpa), n, fh.preferred_filename))
```

Aides de rendu (`renderers`) :
- **`TreeGrid`** — la grille de résultats (le *renderer* CLI la met en tableau ;
  d'autres en CSV/JSON).
- **`format_hints.Hex`** — « affiche cet entier en hexa ».
- **`renderers.NotApplicableValue()`** — cellule « N/A » (ex. kallsyms non décodé).

## IV.8 Les Scanners — chercher un motif dans une couche

`layer.scan(context, scanner)` parcourt **efficacement** une couche et *yield* les
offsets qui matchent. Scanners (`layers.scanners`) :
- **`BytesScanner(b"…")`** — un motif d'octets (ce qu'on utilise : `b"Linux
  version "`, `b"\x9f\xeb\x01\x00"` pour BTF, `b"swapper/0\x00"`).
- **`RegExScanner`**, **`MultiStringScanner`** (plusieurs motifs d'un coup).

Le scan tourne sur la couche **de plus bas niveau pertinente** et remonte les
offsets ; il gère les frontières de pages/tronçons. Exemple :

```python
for off in layer.scan(context=self.context, scanner=BytesScanner(b"Linux version ")):
    data = layer.read(off, 256, pad=True)
    …
```

## IV.9 L'Automagic & les Stackers — empiler la pile automatiquement

Comment `vol -f dump.raw linux.pslist` sait-il construire *FileLayer → Intel →
…* ? Grâce à l'**automagic** : une série de modules qui **déduisent** la config et
**empilent** les couches.

- **`interfaces.automagic.StackerLayerInterface`** — un *stacker* : classmethod
  **`stack(cls, context, layer_name, progress_callback)`** qui, à partir d'une
  couche, en construit une au-dessus (ou `None`). Deux attributs de classe pilotent
  l'ordre et la portée :
  - **`stack_order`** — priorité (les petits d'abord).
  - **`exclusion_list`** — OS pour lesquels **ne pas** tourner.

Le projet fournit **`WSL2Stacker`** (`wsl2_layer.py`) :

```python
class WSL2Stacker(automagic_interface.StackerLayerInterface):
    stack_order = 33                       # avant les stackers linux (34/35)
    exclusion_list = ["mac", "windows"]    # seulement pour un plugin linux
    @classmethod
    def stack(cls, context, layer_name, progress_callback=None):
        base = context.layers[layer_name]
        if isinstance(base, (intel.Intel, WSL2Layer)):   # ne s'applique qu'au FileLayer brut
            return None
        kernel = _bootstrap_windows_kernel(context, layer_name, …)   # II.4
        info   = build_wsl2_layer(context, kernel, …)                # II.5 -> WSL2Layer
        context.layers.add_layer(info["layer"])
        linux_layer = LinuxIntelStacker.stack(context, info["layer"].name, …)  # LinuxIntel dessus
        return linux_layer
```

Subtilité KASLR (cf. GUIDE-COMPLET §7) : on construit `LinuxIntel` **nous-mêmes**
via `LinuxIntelStacker.stack`, dont le `find_aslr` **par scan** calcule le décalage
*relatif* à l'ISF (robuste au reboot, et compatible avec notre ISF canonique). Ça
**court-circuite** aussi le *VMCOREINFO stacker* (ordre 34) qui, lui, supposerait un
ISF non-relocaté et mal-shifterait.

## IV.10 `vollog` — le logging

### Ce que c'est

Tout module Volatility définit, **en tête de fichier** :

```python
import logging
vollog = logging.getLogger(__name__)
```

Ce n'est **pas** une classe maison : c'est le module `logging` standard de Python.
`getLogger(__name__)` récupère (ou crée) un *logger* **nommé d'après le module** —
`__name__` vaut par ex. `volatility3.plugins.windows.wsl2profile`. Deux bénéfices :
1. chaque ligne de log affiche **d'où** elle vient (namespace) ;
2. on peut régler la verbosité **par sous-arbre** de noms (les loggers forment une
   hiérarchie pointée, comme les paquets Python).

### Comment la CLI le configure (code réel)

Dans `volatility3/cli/__init__.py`, au chargement du module :

```python
rootlog  = logging.getLogger()                 # le logger RACINE (tout remonte à lui)
vollog   = logging.getLogger(__name__)         # logger du module CLI
console  = logging.StreamHandler()             # -> stderr (pas stdout !)
console.setLevel(logging.WARNING)              # par défaut : WARNING et au-dessus
formatter = logging.Formatter("%(levelname)-8s %(name)-12s: %(message)s")
console.setFormatter(formatter)                # ex: "DEBUG    …wsl2profile : message"
```

Puis, selon le nombre de `-v` (`--verbosity`, cumulatif) :

```python
rootlog.setLevel(1)                            # la racine laisse tout passer…
rootlog.addHandler(console)                    # …c'est le HANDLER qui filtre l'affichage
...
if partial_args.verbosity < 3:
    console.setLevel(logging.WARNING - (partial_args.verbosity * 10))
else:
    console.setLevel(logging.DEBUG - (partial_args.verbosity - 2))
```

Les niveaux Python valent CRITICAL=50, ERROR=40, **WARNING=30, INFO=20, DEBUG=10**.
La formule donne donc :

| flag | verbosity | niveau console | ce qui s'affiche |
|------|-----------|----------------|------------------|
| (rien) | 0 | 30 (WARNING) | warnings + erreurs |
| `-v`  | 1 | 20 (INFO)    | + `vollog.info` |
| `-vv` | 2 | 10 (DEBUG)   | + `vollog.debug` |
| `-vvv`| 3 | 9  (< DEBUG) | + traces « VVV » |
| `-vvvv`| 4 | 8 (< DEBUG) | + traces « VVVV » |

Les niveaux sous DEBUG sont des **niveaux custom** (`constants.LOGLEVEL_V/VV/VVV`)
enregistrés par `order_extra_verbose_levels()` ; le code interne les émet via
`vollog.log(constants.LOGLEVEL_VVV, "…")` (on l'a vu dans le `traverse()` du VAD).
Point important : le *handler* écrit sur **stderr**, jamais stdout — donc les logs
ne polluent pas la sortie de données du plugin (on peut faire
`vol … > resultats.txt` et garder les logs à l'écran).

### Les niveaux, quand les utiliser

```python
vollog.debug("détail interne, seulement en -vv")     # trace de mise au point
vollog.info("étape notable, en -v")                  # progression
vollog.warning("souci non-fatal, TOUJOURS visible")  # ex. donnée inattendue
vollog.error("échec d'une opération")
vollog.critical("échec fatal")
```

Exemples réels du projet :

```python
# souci non-bloquant : la géométrie GPA sera approximative -> on prévient
vollog.warning(
    f"Expected 2 guest-RAM segments (low/high), found {len(big)}; "
    "GPA layout may be approximate — cross-check with VID GPAR later.")

# un stacker ne doit JAMAIS crasher : on log en debug et on renvoie None,
# l'automagic essaiera le stacker suivant
except Exception as excp:
    vollog.debug(f"WSL2Stacker: Windows bootstrap failed: {excp}")
    return None
```

### Règles d'or

- **Jamais `print()` dans un plugin/couche** : `print` va sur stdout et casse la
  sortie de données ; `vollog` va sur stderr et respecte `-v`.
- Choisir le bon niveau : `debug` pour le bruit, `warning` pour ce que l'analyste
  doit voir même sans `-v`.
- Pour déboguer notre code : `vol -vv … windows.wsl2profile` fait apparaître nos
  `vollog.debug` (« built 'wsl2_459bcf75' … », etc.).

## IV.11 Récap — la pile du projet, couche par couche

```
   linux.pslist (plugin)              lit init_task + type task_struct
        │  via
   ISF WSL2 (Symbols)                 kallsyms(System.map) + BTF(types) + banner
        │  ancré sur
   LinuxIntel (Layer)                 guest VA -> GPA  (find_aslr = shift KASLR)
        │
   WSL2Layer (SegmentedLayer)         GPA -> VA vmmem   (2 segments issus des VAD)
        │
   couche vmmem (Intel, DTB de vmmem) VA vmmem -> PA hôte
        │
   FileLayer                          PA hôte -> offset fichier
        │
   dump.raw
   ▲ construit par: WSL2Stacker (Automagic), Context au centre, vollog pour tracer
```

---

# V. Étude de cas — le carveur & les plugins non-ready

## V.1 Le carveur kallsyms, étape par étape

`carve_image(buf)` (dans `plugins/windows/kallsyms.py`), sur un buffer d'octets
(mmap du .raw en CLI, **ou** fenêtre lue via `WSL2Layer` dans le plugin) :
1. `find_token_anchor` : cherche `token_index` (bloc de 512 o débutant par `\0\0`,
   précédé du run de zéros de `token_table`) puis le valide contre `token_table`.
2. `find_symbol_tables` : `offsets = token_index + 512` ; `relative_base = offsets +
   4·num_syms` ; `num_syms`/`names` ancrés via `linux_banner`.
3. `decode_names` : décompresse les noms via les tokens ; 1ᵉʳ octet = type.
4. adresses via `offsets[]`+`relative_base` (ABSOLUTE_PERCPU) ; **dé-shift** KASLR
   → canonique ; + 7 symboles de tables synthétisés (pour `linux.kallsyms`).

Cœur **partagé** par le CLI (`tools/carve_kallsyms.py`) et le plugin — sortie
**octet-pour-octet identique** (validé). Détail des 3 bugs corrigés :
`notes/kallsyms-options.md`.

## V.2 Le fix de l'ancre BTF (validation de contenu)

La RAM invitée contient **plusieurs** en-têtes BTF, dont des copies « en-tête
valide / corps poubelle » posées sur de la `.rodata` non-résidente (ex.
`0x101373c30`). En choisissant naïvement le plus gros par l'en-tête, le plugin
ancrait sa fenêtre kallsyms **à 67 Mo** des vraies tables → échec. Le fix
(`_btf_looks_real`) exige que la *string section* décode en **vrais noms**
(densité de lettres ≥ 0,30) :

```python
letters = sum(1 for c in s if 65 <= c <= 90 or 97 <= c <= 122)
return letters >= len(s) * 0.30      # vrais noms ~0.7 ; poubelle ~0.02
```

Bénéfices : (1) on sélectionne le **vrai** BTF noyau (`0x337b67af4`) ; (2) il sert
d'**ancre kallsyms fiable** (voisin des tables) ; (3) le plugin est **honnête** sur
les acquisitions incomplètes (`.rodata` sortie → « CONTENU NON VALIDE »).

## V.3 Pourquoi `linux.boottime` est *broken* — `tk_core`

`linux.boottime` lit `tk_core`, dont le **type** est une `struct` **anonyme**. Notre
ISF a la bonne **adresse** mais un **type `void`** : `btf2json v0.1` ne résout pas
le type d'un symbole pointant une struct anonyme (« 6 symbols reference missing
types »). Sans type, l'**Object** (IV.6) ne peut pas être lu → *broken*. Ce n'est ni
le dump ni le carveur : c'est une limite de **btf2json**. L'oracle, via `dwarf2json`,
nomme la struct anonyme et la relie → *ready*. (Voir aussi `notes/isf-from-dump.md`.)

## V.4 pakunoda — l'oracle de debug

`pakunoda` (extracteur d'ISF Linux tiers) sert d'**implémentation de référence**
pour valider notre carveur — **jamais** en production. `pakunoda extract -d` a donné
les vraies adresses (token_index, num_syms, relative_base, slide) ; `pakunoda
validate` note l'ISF et l'état des 33 plugins ; la comparaison symbole-à-symbole
donne **115934/115943** identiques. Méthode réutilisable : s'adosser à un outil mûr
comme *ground truth* pour réimplémenter un décodeur bas-niveau, tout en gardant
l'outil final autonome.

---

## Pour aller plus loin

- `GUIDE-COMPLET.md` — dossier du projet (démarche, jargon, décisions, §7 KASLR).
- `notes/kallsyms-options.md` — algorithme kallsyms & bugs corrigés.
- `notes/isf-from-dump.md` — recette ISF de bout en bout + plugins non-ready.
- Code : `plugins/windows/{wsl2_layer,wsl2profile,kallsyms}.py`,
  `tools/{carve_kallsyms,fix_isf_metadata}.py`.
- Volatility 3 : la doc des interfaces (`volatility3.framework.interfaces.*`) et le
  code des `automagic`/`layers`/`symbols` — la meilleure référence reste la source.
