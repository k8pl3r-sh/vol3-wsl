# Pas à pas — construire le plugin WSL2 pour Volatility 3

> Le déroulé **propre et linéaire** (sans les impasses), avec les **commandes** (Windows/Linux) et les
> **extraits de code commentés**, pour comprendre *concrètement* ce qui a été fait et le refaire.
> Le *pourquoi* de chaque choix et tout le jargon sont dans [`GUIDE-COMPLET.md`](GUIDE-COMPLET.md).

Convention : 🪟 = commande **hôte Windows** (PowerShell/Git-Bash) · 🐧 = commande **dans l'invité WSL**.
Valeurs concrètes de la machine de référence : hôte Windows build 26100/26200, noyau
`6.6.87.2-microsoft-standard-WSL2`, distro Ubuntu, `vmmemWSL` PID 32440.

---

## Étape 0 — Environnement

🪟
```bash
mkdir vol3-wsl && cd vol3-wsl
git clone --depth 1 https://github.com/volatilityfoundation/volatility3.git
python -m venv .venv
./.venv/Scripts/python -m pip install -e ./volatility3      # installe Volatility 3 (+ pefile)
```

Structure du plugin hors-arbre (les `__init__.py` de sous-dossiers contiennent le **snippet
d'override** qui étend `__path__` — sinon on masque les plugins natifs) :
```
wsl2-plugin/plugins/windows/__init__.py     # snippet d'override
wsl2-plugin/plugins/linux/__init__.py       # idem
wsl2-plugin/plugins/windows/wsl2.py         # windows.wsl2 (détection)
wsl2-plugin/plugins/windows/wsl2_layer.py   # WSL2Layer + WSL2Stacker
wsl2-plugin/plugins/windows/wsl2walk.py     # validation
wsl2-plugin/symbols/  tools/  samples/  notes/
```

> ⚠️ **Piège** : lancer Volatility via `vol.exe`, jamais `python -m volatility3.cli` depuis `vol3-wsl/`
> (le dossier `volatility3/` masque le paquet installé). Le `vol.exe` est dans `.venv/Scripts/`.

---

## Étape 1 — Acquérir la mémoire de l'hôte

Dans un terminal **Administrateur**, WSL2 en cours d'exécution (on plante un repère connu à retrouver) :

🐧
```bash
sleep 1000000 &      # process repère, garde aussi la VM WSL en vie
```

🪟 (avec [WinPMEM](https://github.com/Velocidex/WinPmem), signé Velocidex — sortie `.raw` brute)
```powershell
& ".\tools\winpmem_mini_x64_rc2.exe" ".\samples\dump.raw"    # ~= taille RAM (ici 33 Go)
```

---

## Étape 2 — Valider le dump (côté Windows)

🪟
```bash
vol -f samples/dump.raw windows.info
```
Confirme que la pile Windows native marche (couche physique + `WindowsIntel32e` + symboles nt
téléchargés via le GUID du PDB) : `Kernel Base 0xf80175c00000`, `DTB 0x1ae000`, build 26100, 12 CPU,
`SystemTime` = l'instant de capture. → **le dump est sain**.

---

## Étape 3 — Phase 0 : détecter WSL2 (`windows.wsl2`)

### 3.1 Repérage empirique (avant d'écrire le plugin)

🪟
```bash
vol -f samples/dump.raw windows.pslist  | grep -iE "vmmem|vmwp|vmcompute|wsl"
vol -f samples/dump.raw windows.modules | grep -iE "vid\.sys|winhvr|vmbus|hvsocket"
```
On trouve la chaîne `wslservice.exe → vmcompute.exe → vmwp.exe(31084) → vmmemWSL(32440)`, le pilote
`Vid.sys`, et — dans la cmdline de `vmwp.exe` — le **GUID de partition**
`459bcf75-eceb-4e7e-ada4-8de44a583810`. Les distros WSL, eux, sont dans le registre :
```bash
vol -f samples/dump.raw windows.registry.printkey \
    --key "Software\Microsoft\Windows\CurrentVersion\Lxss" --recurse
# → Ubuntu {77f36a42-...} (24.04) + docker-desktop {4d193a77-...}
```

### 3.2 Le plugin (extrait clé)

Le plugin **déclare ses besoins** (Requirements), **réutilise** `PsList`/`CmdLine`/`HiveList`, et
retourne un **TreeGrid** — jamais de `print()`.

```python
class WSL2(interfaces.plugins.PluginInterface):
    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(name="kernel", architectures=["Intel32","Intel64"]),
            requirements.VersionRequirement(name="pslist",   component=pslist.PsList,   version=(3,0,0)),
            requirements.VersionRequirement(name="cmdline",  component=cmdline.CmdLine, version=(1,0,0)),
            requirements.VersionRequirement(name="hivelist", component=hivelist.HiveList, version=(2,0,0)),
        ]

    def _generator(self):
        procs = list(pslist.PsList.list_processes(self.context, self.config["kernel"]))
        # … pour chaque process dont le nom commence par "vmmem" :
        #    - GUID de partition = regex sur la cmdline du parent vmwp.exe
        #    - distros = clés du registre Lxss (nom, version, basepath, uid)
        #    - running = corrélation wslhost.exe --distro-id {…} --vm-id {…}
        #    yield (profondeur, (VM, Type, PID, EPROCESS, Worker, Detail, Running))
```

### 3.3 Exécuter

🪟
```bash
vol -p ./wsl2-plugin/plugins -f samples/dump.raw windows.wsl2.WSL2
```
```
Object                       Kind                      Id           PID    EPROCESS        Running
WSL2: WSL                    Utility VM                459bcf75-…   32440  0xbd068e6350c0  True
 └ Ubuntu                    WSL2 distro               77f36a42-…   —      —               True
docker-desktop               WSL2 distro (registered)  4d193a77-…   —      —               False
```
→ **ancre** : `vmmemWSL` PID 32440. Aucun ISF requis.

---

## Étape 4 — Phase 1 : le translation layer (`WSL2Layer`)

### 4.1 La découverte (pourquoi pas de reverse EPT)

🪟
```bash
vol -p ./wsl2-plugin/plugins -f samples/dump.raw windows.vadinfo --pid 32440
```
`vmmemWSL` n'a que **2 grosses VAD `PAGE_READWRITE` contiguës** (~3,88 + ~11,68 GiB = 15,56 GiB = 50 %
de la RAM hôte) → c'est la **RAM invitée**, mappée comme une fenêtre VA. Découpage = trou PCI à 4 Go :
```
GPA 0x0          → VA 0x1ab03440000   (RAM basse)
GPA 0x100000000  → VA 0x1abfb440000   (RAM haute)
```

### 4.2 Le code — un `SegmentedLayer` de 2 segments

```python
class WSL2Layer(segmented.SegmentedLayer):
    @classmethod
    def get_requirements(cls):
        return [ requirements.TranslationLayerRequirement(name="base_layer"),  # = process layer vmmemWSL
                 requirements.ListRequirement(name="segments", element_type=int) ]  # [gpa,va,len]*

    def _load_segments(self):
        flat = list(self.config["segments"])
        self._segments = [ (flat[i], flat[i+1], flat[i+2], flat[i+2])          # (GPA, VA, len, len)
                           for i in range(0, len(flat), 3) ]
        self._segments.sort(key=lambda s: s[0])
```

Les segments sont **dérivés dynamiquement des VAD** (2 plus grandes, **`commit_charge > 0`** pour
exclure la réservation `PAGE_NOACCESS` de 4 Go) :

```python
def guest_segments_from_vads(proc):
    big = []
    for vad in proc.get_vad_root().traverse():
        length = vad.get_end() - vad.get_start() + 1
        if length >= 0x4000_0000 and int(vad.get_commit_charge()) > 0:   # ≥1 GiB ET committé
            big.append((vad.get_start(), length))
    big.sort()                                                            # par VA
    # 1er (VA basse) → GPA 0 ; 2e → GPA 0x100000000 (au-dessus du trou PCI)
    return [ (0 if i == 0 else 0x1_0000_0000, va, ln) for i,(va,ln) in enumerate(big) ]
```

Et l'assemblage : `build_wsl2_layer()` trouve `vmmemWSL`, fait `proc.add_process_layer()` (Volatility
fournit l'espace VA du process → `base_layer`), calcule les segments, et construit le `WSL2Layer` (nom
déterministe `wsl2_<guid8>`).

### 4.3 Valider **sans ISF** (`windows.wsl2walk`)

On scanne la bannière Linux *à travers* le layer — l'équivalent de `banners`, mais en **espace GPA** :

🪟
```bash
vol -v -p ./wsl2-plugin/plugins -f samples/dump.raw windows.wsl2walk.WSL2Walk --max-hits 4
```
```
Built layer 'wsl2_459bcf75' … segments: GPA 0x0->VA 0x1ab03440000, GPA 0x100000000->VA 0x1abfb440000
Guest GPA      Match (guest RAM)
0x337400100    Linux version 6.6.87.2-microsoft-standard-WSL2 …
```
→ la chaîne `GPA → VA vmmem → page tables → hôte → fichier` est **prouvée**.

---

## Étape 5 — Phase 2 : les symboles (ISF via BTF)

### 5.1 Récupérer types + adresses + bannière

**Cas « on a la machine »** (le nôtre) — 🐧 en root, une fois :
```bash
echo 0 > /proc/sys/kernel/kptr_restrict            # sinon kallsyms = adresses nulles
cp /sys/kernel/btf/vmlinux           vmlinux.btf     # les TYPES (BTF, 5,8 Mo)
awk '{print $1,$2,$3}' /proc/kallsyms > System.map   # les ADRESSES (190k symboles)
cat /proc/version                                    # la BANNIÈRE exacte (clé de matching)
# (copier ces fichiers vers l'hôte, ex. via /mnt/c/…)
```

> **Cas dead-box (l'analyste n'a PAS la machine WSL)** : carver BTF+kallsyms **depuis le dump** (outil
> `pakunoda`), ou rebâtir depuis les **sources noyau** à la version de la bannière, ou utiliser une
> **bibliothèque d'ISF pré-générés**. Détails et pièges (bannière de build !) dans `GUIDE-COMPLET.md` §5.

### 5.2 Générer l'ISF avec btf2json

🪟
```bash
cd tools && git clone https://github.com/vobst/btf2json && cd btf2json && cargo build --release
# → target/release/btf2json.exe   (Rust pur, aucune dépendance C)
```
```powershell
# écrire l'UTF-8 proprement (PAS la redirection > de PowerShell qui produit de l'UTF-16) :
$banner = [IO.File]::ReadAllText(".\symbols\banner.txt")     # bannière exacte, avec le \n
$json = & .\tools\btf2json\target\release\btf2json.exe `
          --btf .\symbols\vmlinux.btf --map .\symbols\System.map --banner $banner
[IO.File]::WriteAllText(".\symbols\linux\wsl2-6.6.87.2.json", ($json -join "`n"))
# → ISF de 28 Mo : init_task, init_top_pgt, bannière (base64) présents
```

### 5.3 Patcher le schéma Volatility (obligatoire pour tout ISF btf2json)

🪟
```bash
grep -rl "dwarf|symtab|system-map" volatility3/volatility3/schemas/    # → schema-6.2.0.json, 6.3.0.json
sed -i 's/(dwarf|symtab|system-map)/(btf|symdb|dwarf|symtab|system-map)/g' \
    volatility3/volatility3/schemas/schema-6.2.0.json \
    volatility3/volatility3/schemas/schema-6.3.0.json
```

---

## Étape 6 — Phase 3 : l'intégration (`WSL2Stacker`)

### 6.1 Le bootstrap Windows (car l'automagic Windows est exclue pour un plugin linux)

```python
def _bootstrap_windows_kernel(context, file_layer_name, progress_callback=None):
    from volatility3.framework.automagic.windows import WindowsIntelStacker
    from volatility3.framework.symbols.windows import pdbutil
    win = WindowsIntelStacker.stack(context, file_layer_name, progress_callback)  # couche + DTB hôte
    if win is None: return None
    context.layers.add_layer(win)
    kernel = next(r for r in pdbutil.PDBUtility.pdbname_scan(                     # trouve ntoskrnl
        context, win.name, 0x1000, [b"ntkrnlmp.pdb", b"ntoskrnl.pdb"]) if r["mz_offset"])
    nt = pdbutil.PDBUtility.load_windows_symbol_table(                           # symboles nt (PDB)
        context, kernel["GUID"], kernel["age"], kernel["pdb_name"], _NT_SYMBOL_CLASS)
    return context.module(nt, layer_name=win.name, offset=kernel["mz_offset"]).name   # module noyau
```

### 6.2 Le stacker

```python
class WSL2Stacker(automagic_interface.StackerLayerInterface):
    stack_order = 33                       # avant VMCOREINFO(34)/LinuxIntel(35)
    exclusion_list = ["mac", "windows"]    # ne tourne QUE pour les plugins linux.*

    @classmethod
    def stack(cls, context, layer_name, progress_callback=None):
        base = context.layers[layer_name]
        if isinstance(base, (intel.Intel, WSL2Layer)): return None          # garde-fous
        if base.metadata.get("os") not in (None, "Unknown", "Windows"): return None

        kmod = _bootstrap_windows_kernel(context, layer_name, progress_callback)
        if kmod is None: return None
        # sélection de VM : défaut vmmemWSL, override par variables d'env
        info = build_wsl2_layer(context, kmod,
                                pid=os.environ.get("VOL_WSL2_PID"),
                                vm_id=os.environ.get("VOL_WSL2_VMID"))
        if info is None: return None
        context.layers.add_layer(info["layer"])                             # la WSL2Layer

        # On construit LinuxIntel NOUS-MÊMES (find_aslr par scan = KASLR relatif, robuste) :
        from volatility3.framework.automagic.linux import LinuxIntelStacker
        linux_layer = LinuxIntelStacker.stack(context, info["layer"].name, progress_callback)
        return linux_layer or info["layer"]   # LinuxIntel = intel.Intel → VMCOREINFO/LinuxIntel bailent
```

*Pourquoi construire `LinuxIntel` soi-même* : sinon le `VMCOREINFO stacker` (ordre 34) gagne et
**mis-shift** notre ISF kallsyms (runtime). Détail complet dans `GUIDE-COMPLET.md` §7.

### 6.3 Exécuter — enfin des commandes Linux sur le dump Windows

🪟
```bash
vol -p ./wsl2-plugin/plugins -s ./wsl2-plugin/symbols -f samples/dump.raw linux.pstree
```
```
… init → systemd → init-systemd(Ub) → … → bash(700) → sleep(1029)   ← notre repère
Linux ASLR shift values determined: physical 302000000 virtual 0     ← KASLR recalculé dynamiquement
```
Et tous les autres plugins Linux fonctionnent :
```bash
vol … linux.pslist     # liste + UID/GID
vol … linux.bash       # historique shell reconstruit depuis la mémoire !
vol … linux.lsof       # fichiers/sockets ouverts par process
# multi-VM : VOL_WSL2_VMID=<guid> vol … linux.pstree   (défaut : vmmemWSL)
```

---

## Variante 100 % dump-only (dead-box) — validée ✅

Quand on n'a **que le dump** (ni la machine WSL, ni ISF), on **carve les symboles depuis le dump** avec
`pakunoda` (qui extrait BTF + kallsyms d'une image mémoire brute). Enchaînement testé :

🪟
```bash
pip install pakunoda

# 1) le nom de la WSL2Layer change après reconstruction automagic → le retrouver :
vol -p ./wsl2-plugin/plugins -f samples/dump.raw layerwriter.LayerWriter --list
#    → memory_layer  FileLayer / base_layer  WindowsIntel32e / memory_layer2  WSL2Layer / primary  LinuxIntel32e

# 2) exporter l'espace GPA de l'invité (offset fichier = GPA, structures noyau contiguës ; ~17 Go) :
vol -o . -p ./wsl2-plugin/plugins -f samples/dump.raw layerwriter.LayerWriter --layers memory_layer2
#    → memory_layer2.raw

# 3) carver BTF+kallsyms → ISF, uniquement depuis le dump :
pakunoda probe   memory_layer2.raw                 # détecte btf + kallsyms + banner + dtb
pakunoda extract memory_layer2.raw -o wsl2.isf.json
#    → 115 943 symboles, 32/33 plugins prêts, en ~18 s

# 4) analyser le dump Windows d'ORIGINE avec cet ISF (symboles isolés + cache vidé) :
mkdir -p paku/linux && cp wsl2.isf.json paku/linux/
vol --clear-cache -p ./wsl2-plugin/plugins -s ./paku -f samples/dump.raw linux.pstree
#    → l'arbre de l'invité WSL2, sleep(1029) inclus. Zéro accès à la machine d'origine.
```

Notes :
- Le nom `memory_layer2` est **générique** (assigné à la reconstruction) → toujours le retrouver via
  `--list`.
- L'export de 17 Go est la seule friction ; une **amélioration future** serait de carver BTF/kallsyms
  *in-process* au-dessus de la `WSL2Layer` (sans matérialiser le `.raw`).
- Warnings pakunoda non bloquants : version « 6.6.87 » vs bannière complète, et
  `linux.kallsyms` dégradé (symbole `kallsyms_seqs_of_names` récent absent) → 32/33 plugins OK.

## Récapitulatif des commandes

| # | Où | Commande |
|---|---|---|
| 0 | 🪟 | `git clone … volatility3` ; `python -m venv .venv` ; `pip install -e ./volatility3` |
| 1 | 🐧🪟 | `sleep 1000000 &` ; `winpmem_mini_x64_rc2.exe dump.raw` (admin) |
| 2 | 🪟 | `vol -f dump.raw windows.info` |
| 3 | 🪟 | `vol -p ./…/plugins -f dump.raw windows.wsl2.WSL2` |
| 4 | 🪟 | `vol … windows.vadinfo --pid <vmmem>` ; `vol … windows.wsl2walk.WSL2Walk` |
| 5 | 🐧🪟 | pull BTF/kallsyms/version ; `cargo build --release` ; `btf2json …` ; patch schéma |
| 6 | 🪟 | `vol -p ./…/plugins -s ./…/symbols -f dump.raw linux.pstree` (et tous les `linux.*`) |

*Le raisonnement, le jargon et les justifications : [`GUIDE-COMPLET.md`](GUIDE-COMPLET.md). Journal
brut par phase : `notes/`.*
