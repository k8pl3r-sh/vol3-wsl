# wsl2-plugin — WSL2 memory analysis with Volatility 3

From a **Windows host memory image**, run the stock Volatility 3 **Linux**
plugins against the memory of the **WSL2** guest, without reversing EPT or
`vid.sys`, and build the Linux symbol profile (ISF) **from the image itself**.

```
  linux.pstree / linux.pslist / linux.bash ...   stock Linux plugins, unchanged
  LinuxIntel32e                (Volatility)       guest VA -> GPA (KASLR via find_aslr)
  WSL2Layer                    (this project)     GPA -> vmmemWSL VA (SegmentedLayer)
  vmmemWSL process layer       (Volatility)       VA -> host physical
  WindowsIntel32e -> FileLayer (Volatility)
```

## How it works

The WSL2 guest RAM is a large, contiguous **virtual** window inside the
`vmmemWSL` process, split into the usual below-4 GiB / above-4 GiB segments by
the PCI hole. Windows backs that window with scattered host physical pages, but
`vmmemWSL`'s own page tables already encode the scatter. So the guest-physical
→ file translation only needs a thin **segmented** map (GPA → `vmmemWSL` VA)
derived from the process's two large committed VADs.

`WSL2Stacker` (automagic, runs only for `linux.*` plugins) bootstraps the
Windows host from the raw file, finds the target `vmmem` process, builds the
`WSL2Layer`, and stacks `LinuxIntel32e` on top with the scan-based `find_aslr`.
Every `linux.*` plugin then works on the guest with no change.

The Linux ISF is built from the image: `windows.wsl2profile` carves the kernel
**banner**, the kernel **BTF** blob and the **kallsyms** tables (pure-Python
carver, `plugins/windows/kallsyms.py`) through the `WSL2Layer`, then
`tools/make-isf.sh` turns them into a schema-valid ISF with
[btf2json](https://github.com/vobst/btf2json).

## Requirements

- Volatility 3 framework 2.28.2 or later
- For the ISF step: `bash`, Python 3, and a `btf2json` binary
  (`cargo install --git https://github.com/vobst/btf2json`, or set `BTF2JSON`)

## Usage

**1. Detection** (Hyper-V VMs + WSL distros, no Linux ISF needed):

```bash
vol -p /path/to/wsl2-plugin/plugins -f host.raw windows.wsl2.WSL2
```

**2. Validate the layer** (scan the guest-physical space for the Linux banner):

```bash
vol -v -p /path/to/wsl2-plugin/plugins -f host.raw windows.wsl2walk.WSL2Walk --max-hits 4
```

**3. Build the Linux profile from the image:**

```bash
vol -o out -p /path/to/wsl2-plugin/plugins -f host.raw windows.wsl2profile.WSL2Profile
#   -> out/<vm>.banner.txt, out/<vm>.vmlinux.btf, out/<vm>.System.map
bash /path/to/wsl2-plugin/tools/make-isf.sh out        # -> out/wsl2.isf.json
mkdir -p symbols/linux && cp out/wsl2.isf.json symbols/linux/
```

**4. Analyse the guest with any Linux plugin:**

```bash
vol -p /path/to/wsl2-plugin/plugins -s symbols -f host.raw linux.pstree
vol -p /path/to/wsl2-plugin/plugins -s symbols -f host.raw linux.bash
vol -p /path/to/wsl2-plugin/plugins -s symbols -f host.raw linux.lsof
```

**5. Export the guest RAM** as a standalone raw Linux image (file offset = GPA):

```bash
vol -o out -p /path/to/wsl2-plugin/plugins -f host.raw windows.wsl2extract.WSL2Extract
```

### Several VMs (WSL, Docker Desktop, Hyper-V)

By default the stacker targets `vmmemWSL`. To pick another VM, set an
environment variable before running a `linux.*` plugin:

```bash
VOL_WSL2_VMID=<partition-GUID> vol ... linux.pstree   # GUID from windows.wsl2
VOL_WSL2_PID=<vmmem PID>       vol ... linux.pstree
```

The `windows.wsl2*` plugins take a `--pid` option instead.

## Helper tools

| Tool | Purpose |
|---|---|
| `tools/make-isf.sh` | btf2json + metadata normalisation → ISF |
| `tools/fix_isf_metadata.py` | Rewrites btf2json's metadata block into the Volatility 3 schema (stdlib only) |
| `tools/carve_kallsyms.py` | Same kallsyms carver as the plugin, on an exported raw guest image |

## Results

On a Windows 11 image with an active WSL2 distro (guest kernel
`6.6.87.2-microsoft-standard-WSL2`) and a planted `sleep` marker:

- `linux.pstree` recovers the full guest tree (181 processes, marker included);
- the ISF is built from the image alone and is schema-valid;
- 31 of 33 Volatility Linux plugins run on it (the two others depend on
  `boottime` / `tk_core` values, see [WRITEUP.md](../WRITEUP.md)).

## Known issues

- Analysing the `.raw` exported by `windows.wsl2extract` with a
  kallsyms-derived ISF currently fails symbol resolution (the built-in
  VMCOREINFO stacker assumes an unrelocated ISF). Analyse through the host
  image, where `WSL2Stacker` handles KASLR.
- The GPA layout assumes the standard two segments (low RAM at 0, high RAM at
  4 GiB). A warning is logged if a different number of guest-RAM VADs is found.

## Layout

```
wsl2-plugin/
├── plugins/
│   ├── windows/
│   │   ├── __init__.py     # required __path__ snippet: do not shadow windows.*
│   │   ├── wsl2.py         # windows.wsl2 — VM + distro detection
│   │   ├── wsl2_layer.py   # WSL2Layer + WSL2Stacker + Windows bootstrap
│   │   ├── wsl2walk.py     # windows.wsl2walk — layer validation
│   │   ├── wsl2extract.py  # windows.wsl2extract — standalone raw export
│   │   ├── wsl2profile.py  # windows.wsl2profile — banner + BTF + System.map carving
│   │   └── kallsyms.py     # dependency-free kallsyms carver core
│   └── linux/__init__.py   # same snippet, for future linux.* plugins
├── symbols/                # kernel banner/release of the reference image (ISF not versioned)
└── tools/                  # make-isf.sh, fix_isf_metadata.py, carve_kallsyms.py
```
