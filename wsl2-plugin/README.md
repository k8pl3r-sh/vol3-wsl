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
derived from the process's large committed VADs (one for a small guest). Pages the
host never backed are reported as missing, so scans skip only those pages.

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

- Volatility 3 framework 2.28.2 (the tested version)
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

### Several VMs

By default the stacker targets `vmmemWSL`. To pick another VM, set an
environment variable before running a `linux.*` plugin:

```bash
VOL_WSL2_VMID=<partition-GUID> vol ... linux.pstree   # GUID from windows.wsl2
VOL_WSL2_PID=<vmmem PID>       vol ... linux.pstree
```

`windows.wsl2walk`, `windows.wsl2extract` and `windows.wsl2profile` take a `--pid`
option instead. `windows.wsl2` lists every VM and needs no selector. Only the WSL2
VM has been tested, and `windows.wsl2profile` accepts only kernel banners that
contain `-WSL2`.

`windows.wsl2profile --shifted` keeps runtime (KASLR-shifted) addresses in the
`System.map`; the default is canonical link-time addresses.

## Helper tools

| Tool | Purpose |
|---|---|
| `tools/make-isf.sh` | btf2json + metadata normalisation → ISF |
| `tools/fix_isf_metadata.py` | Rewrites btf2json's metadata block into the Volatility 3 schema (stdlib only) |
| `tools/carve_kallsyms.py` | Same kallsyms carver as the plugin, on an exported raw guest image |

## Results (December 2026)

On the 4 GiB contest sample (Windows 11 build 26300, guest kernel
`6.18.58.1-microsoft-standard-WSL2`, guest limited to 1 GiB):

- `linux.pslist` lists 81 tasks, including `sleep 1029`; `linux.bash` returns the
  planted history;
- 56 of the 59 Linux plugins finish without error (21 of them print no rows).
  `linux.boottime`, `linux.kallsyms` and `linux.pagecache.RecoverFs` fail, and fail the
  same way on the exported guest image with the stock framework;
- the ISF passes the unmodified Volatility 3 schema.

## Results (September 2026)

On a Windows 11 image with an active WSL2 distro (guest kernel
`6.6.87.2-microsoft-standard-WSL2`) and a planted `sleep` marker:

- `linux.pslist` recovers 181 guest processes, marker included;
- the ISF is built from the image alone, and its metadata passes the unmodified
  Volatility 3 schema;
- a static check (`pakunoda validate`) finds the symbols and types needed by 31 of
  the 33 Linux plugins it covers. The others are `linux.kallsyms` (degraded) and
  `linux.boottime` (broken), see [WRITEUP.md](../WRITEUP.md) §8. This checks
  prerequisites; it does not mean that all 31 plugins were run.

## Known issues

- A standalone `.raw` from `windows.wsl2extract` needs an ISF with canonical
  addresses (the default). With runtime addresses (`--shifted`, or a live
  `/proc/kallsyms`), Volatility applies the KASLR shift twice and `linux.*` plugins
  return no rows without any error.
- Run Volatility commands one after the other, or give each its own `--cache-path`. A run
  without `-s` removes the Linux profile from the shared cache, so a `linux.*` plugin
  running at the same time can stop with `Unsatisfied requirement`.
- An interrupted export is named `*.partial.raw`: it may not contain the kernel.
- The GPA layout assumes the standard one or two segments (low RAM at 0, high RAM
  at 4 GiB). A warning is logged for any other layout. Two segments (September 2026)
  and one segment (1 GiB guest, December 2026) were validated; other sizes rely on
  heuristics.
- `linux.vmcoreinfo` finds nothing through the layer on a guest with many
  non-resident pages. Run it on the image exported by `windows.wsl2extract`.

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
├── notes/                  # research notes (French)
├── tests/                  # pytest: layer, kallsyms carver, distro discovery
├── symbols/                # kernel banner/release of the reference image (ISF not versioned)
└── tools/                  # make-isf.sh, fix_isf_metadata.py, carve_kallsyms.py
```
