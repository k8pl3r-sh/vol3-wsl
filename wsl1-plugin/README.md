# wsl1-plugin — WSL1 (pico process) memory analysis with Volatility 3

From a **Windows host memory image**, detect the **WSL1** subsystem and analyse
its **pico processes** (the "Linux processes").

> **WSL1 is not WSL2.** WSL1 is not a VM: it is a **compatibility layer**
> (`lxcore.sys`) that translates Linux system calls into NT calls. Each Linux
> process is a **pico process**: a minimal NT process whose syscalls are routed
> to a *pico provider*. This plugin therefore deliberately reuses **nothing**
> from the WSL2 plugin: no guest-physical space, no `LinuxIntel` layer, no Linux
> ISF. Everything is read from **Windows kernel structures**, with the Windows
> ISF that Volatility loads automatically from the kernel PDB.

```
  windows.wsl1        detection: lxcore/lxss drivers + pico processes + distros
  windows.wsl1pico    pico process tree (PicoContext != NULL)
  windows.wsl1probe   research: raw PicoContext dumps
  ---------------------------------------------------------------------------
  standard Windows stack: EPROCESS / modules / registry      (Volatility)
  WindowsIntel32e -> FileLayer                               (Volatility)
  (no custom layer, no ISF to build)
```

## How WSL1 is detected

1. **Drivers** `lxcore.sys` / `lxss.sys` in `PsLoadedModuleList` (WSL1 is
   installed and loaded; this alone does not prove that a distro was running).
2. **Pico processes**: `_EPROCESS.PicoContext != NULL`. Minimal system
   processes (Registry, MemCompression, ...) have a NULL `PicoContext`, so they
   are excluded naturally.
3. **Registered WSL1 distros**: registry key `...\CurrentVersion\Lxss`, for
   distros whose `Flags` value has the VM_MODE bit (`0x8`) clear. The `Version` value
   is the registration format and does not tell WSL1 from WSL2. A hive scan completes
   the kernel's hive list, which can be cut short in a live acquisition.

## Usage

```bash
# Detect the WSL1 subsystem (drivers + pico processes + distros)
vol -p /path/to/wsl1-plugin/plugins -f host.raw windows.wsl1.WSL1

# List pico processes (the Linux processes of WSL1)
vol -p /path/to/wsl1-plugin/plugins -f host.raw windows.wsl1pico.WSL1Pico

# Research tool: dump each PicoContext region for offline reverse engineering
vol -o out -p /path/to/wsl1-plugin/plugins -f host.raw windows.wsl1probe.WSL1Probe
```

No `-s` (Linux symbols) is needed: the Windows ISF is enough and is fetched
automatically from the PDB.

Because a pico process **is** an `_EPROCESS`, several standard Windows plugins
work on it as well, once `wsl1pico` has given you the PIDs:

```bash
vol -f host.raw windows.vadinfo --pid <pico_PID>   # mapped ELF files, with rootfs paths
vol -f host.raw windows.memmap  --pid <pico_PID>
# windows.dlllist, windows.cmdline and windows.handles return nothing useful:
# a pico process has no PEB, and lxcore does not use the NT handle table.
```

## What the plugin sees (and does not see)

- ✔ The full **NT view** of pico processes: PID/PPID/COMM, `PicoContext`, PEB
  (NULL confirms a pico process), threads, timestamps, memory (VADs, including
  the paths of mapped ELF files).
- ✘ The fine **Linux semantics** (Linux PID, Linux file-descriptor table, VFS
  paths) live in **undocumented** `lxcore.sys` structures and are not decoded
  here. Lewis et al. (DFRWS 2018) recovered them for Windows 10 1703/1709 with
  Volatility 2 plugins; the offsets have not been redone for current builds (see
  [WRITEUP.md](../WRITEUP.md) §8 and §9).

## Example output

The December 2026 contest sample (Windows 11 build 26300) gives the same picture: 5 pico
processes, marker included, all with `PicoCtx->EPROC = OK`. The example below is from
September 2026.

Image: Windows 11 build 26100 with an **active WSL1 distro** and a planted
`sleep 10000000` marker (September 2026). The `Created`, `Active` and `EPROCESS`
columns are omitted here for width:

```
$ vol -p wsl1-plugin/plugins -f dump_wsl1.raw windows.wsl1pico.WSL1Pico
PID    Parent (NT launcher)  COMM   PicoContext     PicoCtx->EPROC  PEB          Threads
1988   11612 (wsl.exe)       init   0xaa043ca10190  OK              NULL (pico)  2
* 11396  1988 (init)         init   0xaa043ca0e4e0  OK              NULL (pico)  1
13980  13964 (?)             init   0xaa043ca06140  OK              NULL (pico)  2
2668   13976 (?)             bash   0xaa043ca098f0  OK              NULL (pico)  1
18900  5868 (?)              sleep  0xaa043ca09aa0  OK              NULL (pico)  1
```

- **5 pico processes**, including the `sleep` marker (PID 18900), all with
  `PEB = NULL (pico)`.
- **NT tree with resolved parents**: `init 1988` was started by `wsl.exe`, and
  the child pico `init 11396` is nested under it. Exited parents show `(?)`.
- **`PicoCtx->EPROC = OK` (5/5)**: the lxcore back-pointer
  (`*(PicoContext+8) == EPROCESS`) is verified, which confirms the pico binding.
  A `MISMATCH` would deserve investigation.
- ⚠️ The **NT parent is not the Linux parent**: NT re-parents pico processes to
  their *launcher* (hence `sleep` under `5868`, not under `bash`). The Linux tree
  lives in lxcore (undocumented).

On a **WSL2-only** host the same plugins find the drivers but **0 pico
processes**: a correct negative, no false positive.

### Reverse engineering `PicoContext` (`windows.wsl1probe`)

`wsl1probe` dumps the raw `PicoContext` regions for offline RE
(`-o <dir>` → `<pid>_<comm>.picoctx.bin`). Invariants recovered on Windows
build 26100:

- `PicoContext+0x8` = back-pointer to the `_EPROCESS` (verified).
- `PicoContext+0x0` = a **shared** lxcore object (identical for every pico
  process: the provider / global state).

The **Linux PID** sits behind further per-process pointers (multi-hop,
build-dependent RE). Its offsets are not established for this build, so it is
**not displayed**: a forensic tool should not show guessed data.

## Layout

```
wsl1-plugin/
├── plugins/windows/
│   ├── __init__.py     # required __path__ snippet: do not shadow windows.*
│   ├── wsl1.py         # windows.wsl1.WSL1 — detection + helpers
│   ├── wsl1pico.py     # windows.wsl1pico.WSL1Pico — pico process tree + back-pointer
│   └── wsl1probe.py    # windows.wsl1probe.WSL1Probe — RE tool (PicoContext dumps)
├── notes/              # research notes (French)
└── README.md
```
