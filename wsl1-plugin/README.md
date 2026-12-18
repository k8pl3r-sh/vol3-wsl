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
  ---------------------------------------------------------------------------
  standard Windows stack: EPROCESS / modules / registry      (Volatility)
  WindowsIntel32e -> FileLayer                               (Volatility)
  (no custom layer, no ISF to build)
```

## How WSL1 is detected (3 independent signals)

1. **Drivers** `lxcore.sys` / `lxss.sys` in `PsLoadedModuleList` (strong signal).
2. **Pico processes**: `_EPROCESS.PicoContext != NULL`. Minimal system
   processes (Registry, MemCompression, ...) have a NULL `PicoContext`, so they
   are excluded naturally.
3. **Registered WSL1 distros**: registry key `...\CurrentVersion\Lxss` filtered
   on `Version == 1` (WSL2 distros have `Version == 2`).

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

Because a pico process **is** an `_EPROCESS`, the standard Windows plugins work
on it as well, once `wsl1pico` has given you the PIDs:

```bash
vol -f host.raw windows.handles --pid <pico_PID>
vol -f host.raw windows.memmap  --pid <pico_PID>
# windows.dlllist is ~empty (a pico process has no PEB and no ntdll): expected.
```

## What the plugin sees (and does not see)

- ✔ The full **NT view** of pico processes: PID/PPID/COMM, `PicoContext`, PEB
  (NULL confirms a pico process), threads, timestamps, memory (VADs), NT handles.
- ✘ The fine **Linux semantics** (Linux PID, Linux file-descriptor table, VFS
  paths) live in **undocumented** `lxcore.sys` structures, out of scope for now
  (see [WRITEUP.md](../WRITEUP.md) §8). This is the structural limit of WSL1 in
  dead-box analysis.

## Example output

Image: Windows 11 build 26100 with an **active WSL1 distro** and a planted
`sleep 10000000` marker:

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
  A forged entry would show `MISMATCH`.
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
build-dependent RE). It is not embedded as such, so it is **not displayed**: a
forensic tool should not show guessed data.

## Layout

```
wsl1-plugin/
├── plugins/windows/
│   ├── __init__.py     # required __path__ snippet: do not shadow windows.*
│   ├── wsl1.py         # windows.wsl1.WSL1 — detection + helpers
│   ├── wsl1pico.py     # windows.wsl1pico.WSL1Pico — pico process tree + back-pointer
│   └── wsl1probe.py    # windows.wsl1probe.WSL1Probe — RE tool (PicoContext dumps)
└── README.md
```
