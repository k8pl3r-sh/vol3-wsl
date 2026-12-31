# Memory Forensics of the Windows Subsystem for Linux: A Volatility 3 Plugin Suite for WSL1 and WSL2 Incident Response

**Technical research report — Digital Forensics & Incident Response**

*Author: K8pl3r*
*Version 1.3 — 2026-12-31*

---

## Abstract

The Windows Subsystem for Linux (WSL) is now a routine component of developer
workstations and Windows-based continuous-integration (CI/CD) hosts, yet it is a
persistent blind spot for host-based memory forensics. A Windows memory image
contains the state of one or more Linux environments, but stock Volatility 3 does
not interpret them: the two WSL generations use fundamentally different mechanisms,
and neither is addressed by its default Windows or Linux analysis paths. This report
presents a suite of Volatility 3 plugins that closes that gap for both generations.
For **WSL2**, which runs a genuine Linux kernel inside a Hyper-V utility virtual
machine, we reconstruct the guest physical address space from the host image without
reversing the hypervisor's second-level address translation, and we build the
required Linux symbol profile (ISF) **entirely from the memory image**, with no
access to the live machine and no external kernel package. For **WSL1**, which is a
system-call compatibility layer with no Linux kernel, we identify the "Linux"
processes as Windows *pico processes* using only native NT kernel structures. Both
toolchains were validated against real memory images, the latest being a 4 GiB
Windows 11 image in which both generations are running. On it, the WSL2 path
recovers the guest process tree and the planted bash history, builds a schema-valid
ISF for a 6.18 kernel, and lets 56 of the 59 Linux plugins of Volatility 2.28.2
finish without error; the WSL1 path enumerates the pico processes (including a
planted marker) and verifies their binding to the compat layer. We
discuss the incident-response scenarios these tools enable — notably
multi-environment developer and CI/CD hosts — and we state the method's limits
honestly, including WSL1 Linux PIDs, which earlier work recovered on 2017-era builds
and which this suite does not yet recover on current ones.

**Keywords:** memory forensics, incident response, Windows Subsystem for Linux,
WSL1, WSL2, pico process, Volatility 3, Hyper-V, BTF, kallsyms, dead-box analysis.

---

## 1. Introduction

Memory forensics has matured into a core incident-response (IR) capability: from a
single acquisition of physical memory, an analyst reconstructs processes, network
state, injected code, and user activity. That maturity, however, assumes the
analyst's framework understands the operating system in the image. The Windows
Subsystem for Linux breaks that assumption twice over. WSL lets a Windows host run
Linux user-space; it ships in two architecturally distinct generations that coexist
on the same machine, and a Windows memory image of such a host embeds Linux state
that the stock Volatility 3 plugins either miss (WSL2) or do not identify as Linux
(WSL1).

This matters because of *where* WSL is deployed. It is heavily used by developers,
who frequently run several distributions at once, mix the two WSL generations, and
rely on the WSL2 virtual machine as the backend for container tooling. It is also
used on Windows CI/CD build agents that execute Linux build and test steps. These
are exactly the hosts on which an intrusion, a supply-chain compromise, or an
insider action may leave its only durable trace inside a Linux environment that the
host's own operating system treats as opaque.

This report documents a Volatility 3 plugin suite that makes both WSL generations
analyzable from a host memory image. The contributions are:

1. **A WSL2 guest-memory translation layer** that exposes the Linux guest's
   physical address space from a host image without reversing Hyper-V's Extended
   Page Tables, by reusing address-translation state that the host already holds.
2. **A dump-only Linux symbol-profile (ISF) pipeline** for WSL2 that carves the
   kernel's type information and symbol table directly from the image, removing the
   usual dependency on a matching `vmlinux` or live machine, and running in-process
   without first exporting the guest.
3. **A WSL1 detection and pico-process enumeration capability** built exclusively
   on native Windows kernel structures, deliberately sharing no mechanism with the
   WSL2 path because the underlying technology is different.
4. **An empirical validation** of both paths against real memory images, and a
   candid statement of the method's boundaries, including a documented
   reverse-engineering result on the WSL1 compat-layer structures.

The remainder of the report is organized as follows. Section 2 gives the necessary
background on the two WSL generations and on the two "gaps" that make WSL forensics
hard. Section 3 defines the IR scenarios that motivate the work. Sections 4 and 5
describe the methodology and the plugin implementation. Section 6 reports the
validation results. Section 7 proposes an analyst workflow. Sections 8–10 cover
limitations, related work, and conclusions.

### 1.1 Why this submission

**Motivation.** An analyst who receives a Windows memory image from a developer
workstation or a build agent should not have to stop where Linux begins. The stock
plugins offer no path from that image to the Linux activity, and the usual remedy,
building a profile from the matching kernel, assumes material that a dead-box
investigation may not have.

**What it offers the Volatility community:**

- **The existing Linux plugins, unchanged.** `WSL2Stacker` places the guest under
  the framework's own layers, so `linux.pslist` or `linux.pstree` runs directly on
  the Windows image. No intermediate guest dump or wrapper plugin is needed.
- **One input.** The kernel banner, types and symbols are all carved from the same
  image. Only the final conversion uses an external tool (`btf2json`), offline.
- **Both generations in one suite.** WSL1 and WSL2 need opposite methods, and an
  analyst rarely knows in advance which one a host used.
- **Checkable results.** Planted markers, a negative control, and a
  symbol-by-symbol comparison with an independent extractor (Section 6) let a
  reviewer verify the claims.
- **Stated limits.** Known defects, untested configurations and earlier work are
  listed in Sections 8 and 9, and values that could not be established are not
  displayed.

---

## 2. Background

### 2.1 WSL2: a real Linux kernel in a Hyper-V utility VM

WSL2 runs an actual Linux kernel (a Microsoft build; the images analyzed in this
work report `6.6.87.2-microsoft-standard-WSL2` and
`6.18.58.1-microsoft-standard-WSL2`) inside a lightweight,
Hyper-V-backed *utility virtual machine*. On the host, the guest's RAM is backed by
a user-mode process named `vmmemWSL` (other VMs follow the same
pattern, e.g. `vmmemCmZygote` for a container-manager VM, and plain `vmmem` for
classic Hyper-V VMs). All running WSL2 distributions share a single utility VM.

Because it is a VM, WSL2 introduces the classic *two-level* addressing problem.
Inside the guest, a virtual address is translated to a **Guest Physical Address
(GPA)** by the guest's own page tables. The GPA is then translated to a **System
Physical Address (SPA)** — the host's real RAM — by hardware second-level address
translation (Intel EPT / AMD NPT). A host memory image contains SPAs; recovering a
guest virtual address therefore requires replaying both translations, and the
GPA→SPA mapping lives in undocumented hypervisor structures.

### 2.2 WSL1: a compatibility layer and pico processes

WSL1 contains **no Linux kernel and no VM**. It is a compatibility layer: the
`lxcore.sys` driver (fronted by `lxss.sys`) implements the Linux system-call surface
and translates it into native NT operations (files via NT handles, memory via the
NT memory manager, processes and threads via *pico processes*). Each "Linux
process" is a genuine NT `_EPROCESS`, but of a special kind — a **minimal process**
created without a Process Environment Block (PEB) or `ntdll`, whose system calls the
NT kernel routes to a **pico provider** (lxcore) instead of the normal system-call
table. The provider is registered through `PsRegisterPicoProvider`, and each pico
process carries a non-NULL `PicoContext` pointer in its `_EPROCESS`.

Consequently, WSL1 forensics is *the opposite* of WSL2 forensics: there is no guest
address space to reconstruct and no Linux symbols to build. Everything is a native
Windows structure, interpretable with the Windows symbol profile that the framework
already loads automatically from the kernel's PDB. What is missing instead is the
*Linux semantics* of those processes (their Linux PID, file-descriptor table, and
virtual filesystem), which resides in lxcore's private, undocumented structures.

### 2.3 Volatility 3 in one paragraph

Volatility 3 models an image as a stack of **layers**, each translating one address
space into the one below it until the raw file is reached; a translation layer reads
its base layer to resolve each address. **Symbols** and **types** come from an
Intermediate Symbol Format (ISF) profile: symbols map names to addresses, types
describe structure layouts. Windows profiles are obtained automatically by matching
the kernel's embedded debug signature (RSDS) against Microsoft's symbol server;
Linux has no equivalent, which is the second half of the WSL2 problem.

### 2.4 The two gaps, summarized

For WSL2, an analyst faces an **addressing gap** (guest virtual → GPA → SPA) and a
**symbol gap** (no automatically available Linux profile). For WSL1, neither gap
exists in that form; the challenge is instead to **distinguish** the Linux pico
processes from ordinary Windows processes and to recover what NT structures can
tell us about them. Table 1 contrasts the two generations.

**Table 1 — WSL1 vs WSL2 from a memory-forensics standpoint.**

| Aspect | WSL1 | WSL2 |
|---|---|---|
| Linux kernel present | No | Yes (real) |
| Isolation | NT pico processes on the host | Hyper-V utility VM |
| Where Linux state lives | NT kernel structures (lxcore) | Guest RAM (GPA space) |
| Address space to rebuild | None (native NT) | Guest VA → GPA → SPA |
| Symbols to build | None (Windows ISF, automatic) | Linux ISF (must be produced) |
| "Linux process" object | `_EPROCESS`, `PicoContext ≠ NULL` | `task_struct` in the guest |
| Applicable plugins | `windows.*` + our detection | `linux.*` on a rebuilt stack |

---

## 3. Threat model and incident-response scenarios

We assume a standard dead-box posture: the responder holds a physical-memory
acquisition of a Windows host and must reconstruct activity that occurred inside one
or more WSL environments. We do **not** assume access to the live machine, to the
running distributions, or to the exact Linux kernel package. The following scenario
*classes* motivate the tooling; they are analytical framings of what the suite
answers, not accounts of any specific incident.

### 3.1 Developer workstations with multiple WSL environments

Developer machines routinely register several WSL distributions and mix the two
generations (for example, a WSL1 distribution kept for compatibility alongside
WSL2 distributions used for day-to-day work). The first forensic question is simply
*what Linux attack surface existed on this host*: which distributions were
registered, which were WSL1 versus WSL2, and which were actually running at
acquisition time. This inventory is a prerequisite for any deeper analysis and is
frequently overlooked because the host's Windows process list does not present it in
an interpretable way.

### 3.2 CI/CD build agents and container backends

Windows CI/CD hosts commonly invoke WSL to run Linux build and test steps, and the
WSL2 utility VM can be the execution backend for container tooling on Windows (Docker
Desktop registers its own `docker-desktop` WSL2 distribution). In an intrusion or
supply-chain investigation on such a host, the relevant execution — a malicious
build step, a backdoored dependency, an attacker shell — may have run *inside* the
Linux environment. The analyst must determine which environment executed, and then
inspect its processes and artifacts. The suite supports this by (a) identifying and
classifying the utility VMs and distributions, including the container backend, and
(b) making the WSL2 guest's process and artifact state analyzable from the host
image.

### 3.3 The questions the analyst must answer

Across these scenarios, the recurring questions are: *Which WSL environments existed
and ran? For a WSL2 guest, what was the Linux process tree, and what user activity
and artifacts can be recovered? For WSL1, which host processes are actually Linux
pico processes, and what does the NT view reveal about them?* The suite is organized
to answer exactly these questions, as described next.

---

## 4. Methodology and architecture

### 4.1 Design principles

Three principles governed the design. **Dump-only:** the analyst should need
nothing beyond the memory image — no live machine, no downloaded kernel. **Reuse
over reinvention:** wherever the framework already solves a sub-problem (process
listing, page-table walking, PDB symbol loading, the Linux plugin family), the
suite builds on it rather than duplicating it. **Clean-room and mechanism-honest:**
the WSL2 and WSL1 paths are kept entirely separate because the technologies are
different; no WSL2 concept (VM, GPA, Linux ISF) leaks into the WSL1 path, which uses
only native Windows structures.

### 4.2 WSL2: reconstructing the guest address space without EPT

The central WSL2 result is that reversing the hypervisor's second-level translation
is unnecessary. Empirically, the WSL2 guest's RAM appears as a very large
*virtual* region inside the `vmmemWSL` process, split by the standard PC
guest-physical layout into a below-4 GiB segment and an above-4 GiB segment. The
host's own page tables for `vmmemWSL` already encode the (scattered) mapping of that
region to host physical pages. Therefore the guest physical address space can be
exposed with only a thin, linear map from GPA to `vmmemWSL` virtual addresses,
placed on top of the process layer that the framework already knows how to resolve.
The resulting layer stack is:

```
LinuxIntel        guest virtual  → GPA        (guest page-table walk)
  WSL2Layer       GPA            → vmmem VA    (linear, 2 segments from VADs)
    vmmem layer   vmmem VA       → host phys   (vmmem page-table walk, provided)
      FileLayer   host phys      → file offset
```

The two guest-RAM segments are derived from the largest *committed* memory regions
(VADs) of `vmmemWSL`; the giant reserved, non-committed region is excluded because
it is not guest RAM. A guest small enough to fit below the PCI hole has a single
segment. The host backs guest RAM on demand, so a recently started guest has many
pages that were never touched: the layer reports only resident pages, otherwise the
framework's scanner would skip a whole 16 MiB chunk for one missing page. A stacker inserts this layer automatically for Linux plugins:
it bootstraps the Windows host profile itself (because the Windows automagic is
disabled when a Linux plugin runs), locates the target utility VM, builds the layer,
and lets the framework stack a Linux translation layer on top. The kernel banner
selects the matching profile, and the KASLR shift is then computed by the
framework's `find_aslr`, which scans guest memory for `init_task` and compares it
with the profile. Because the shift is derived from the image, one profile should
serve every boot of the same kernel build.

### 4.3 WSL2: building the Linux profile from the image alone

A working layer is only half the problem; Volatility still needs a Linux ISF that
matches the exact guest kernel. Rather than depend on a `vmlinux` with debug
symbols (large, and generally absent from the image), the suite carves the two
constituents of an ISF directly from the guest's `.rodata`, both of which are
present in memory:

- **Types** come from the kernel's embedded **BTF** (BPF Type Format) blob, which
  modern kernels carry for eBPF and which a converter turns into ISF type
  definitions.
- **Symbols** come from the kernel's embedded **kallsyms** tables. A dependency-free
  carver locates `kallsyms_token_index` (an anchor of exactly 256 × u16 entries),
  validates it against `kallsyms_token_table`, decodes the compressed name stream,
  and computes each symbol's address from the offset array and relative base
  (`CONFIG_KALLSYMS_BASE_RELATIVE`). It handles the signed encoding with absolute
  per-CPU symbols (6.6 guest) and the plain unsigned offsets of recent kernels (6.18
  guest).

The carver additionally **de-shifts KASLR** so the produced `System.map` holds
canonical, link-time addresses (the convention a Linux profile expects; the
framework re-applies the runtime shift at analysis time). The kernel banner — also
carved from the image — is the profile's matching key. A converter then combines
BTF, the `System.map`, and the banner into an ISF; a small post-processing step
normalizes the profile metadata so that it satisfies the framework's schema. The
entire process runs in-memory against the reconstructed layer, so no export of the
multi-gigabyte guest image is required.

### 4.4 WSL1: identifying pico processes from Windows structures

The WSL1 path performs no address reconstruction and builds no Linux symbols. It
reads three signals, all from native Windows structures:

1. **Drivers:** the presence of `lxcore.sys` and `lxss.sys` in the loaded-module
   list shows that the WSL1 subsystem is installed and loaded. It does
   not show that a distribution was running (see the control in Section 6.3).
2. **Pico processes:** the definitive marker of a WSL1 "Linux process" is a
   **non-NULL `PicoContext`** field in its `_EPROCESS`. This was chosen deliberately
   over the `Flags3.Minimal` bit: the profile represents `Flags3` as a raw integer
   (so the `Minimal` bit position would have to be guessed and varies by build), and
   ordinary *minimal* system processes (System, Registry, Memory Compression) are
   **not** pico — they carry a NULL `PicoContext`. The `PicoContext` test therefore
   isolates WSL1 cleanly with no false positives from system minimal processes.
3. **Registered distributions:** the per-user `Lxss` registry key records every WSL
   distribution, running or not. The generation is the `LXSS_DISTRO_FLAGS_VM_MODE`
   bit (`0x8`) of its `Flags` value, as defined in Microsoft's WSL sources. The
   `Version` value is misleading: it is the registration format, and a running WSL1
   distribution also carries `Version = 2`. The kernel's hive list can be
   inconsistent in a live acquisition, so a hive scan completes the list walk.

Because a pico process is a real `_EPROCESS`, part of its NT view stays accessible
with the standard Windows plugins once the pico processes are identified. On the
reference image `windows.pslist`, `windows.memmap` and `windows.vadinfo` work, and
the last one gives the rootfs paths of the mapped ELF files. `windows.handles` and
`windows.dlllist` return nothing, because lxcore does not use the NT handle table
and a pico process has no PEB.

---

## 5. Implementation: the plugin suite

The suite is delivered as two out-of-tree Volatility 3 plugin sets that install
alongside the shipped plugins without shadowing them. Table 2 lists the components.

**Table 2 — Plugin suite components.**

| Component | Kind | Purpose |
|---|---|---|
| `windows.wsl2` | Plugin | Detect utility VMs (`vmmemWSL`, `vmmemCmZygote`, Hyper-V) and registered distributions; correlate running distros to their VM. |
| `WSL2Layer` | Layer | GPA → `vmmem` VA segmented translation layer. |
| `WSL2Stacker` | Automagic | Build the full layer stack so `linux.*` plugins run on the guest. |
| `windows.wsl2walk` | Plugin | Validate the layer by scanning for the kernel banner in GPA space. |
| `windows.wsl2extract` | Plugin | Export the guest as a standalone Linux `.raw` (file offset = GPA). |
| `windows.wsl2profile` | Plugin | Carve BTF + banner + `System.map` (kallsyms) in-process from the image. |
| `carve_kallsyms.py` | Tool | Dependency-free kallsyms → `System.map` carver (shared core; also runs on an exported `.raw`). |
| `fix_isf_metadata.py`, `make-isf.sh` | Tools | Assemble and normalize the ISF from the carved inputs. |
| `windows.wsl1` | Plugin | Detect WSL1: `lxcore`/`lxss` drivers, pico processes, registered distributions. |
| `windows.wsl1pico` | Plugin | Enumerate pico processes as an NT tree, with pico-specific attributes and a verified compat-layer back-link. |
| `windows.wsl1probe` | Plugin | Research/RE aid: dump the `PicoContext` region for offline structure analysis. |

Two implementation details generalize beyond this project and are worth recording.
First, the WSL2 in-process kallsyms carve reuses the *same* dependency-free decoder
as the standalone command-line carver; the two produce byte-identical output whether
run on the whole image or on a bounded window read through the reconstructed layer,
which is strong evidence that the in-process path is faithful. Second, the WSL1
plugins were affected by two framework-level constraints that any similar plugin
must respect: table column headers must be ASCII (they become named-tuple fields),
and cell text must avoid characters outside the console code page.

---

## 6. Validation and results

### 6.1 Test environment

All results were obtained with Volatility 3 (framework version 2.28.2) on Windows,
against physical-memory acquisitions of a Windows 11 host on which WSL was exercised
with a planted marker process (`sleep` with a long argument) so that a known Linux
process could be located end-to-end. Two acquisitions date from September
2026: one with a WSL2 distribution active, and one with a WSL1 distribution active.
The guest kernel in that WSL2 image is `6.6.87.2-microsoft-standard-WSL2`. Sections
6.2 and 6.3 report those results. A third acquisition, from December 2026, has both
generations active and was analyzed with the current code (Section 6.4).

### 6.2 WSL2 results

**Address reconstruction and process recovery.** With the layer stack and the
dump-only ISF in place, the standard Linux process plugins run against the guest
from the host image. `linux.pslist` recovers the guest process tree — 181 process
entries — including the planted marker (`sleep`, guest PID 1029, child of `bash`),
demonstrating that the full guest virtual→GPA→host-physical→file translation chain
resolves correctly. Because a standard Linux profile and Intel layer are produced,
the broader `linux.*` family can be started the same way; its prerequisites are
assessed under *Profile readiness* below.

**Symbol-profile accuracy.** The carved `System.map` was compared against an
independent reference extractor, `pakunoda`, as an oracle. Of the reference's
115,943 symbols, **115,934 match at the exact address** (≈ 99.99%). The residual
differences are benign and explained: duplicate symbol names (the map legitimately
lists both), and one non-kallsyms symbol (`swapper_pg_dir`, derived from page tables
rather than from kallsyms). The carver decoded 186,378 kallsyms symbols and
additionally synthesized the seven kallsyms table symbols required by the
framework's kallsyms plugin. KASLR was de-shifted by the measured slide so that, for
example, `init_task` resolves to its canonical address, matching the reference.

**Profile readiness.** After metadata normalization, the assembled ISF validates
against the framework's ISF schema, and `pakunoda validate` reports **31 of 33 Linux
plugins ready, one degraded, and one broken**. This is a static check that the
symbols and types each plugin needs are present; it is not a run of all 31 plugins.
The degraded and broken cases are understood and documented (Section 8) and are
attributable to a converter type-resolution limitation and to a symbol that is
genuinely absent from this kernel build — not to the reconstruction method.

**Table 3 — WSL2 validation summary.**

| Measurement | Result |
|---|---|
| Guest process entries recovered (`linux.pslist`) | 181, incl. marker `sleep` (PID 1029) |
| Guest kernel | `6.6.87.2-microsoft-standard-WSL2` |
| kallsyms symbols decoded | 186,378 (+7 synthesized table symbols) |
| Symbol address agreement vs. oracle | 115,934 / 115,943 (≈ 99.99%) |
| ISF schema validation (`pakunoda validate`) | Valid (with warnings) |
| Linux plugin readiness (static check) | 31 ready / 1 degraded / 1 broken (of 33) |
| External data required | None (dump-only; `btf2json` is needed as a tool) |

### 6.3 WSL1 results

Against the WSL1 acquisition, `windows.wsl1` detects both compat-layer drivers
(`lxss.sys`, `LXCORE.SYS`) and reports the pico-process population.
`windows.wsl1pico` enumerates **five pico processes** — three `init` processes, a
`bash`, and the planted `sleep` marker (NT PID 18900) — each with a NULL PEB (as
expected for a minimal process) and a non-NULL `PicoContext`. The plugin also
resolves NT parentage and presents it as a tree: for instance, one `init` is shown
launched by `wsl.exe`, and a second `init` nested beneath the first.

As a control, the same plugins run against the WSL2 host acquisition detect the
compat-layer drivers (WSL1 is installed) but report **zero pico processes**,
confirming that the `PicoContext` test does not misclassify ordinary minimal system
processes.

**Reverse-engineering result and the Linux-PID boundary.** Using the research probe
to dump and analyze the `PicoContext` region on the real image, two structure
invariants were recovered and cross-checked across all five pico processes: the
qword at `PicoContext + 0x08` is a back-pointer to the owning `_EPROCESS` (verified
on 5/5), and the pointer at `PicoContext + 0x00` references a single **shared**
lxcore object (identical for every pico process — the provider/global, not
per-process state). The back-pointer is now surfaced by `windows.wsl1pico` as a
consistency check (a mismatch would deserve investigation). The per-process **Linux
PID**, however, is not a plain field of the first page; it resides behind further
per-process pointers into lxcore's undocumented `LXP_PROCESS`-class structure, whose
layout varies by build and whose types are not present in the Windows PDB.
Consistent with the mechanism-honest principle, the suite does **not** emit a
guessed Linux PID; the probe preserves the raw regions so this reverse-engineering
can be continued per build.

**Table 4 — WSL1 validation summary.**

| Measurement | Result |
|---|---|
| Compat-layer drivers detected | `lxss.sys`, `LXCORE.SYS` |
| Pico processes enumerated | 5 (3× `init`, `bash`, marker `sleep` PID 18900) |
| Pico marker | `_EPROCESS.PicoContext ≠ NULL` (PEB NULL confirmed) |
| Recovered invariant | `*(PicoContext+0x08) == _EPROCESS` (verified 5/5) |
| Control (WSL2 host) | drivers present, 0 pico (no false positives) |
| Linux PID recovery | Not resolved (lxcore-internal; documented) |

### 6.4 December 2026: both generations in one 4 GiB image

This image is the memory sample supplied with the submission. `lab/New-WslLab.ps1`
builds the virtual machine that produced it: Windows 11 Enterprise Evaluation build
26300, 4 GiB of RAM, no network adapter, WSL 3.0.5.0, and the same Ubuntu 24.04 root
file system imported once as a WSL1 and once as a WSL2 distribution (guest limited to
1 GiB). The output of `ps` in each distribution was saved just before the
acquisition, as ground truth.

The first capture of this machine revealed three defects that the September images had
not: scans dropped every chunk that contained a non-resident guest page, the carver
did not know the kallsyms encoding of the 6.18 kernel, and a smeared hive list hid the
registered distributions. All three were fixed. The figures below come from a second
capture, with the fixed code.

**Table 5 — December 2026 results (framework 2.28.2, unmodified).**

| Measurement | Result |
|---|---|
| WSL1 pico processes | 5: the 5 long-lived processes in `ps`, incl. marker `sleep 10000000`; back-pointer verified 5/5 |
| Registered distributions | both named, generation correct for each |
| Guest kernel | `6.18.58.1-microsoft-standard-WSL2` |
| Guest tasks (`linux.pslist`) | 81, incl. every long-lived process in `ps` and marker `sleep 1029` |
| Bash history (`linux.bash`) | 6 commands: the 5 planted ones and the marker |
| kallsyms symbols decoded | 193,789; identical `System.map` from two different boots |
| ISF schema validation | Valid against the framework's own schema |
| Linux plugins finishing without error | 56 of 59 (2 of them given their mandatory argument) |

The guest was also exported with `windows.wsl2extract` and analyzed with the stock
framework alone. Of the 57 Linux plugins that need no argument, 56 print exactly the
same output both ways, including the three that fail. The exception is
`linux.vmcoreinfo`, which finds its note only in the exported image (Section 8).

Finishing without error is not the same as finding something: 21 of the 56 plugins
print no rows. Most of these look for tampering, which this guest does not contain, and
no such artifact was planted to test them.

---

## 7. A suggested analyst workflow

The suite supports a simple, repeatable triage sequence on a Windows image.

1. **Inventory.** Run the WSL2 detection plugin to enumerate utility VMs and
   registered distributions, and the WSL1 detection plugin to enumerate compat-layer
   drivers and pico processes. This establishes which Linux environments existed and
   which ran.
2. **WSL2 deep-dive.** For a running WSL2 guest, carve the profile inputs
   in-process, assemble and validate the ISF, and then run the standard `linux.*`
   plugins (process tree, memory, and artifact plugins) against the guest. The guest
   can also be exported to a standalone `.raw` (see Section 8 for the ISF it needs).
3. **WSL1 deep-dive.** Enumerate pico processes, review the NT process tree and
   parentage, and pivot to `windows.vadinfo` and `windows.memmap` on the pico PIDs of
   interest. Treat the NT parent as the launcher, not the Linux parent.
4. **Corroborate.** Cross-reference running environments against registered
   distributions and control-plane processes to reconstruct which distribution ran
   under which VM or session.

---

## 8. Limitations

The method's boundaries are stated plainly.

**WSL2 — plugins that fail on the 6.18 guest.** Three plugins of framework 2.28.2 stop
with an error, through the layer and on the exported image alike. `linux.boottime`
needs the symbol `tk_core`, which this kernel no longer has (it has
`timekeeper_data`); for the same reason `linux.pslist` shows no creation times.
`linux.kallsyms` lists the symbols, then stops on a `TypeError` in the framework, which
passes an integer where its own helper requires a pointer. `linux.pagecache.RecoverFs`
reads `page.index`, a member this kernel's type information does not have.

**WSL2 — non-resident pages.** Guest pages that the host never backed are absent from
the image. Plugins that scan the kernel's *virtual* address space can skip a large page
that is only partly resident; this is the likely reason why `linux.vmcoreinfo` returns
nothing through the layer. Exporting the guest, which fills missing pages with zeros,
avoids the problem.

**WSL2 — symbol completeness (September 2026, 6.6 guest).** Two of the 33 Linux plugins
in the static check are not fully
usable with the carved profile. `linux.boottime` depends on a symbol (`tk_core`)
whose type is an anonymous structure that `btf2json` leaves unresolved;
`linux.kallsyms` depends on a symbol table entry (`kallsyms_seqs_of_names`) that
does not exist in this kernel build (an independent reference extractor is degraded
for the same reason). Neither is a defect of the reconstruction. A third symbol
commonly expected in Linux profiles, `swapper_pg_dir`, is not a kallsyms symbol and
would have to be derived from page tables.

**WSL2 — residency and build dependence.** The carve depends on the kernel's
`.rodata` (BTF and kallsyms) being resident in the captured guest memory; a partial
or smeared acquisition can leave those regions incomplete. The plugin now validates
that a candidate BTF blob's string section contains real type names, so it selects
the true kernel BTF rather than a stray copy and reports honestly when the kernel
image is not resident. The GPA reconstruction assumes the standard guest-RAM
layout (one segment, or two around the PCI hole); unusual layouts would need cross-checking against hypervisor
partition metadata. The two-segment case was validated in September 2026 and the
one-segment case (1 GiB guest) in December 2026; sizes in between rely on heuristics. Profile carving accepts only kernel banners containing
`-WSL2`; VMs other than the WSL2 one are untested.

**WSL2 — exported image.** A `.raw` written by `windows.wsl2extract` needs an ISF
with canonical link-time addresses, which is what the carver produces by default.
With runtime addresses, the built-in VMCOREINFO stacker applies the KASLR shift
twice and the Linux plugins return no rows without reporting an error.

**WSL1 — Linux semantics.** The suite recovers the reliable NT view of pico
processes and verifies their binding to the compat layer, but it does **not**
recover Linux-native semantics — the Linux PID, file-descriptor table, and
virtual-filesystem state — because those live in lxcore's undocumented,
build-specific structures. This is a limit of the suite, not of memory forensics:
Lewis et al. [8] recovered them for Windows 10 1703 and 1709. The NT parent is the
launcher, not the Linux parent, so the NT process tree does not reflect Linux `fork`
relationships.

**Scope of validation.** Results were obtained on a Windows 11 host family and two
WSL2 guest kernel versions, with planted markers. Broader validation across
Windows builds, guest kernel versions, and acquisition tools is future work.

---

## 9. Related work and context

The approach builds on established components rather than replacing them. Volatility
3 provides the layer, symbol, and plugin architecture, and the entire Linux plugin
family that the WSL2 path ultimately drives. The dump-only symbol pipeline relies on
the kernel's embedded BTF and kallsyms — the same information sources used by the
Linux kernel itself and by profile generators such as the DWARF- and BTF-based
converters — and uses an independent extractor only as a validation oracle, never as
a runtime dependency.

**WSL1.** Lewis, Case, Ali-Gombe and Richard [8] published the reference study of
WSL1 memory forensics in 2018, with Volatility 2 plugins (`picolist`, `picotree`,
`picolsof`, `picobash` and others) for Windows 10 1703 and 1709. By reversing
`lxcore.sys` they recovered Linux PIDs, parentage, environment variables and open
files, which goes further than this suite does. The WSL1 plugins here are smaller in
scope: a Volatility 3 implementation that needs only the public Windows symbols, with
a `PicoContext` back-pointer check observed on Windows 11 build 26100. The analysis
also draws on the documented
notions of Windows minimal processes and pico processes (as described in the Windows
internals literature) and on the observation that WSL1 is a system-call
compatibility layer rather than a virtual machine.

**WSL2.** That the guest RAM is reachable through the `vmmem` process address space,
without reversing second-level translation, is consistent with public Hyper-V memory
research [7] and is not claimed as new. Boigner and Luh [9] studied the detection,
acquisition and post-mortem analysis of WSL2 instances. MemProcFS [10] documents
experimental support for WSL2 virtual machines, including from host memory dumps.
`pakunoda` [11] already extracts a Linux ISF from a
raw Linux memory image.

This suite differs in how the pieces are combined: the guest is stacked in place, so
the stock plugins are called normally and no guest image is written; the profile
inputs are carved in-process through that same layer; and WSL1 is covered by the same
suite. We know of no other Volatility 3 tool that combines these, but we have not
made an exhaustive survey. The suite was developed independently in early September 2026; version 1.0 of
this report is dated 2026-09-04.

---

## 10. Conclusion and future work

WSL has quietly become part of the trusted computing surface of developer and CI/CD
Windows hosts, and it has done so in two architecturally opposite forms. This report
presented a Volatility 3 plugin suite that treats each form on its own terms: for
WSL2, a guest-memory reconstruction that avoids hypervisor reversing and a symbol
profile carved entirely from the image; for WSL1, a pico-process identification and
enrichment capability built solely on native Windows structures. Both paths were
validated against real acquisitions, recovering planted marker processes end-to-end
and, for WSL2, producing a profile with which 56 of the 59 Linux plugins finish
without error on the latest image — with no live access and no external kernel
package.

Future work follows directly from the stated limits: completing the two outstanding
WSL2 symbol/type cases, deriving `swapper_pg_dir` from page tables, broadening
validation across Windows and guest-kernel versions and acquisition tools,
and — the most substantial task —
re-establishing on current builds the lxcore offsets that give WSL1 Linux PIDs and
file-descriptor state, following Lewis et al. [8]. The research probe and preserved
structure dumps provide the starting point for that last effort.

---

## Reproducibility notes

The suite runs under Volatility 3 (framework 2.28.2). Detection requires only the
Windows profile the framework loads automatically from the kernel PDB. The WSL2
deep-dive additionally requires assembling the ISF from the in-process carve; the
WSL1 path requires no additional inputs. Marker processes (`sleep` with a long
argument) were used in every acquisition to provide a known ground-truth Linux
process for end-to-end verification. The December 2026 image can be rebuilt with
`lab/New-WslLab.ps1` (Hyper-V host, administrator rights). Exact command invocations are provided with the
suite's user documentation.

## References

*The following are the source materials and tools this work builds on. Bibliographic
details are given at the level needed to locate each source; readers should consult
the current upstream version.*

1. The Volatility Foundation. *Volatility 3 Framework* (memory-forensics framework;
   layers, ISF, and Linux/Windows plugin families).
2. Microsoft. *Windows Subsystem for Linux* documentation, including the WSL1 vs
   WSL2 architecture and distribution management.
3. Microsoft / Windows internals literature. *Pico processes and minimal processes*
   (pico provider registration; `PicoContext`) — see Windows Internals (Russinovich,
   Solomon, Ionescu, Allievi).
4. The Linux Kernel. *kallsyms* symbol-table generation (`scripts/kallsyms.c`) and
   `CONFIG_KALLSYMS_BASE_RELATIVE` address encoding.
5. The Linux Kernel. *BPF Type Format (BTF)* documentation.
6. The Volatility Foundation. *dwarf2json* — the reference ISF generator; and
   V. Obst, *btf2json*, <https://github.com/vobst/btf2json>, used here to assemble the
   ISF.
7. Public Hyper-V memory-internals research on utility-VM memory backing via the
   `vmmem` process address space, notably *Hyper-V memory internals. Guest OS memory
   access* (2019),
   <https://hvinternals.blogspot.com/2019/09/hyper-v-memory-internals-guest-os-memory-access.html>.
8. N. Lewis, A. Case, A. Ali-Gombe, G. G. Richard III. *Memory forensics and the
   Windows Subsystem for Linux*. Digital Investigation 26 (2018), S3–S11 (DFRWS USA
   2018). <https://par.nsf.gov/servlets/purl/10074592>
9. P. Boigner, R. Luh. *WSL2 Forensics: Detection, Analysis & Revirtualization*
   (2022). <https://dl.acm.org/doi/fullHtml/10.1145/3538969.3544439>
10. U. Frisk. *MemProcFS*, virtual machine support.
    <https://github.com/ufrisk/MemProcFS/wiki/VM>
11. *pakunoda*, Linux ISF extractor (Python package), used here as a validation oracle.
