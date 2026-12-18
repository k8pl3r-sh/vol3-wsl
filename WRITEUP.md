# Memory Forensics of the Windows Subsystem for Linux: A Volatility 3 Plugin Suite for WSL1 and WSL2 Incident Response

**Technical research report — Digital Forensics & Incident Response**

*Author: K8pl3r*
*Version 1.1 — 2026-12-18*

---

## Abstract

The Windows Subsystem for Linux (WSL) is now a routine component of developer
workstations and Windows-based continuous-integration (CI/CD) hosts, yet it is a
persistent blind spot for host-based memory forensics. A Windows memory image
contains the state of one or more Linux environments, but standard tooling cannot
interpret them: the two WSL generations use fundamentally different mechanisms, and
neither is addressed by the default Windows or Linux analysis paths of a memory
forensics framework. This report presents a suite of Volatility 3 plugins that
closes that gap for both generations. For **WSL2**, which runs a genuine Linux
kernel inside a Hyper-V utility virtual machine, we reconstruct the guest
physical address space from the host image without reversing the hypervisor's
second-level address translation, and we build the required Linux symbol profile
(ISF) **entirely from the memory image**, with no access to the live machine and no
external kernel package. For **WSL1**, which is a system-call compatibility layer
with no Linux kernel, we identify the "Linux" processes as Windows *pico processes*
using only native NT kernel structures. Both toolchains were validated against real
memory images: the WSL2 path recovers the full guest process tree (181 processes,
including a planted marker) and produces a schema-valid ISF for which 31 of 33
Volatility Linux plugins are immediately usable; the WSL1 path enumerates the pico
processes (including a planted marker) and verifies their binding to the compat
layer. We discuss the incident-response scenarios these tools enable — notably
multi-environment developer and CI/CD hosts — and we state the method's limits
honestly, including the WSL1 Linux-PID recovery problem that remains open.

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
that neither the Windows nor the Linux analysis path of a stock framework will
surface.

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
   usual dependency on a matching `vmlinux` or live machine.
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

*Figure 1 — Placeholder: high-level map of a developer/CI Windows host showing the
Windows kernel, one or more WSL2 utility VMs, and WSL1 pico processes, and where
each is captured in a single physical-memory acquisition.*

---

## 2. Background

### 2.1 WSL2: a real Linux kernel in a Hyper-V utility VM

WSL2 runs an actual Linux kernel (a Microsoft build; the image analyzed in this
work reports `6.6.87.2-microsoft-standard-WSL2`) inside a lightweight,
Hyper-V-backed *utility virtual machine*. On the host, the guest's RAM is backed by
a user-mode process named `vmmemWSL` (other utility VMs follow the same pattern,
e.g. `vmmemCmZygote` for the container backend, and plain `vmmem` for classic
Hyper-V VMs). All running WSL2 distributions share a single utility VM.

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
WSL2 utility VM is the execution backend for mainstream container tooling on
Windows (surfacing as a distinct `vmmem`-class backing process). In an intrusion or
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

*Figure 2 — Placeholder: decision flow for an analyst — from "WSL present?" through
"WSL1 or WSL2?" to the corresponding plugin path.*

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
it is not guest RAM. A stacker inserts this layer automatically for Linux plugins:
it bootstraps the Windows host profile itself (because the Windows automagic is
disabled when a Linux plugin runs), locates the target utility VM, builds the layer,
and lets the framework stack a Linux translation layer on top. The KASLR shift is
resolved by scanning for the kernel banner and aligning it to the profile, which is
robust across guest reboots.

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
  (`CONFIG_KALLSYMS_BASE_RELATIVE` with absolute-percpu encoding).

The carver additionally **de-shifts KASLR** so the produced `System.map` holds
canonical, link-time addresses (the convention a Linux profile expects; the
framework re-applies the runtime shift at analysis time). The kernel banner — also
carved from the image — is the profile's matching key. A converter then combines
BTF, the `System.map`, and the banner into an ISF; a small post-processing step
normalizes the profile metadata so that it satisfies the framework's schema. The
entire process runs in-memory against the reconstructed layer, so no export of the
multi-gigabyte guest image is required.

*Figure 3 — Placeholder: the dump-only ISF pipeline — from the reconstructed WSL2
layer, carve BTF + banner + kallsyms → System.map, then assemble and validate the
ISF.*

### 4.4 WSL1: identifying pico processes from Windows structures

The WSL1 path performs no address reconstruction and builds no Linux symbols. It
relies on three independent signals, all read from native Windows structures:

1. **Drivers:** the presence of `lxcore.sys` and `lxss.sys` in the loaded-module
   list is a strong, version-independent indicator that the WSL1 subsystem is
   installed and active.
2. **Pico processes:** the definitive marker of a WSL1 "Linux process" is a
   **non-NULL `PicoContext`** field in its `_EPROCESS`. This was chosen deliberately
   over the `Flags3.Minimal` bit: the profile represents `Flags3` as a raw integer
   (so the `Minimal` bit position would have to be guessed and varies by build), and
   ordinary *minimal* system processes (System, Registry, Memory Compression) are
   **not** pico — they carry a NULL `PicoContext`. The `PicoContext` test therefore
   isolates WSL1 cleanly with no false positives from system minimal processes.
3. **Registered distributions:** the per-user registry key that records WSL
   distributions distinguishes generations by a version value; filtering it to
   version 1 enumerates WSL1 distributions even when none is currently running.

Because a pico process is a real `_EPROCESS`, its NT view — process tree, threads,
handles, memory regions — is fully accessible with the standard Windows plugins once
the pico processes are identified.

---

## 5. Implementation: the plugin suite

The suite is delivered as two out-of-tree Volatility 3 plugin sets that install
alongside the shipped plugins without shadowing them. Table 2 lists the components.

**Table 2 — Plugin suite components.**

| Component | Kind | Purpose |
|---|---|---|
| `windows.wsl2` | Plugin | Detect utility VMs (`vmmemWSL`, container backend, Hyper-V) and registered distributions; correlate running distros to their VM. |
| `WSL2Layer` | Layer | GPA → `vmmem` VA segmented translation layer. |
| `WSL2Stacker` | Automagic | Build the full layer stack so `linux.*` plugins run on the guest. |
| `windows.wsl2walk` | Plugin | Validate the layer by scanning for the kernel banner in GPA space. |
| `windows.wsl2extract` | Plugin | Export the guest as a standalone Linux `.raw` (file offset = GPA) for native Linux analysis. |
| `windows.wsl2profile` | Plugin | Carve BTF + banner + `System.map` (kallsyms) in-process from the image. |
| `carve_kallsyms.py` | Tool | Dependency-free kallsyms → `System.map` carver (shared core; also runs on an exported `.raw`). |
| `fix_isf_metadata.py`, `make-isf.sh` | Tools | Assemble and normalize the ISF from the carved inputs. |
| `windows.wsl1` | Plugin | Detect WSL1: `lxcore`/`lxss` drivers, pico processes, version-1 distributions. |
| `windows.wsl1pico` | Plugin | Enumerate pico processes as an NT tree, with pico-specific attributes and a verified compat-layer back-link. |
| `windows.wsl1probe` | Tool | Research/RE aid: dump the `PicoContext` region for offline structure analysis. |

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
process could be located end-to-end. Two acquisitions were used: one with a WSL2
distribution active, and one with a WSL1 distribution active. The guest kernel in
the WSL2 image is `6.6.87.2-microsoft-standard-WSL2`.

### 6.2 WSL2 results

**Address reconstruction and process recovery.** With the layer stack and the
dump-only ISF in place, the standard Linux process plugins run against the guest
from the host image. `linux.pslist` recovers the guest process tree — 181 process
entries — including the planted marker (`sleep`, guest PID 1029, child of `bash`),
demonstrating that the full guest virtual→GPA→host-physical→file translation chain
resolves correctly. Because a standard Linux profile and Intel layer are produced,
the broader `linux.*` family (process, memory, and artifact plugins) is applicable
by construction.

**Symbol-profile accuracy.** The carved `System.map` was compared against an
independent reference extractor as an oracle. Of the reference's 115,943 symbols,
**115,934 match at the exact address** (≈ 99.99%). The residual differences are
benign and explained: duplicate symbol names (the map legitimately lists both), and
one non-kallsyms symbol (`swapper_pg_dir`, derived from page tables rather than from
kallsyms). The carver decoded 186,378 kallsyms symbols and additionally synthesized
the seven kallsyms table symbols required by the framework's kallsyms plugin. KASLR
was de-shifted by the measured slide so that, for example, `init_task` resolves to
its canonical address, matching the reference.

**Profile readiness.** After metadata normalization, the assembled ISF validates
against the framework's ISF schema, and a plugin-readiness check reports **31 of 33
Linux plugins ready, one degraded, and one broken**. The degraded and broken cases
are understood and documented (Section 8) and are attributable to a converter
type-resolution limitation and to a symbol that is genuinely absent from this kernel
build — not to the reconstruction method.

**Table 3 — WSL2 validation summary.**

| Measurement | Result |
|---|---|
| Guest process entries recovered (`linux.pslist`) | 181, incl. marker `sleep` (PID 1029) |
| Guest kernel | `6.6.87.2-microsoft-standard-WSL2` |
| kallsyms symbols decoded | 186,378 (+7 synthesized table symbols) |
| Symbol address agreement vs. oracle | 115,934 / 115,943 (≈ 99.99%) |
| ISF schema validation | Valid (with warnings) |
| Linux plugin readiness | 31 ready / 1 degraded / 1 broken (of 33) |
| External inputs required | None (dump-only) |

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
consistency check (a mismatch would indicate tampering). The per-process **Linux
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

---

## 7. A suggested analyst workflow

The suite supports a simple, repeatable triage sequence on a Windows image.

1. **Inventory.** Run the WSL2 detection plugin to enumerate utility VMs
   (including the container backend) and registered distributions, and the WSL1
   detection plugin to enumerate compat-layer drivers, pico processes, and
   version-1 distributions. This establishes which Linux environments existed and
   which ran.
2. **WSL2 deep-dive.** For a running WSL2 guest, carve the profile inputs
   in-process, assemble and validate the ISF, and then run the standard `linux.*`
   plugins (process tree, memory, and artifact plugins) against the guest. When a
   fully self-contained Linux artifact is preferred, export the guest to a standalone
   `.raw` for native Linux analysis.
3. **WSL1 deep-dive.** Enumerate pico processes, review the NT process tree and
   parentage, and pivot to the standard Windows plugins (handles, memory) on the
   pico PIDs of interest. Treat the NT parent as the launcher, not the Linux parent.
4. **Corroborate.** Cross-reference running environments against registered
   distributions and control-plane processes to reconstruct which distribution ran
   under which VM or session.

*Figure 4 — Placeholder: the triage sequence as a swimlane (Inventory → WSL2 path /
WSL1 path → corroboration), annotated with the plugin used at each step.*

---

## 8. Limitations

The method's boundaries are stated plainly.

**WSL2 — symbol completeness.** Two of the 33 Linux plugins are not immediately
usable with the carved profile. One depends on a symbol whose type is an anonymous
structure that the BTF-based converter leaves unresolved; the other depends on a
symbol table entry (`kallsyms_seqs_of_names`) that does not exist in this kernel
build (an independent reference extractor is degraded for the same reason). Neither
is a defect of the reconstruction. A third symbol commonly expected in Linux
profiles, `swapper_pg_dir`, is not a kallsyms symbol and would have to be derived
from page tables.

**WSL2 — residency and build dependence.** The carve depends on the kernel's
`.rodata` (BTF and kallsyms) being resident in the captured guest memory; a partial
or smeared acquisition can leave those regions incomplete. The plugin now validates
that a candidate BTF blob's string section contains real type names, so it selects
the true kernel BTF rather than a stray copy and reports honestly when the kernel
image is not resident. The GPA reconstruction assumes the standard two-segment
guest-RAM layout; unusual layouts would need cross-checking against hypervisor
partition metadata.

**WSL1 — Linux semantics.** The suite recovers the reliable NT view of pico
processes and verifies their binding to the compat layer, but it does **not**
recover Linux-native semantics — the Linux PID, file-descriptor table, and
virtual-filesystem state — because those live in lxcore's undocumented, build-
specific structures. The NT parent is the launcher, not the Linux parent, so the NT
process tree does not reflect Linux `fork` relationships.

**Scope of validation.** Results were obtained on a Windows 11 host family and a
single WSL2 guest kernel version, with planted markers. Broader validation across
Windows builds, guest kernel versions, and acquisition tools is future work.

---

## 9. Related work and context

The approach builds on established components rather than replacing them. Volatility
3 provides the layer, symbol, and plugin architecture, and the entire Linux plugin
family that the WSL2 path ultimately drives. The dump-only symbol pipeline relies on
the kernel's embedded BTF and kallsyms — the same information sources used by the
Linux kernel itself and by profile generators such as the DWARF- and BTF-based
converters — and uses an independent BTF-based extractor only as a validation
oracle, never as a runtime dependency. The WSL1 analysis draws on the documented
notions of Windows minimal processes and pico processes (as described in the Windows
internals literature) and on the observation that WSL1 is a system-call
compatibility layer rather than a virtual machine. The WSL2 address-space insight —
that the guest RAM is reachable through the `vmmem` process address space without
reversing second-level translation — is consistent with public Hyper-V memory
research. This report's specific contribution is the integration of these facts into
a working, validated, dump-only toolchain for both WSL generations, together with an
explicit account of what is and is not recoverable.

---

## 10. Conclusion and future work

WSL has quietly become part of the trusted computing surface of developer and CI/CD
Windows hosts, and it has done so in two architecturally opposite forms. This report
presented a Volatility 3 plugin suite that treats each form on its own terms: for
WSL2, a guest-memory reconstruction that avoids hypervisor reversing and a symbol
profile carved entirely from the image; for WSL1, a pico-process identification and
enrichment capability built solely on native Windows structures. Both paths were
validated against real acquisitions, recovering planted marker processes end-to-end
and, for WSL2, producing a profile that makes the great majority of the standard
Linux plugin family immediately usable — with no live access and no external kernel
package.

Future work follows directly from the stated limits: completing the two outstanding
WSL2 symbol/type cases, deriving `swapper_pg_dir` from page tables, broadening
validation across Windows and guest-kernel versions and acquisition tools, and —
the most substantial open problem — reverse-engineering the lxcore per-process
structure to recover WSL1 Linux PIDs and file-descriptor state on a per-build basis.
The research probe and preserved structure dumps provide the starting point for that
last effort.

---

## Reproducibility notes

The suite runs under Volatility 3 (framework 2.28.2). Detection requires only the
Windows profile the framework loads automatically from the kernel PDB. The WSL2
deep-dive additionally requires assembling the ISF from the in-process carve; the
WSL1 path requires no additional inputs. Marker processes (`sleep` with a long
argument) were used in both acquisitions to provide a known ground-truth Linux
process for end-to-end verification. Exact command invocations are provided with the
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
   BTF-based ISF generation (`btf2json`) used here for type extraction and, in an
   independent extractor, as a validation oracle.
7. Public Hyper-V memory-internals research on utility-VM memory backing via the
   `vmmem` process address space.

---

*End of report. Figure placeholders (Figures 1–4) are intended for
analyst-supplied diagrams.*
