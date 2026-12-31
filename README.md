# vol3-wsl — Memory forensics of the Windows Subsystem for Linux with Volatility 3

A Volatility 3 plugin suite that analyses **WSL1** and **WSL2** directly from a
**Windows host memory image**: no live access to the machine, no hypervisor
reverse engineering, and for WSL2, a Linux symbol profile built **from the dump
itself**.

WSL is a routine part of developer workstations and Windows CI/CD agents, yet it
is a blind spot for memory forensics: a Windows image contains one or more Linux
environments. The stock Windows plugins list WSL1 processes without identifying
them as Linux, and the stock Linux plugins cannot reach a WSL2 guest from a
Windows image. Earlier work and other tools are credited in
[WRITEUP.md](WRITEUP.md) section 9.

| | WSL1 | WSL2 |
|---|---|---|
| What it is | Syscall compatibility layer (`lxcore.sys`), Linux processes are NT **pico processes** | A real Linux kernel in a Hyper-V **utility VM** (`vmmemWSL`) |
| Approach | Read native NT structures (`_EPROCESS.PicoContext`, drivers, registry) | Rebuild the guest-physical address space from `vmmemWSL`'s VADs, then stack the stock `linux.*` plugins on top |
| Symbols needed | Windows only (auto-downloaded PDB) | Windows + a Linux ISF, carved from the image (BTF + kallsyms) |
| Plugins | `windows.wsl1`, `windows.wsl1pico`, `windows.wsl1probe` | `windows.wsl2`, `windows.wsl2walk`, `windows.wsl2extract`, `windows.wsl2profile` + **every `linux.*` plugin** |

```
WSL2 stack (built automatically by WSL2Stacker when a linux.* plugin runs)

  linux.pstree / linux.pslist / linux.bash ...   stock Volatility plugins
  LinuxIntel32e                                  guest VA  -> GPA  (KASLR via find_aslr)
  WSL2Layer            (this project)            GPA       -> vmmemWSL VA
  vmmemWSL process layer                         VA        -> host physical
  WindowsIntel32e -> FileLayer                   host image
```

## Requirements

- Volatility 3 framework **2.28.2** (`pip install volatility3`): the version all
  results were obtained with; other releases are untested
- Python 3.8+ (the framework's own minimum)
- WSL2 profile building only: [btf2json](https://github.com/vobst/btf2json)
  (Rust, MIT) and `bash`

## Quick start

Always pass `-p` as an **absolute** path (or relative to your current directory).

```bash
# --- WSL1 (Windows symbols only)
vol -p /path/to/vol3-wsl/wsl1-plugin/plugins -f host.raw windows.wsl1.WSL1
vol -p /path/to/vol3-wsl/wsl1-plugin/plugins -f host.raw windows.wsl1pico.WSL1Pico

# --- WSL2 detection (Windows symbols only)
vol -p /path/to/vol3-wsl/wsl2-plugin/plugins -f host.raw windows.wsl2.WSL2

# --- WSL2 deep dive: carve the Linux profile from the image, then run linux.* plugins
vol -o out -p /path/to/vol3-wsl/wsl2-plugin/plugins -f host.raw windows.wsl2profile.WSL2Profile
bash wsl2-plugin/tools/make-isf.sh out
mkdir -p symbols/linux && cp out/wsl2.isf.json symbols/linux/
vol -p /path/to/vol3-wsl/wsl2-plugin/plugins -s symbols -f host.raw linux.pstree
```

See [wsl1-plugin/README.md](wsl1-plugin/README.md) and
[wsl2-plugin/README.md](wsl2-plugin/README.md) for every option, and
[WRITEUP.md](WRITEUP.md) for the full technical report (motivation, method,
validation, limitations).

## Repository layout

```
vol3-wsl/
├── README.md            this file
├── WRITEUP.md           technical report (contest write-up)
├── LICENSE              MIT
├── lab/                 script that builds the test VM and its memory image
├── wsl1-plugin/         WSL1 / pico-process plugins (Windows structures only)
└── wsl2-plugin/         WSL2 layer, stacker, profile carving and helper tools
```

Memory images and generated ISF files are not versioned (size and sensitivity).

## Status

**December 2026**, one 4 GiB Windows 11 image (build 26300) with a WSL1 and a WSL2
distro running, supplied as the contest sample and compared with `ps` output saved in
each distro:

- **WSL1** — the 5 pico processes, including the planted `sleep` marker.
- **WSL2** — kernel `6.18.58.1-microsoft-standard-WSL2`, ISF built from the image
  alone: 81 guest tasks and the planted bash history recovered. 56 of the 59 Linux
  plugins of Volatility 2.28.2 finish without error; the three others fail the same way
  on an exported guest image ([WRITEUP.md](WRITEUP.md) sections 6.4 and 8).

Earlier images, **September 2026**:

- **WSL1** — validated end to end on a Windows 11 (build 26100) image with an
  active WSL1 distro (September 2026): 5 pico processes recovered, including a
  planted `sleep` marker, with the lxcore back-pointer verified for each.
- **WSL2** — validated end to end on a Windows 11 image with an active WSL2
  distro (kernel `6.6.87.2-microsoft-standard-WSL2`, September 2026): 181 guest
  processes recovered, ISF built from the image alone. A static check of that ISF
  finds the symbols and types needed by 31 of the 33 Linux plugins it covers.

## License

MIT — see [LICENSE](LICENSE). btf2json is a separate project under its own MIT
license and is not redistributed here.

Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement.
