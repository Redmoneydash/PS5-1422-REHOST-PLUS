# Reproducing

This repository ships the harness and the research tooling, **not the firmware
or the userland binaries**. To reproduce you supply your own legally obtained
PS5 14.22 kernel image (`PS5_KERNEL_RAW`) and, for the userspace path, your own
plain-ELF64 binaries (`rootfs/`). Everything else is here. The numbers below are
the environment the result was produced on — nearby configurations should work,
but this is the one that is proven.

This fork adds a **second milestone past upstream's**: upstream's
`session157r6.sh` reaches `Device configuration finished.` then dies at
`start_init`→execve on a double fault. The fork's `session_inject_v5.sh` gets
**past that fault into synthetic CPL3 userspace** (§5). Both are documented.

## Quickstart

On an AMD host with nested virtualization, once you have your own kernel image
and have built QEMU with the device models (§3):

```sh
# one-time: point the harness at your QEMU's firmware (it runs QEMU with -L ./bios)
ln -s <qemu-8.2.2>/pc-bios harness/boot/bios

export PS5_KERNEL_RAW=/path/to/your/kernel_raw_1422.bin
export QEMU=<qemu-8.2.2>/build/qemu-system-x86_64-hvmodel

# baseline boot -> "Device configuration finished." (upstream milestone)
cd harness/boot && bash session157r6.sh

# userspace-exec boot -> CPL3 custom binaries (this fork's milestone)
cd harness/boot && bash session_inject_v5.sh
```

The scripts' other needs are already wired in the repository: `harness/boot/wp3_boot`
is a symlink to the trampoline sources, and `coord/` holds the runtime lock. The
userspace path additionally wants a `rootfs/` of plain ELF64s and a few env vars
(§5). Then read the log, not the exit code: a run is only valid if the
`BTEXT-HIT` checkpoint fired (§7). New terms are in the [glossary](glossary.md).

## 1. Host

The exact machine the result was produced on — the reference host. Nearby
configurations should work; this is the one that is proven.

| | |
|---|---|
| CPU | AMD Ryzen 9 9950X — 16 cores / 32 threads, AMD-V (SVM) with nested virtualization |
| Memory | 64 GiB DDR5-5600 (≈60 GiB available to the OS; the guest is given 16 GiB) |
| GPU | AMD Radeon integrated (RDNA, PCI `1002:13c0`) + NVIDIA GeForce RTX 5090 — neither is used for the boot (no passthrough) |
| OS | Ubuntu 24.04.3 LTS, Linux kernel 7.0.0-42-generic (the harness itself runs under WSL2 on Windows too) |
| Virtualization | `/dev/kvm` present, `kvm_amd nested=1` |
| QEMU | **8.2.2**, built from source with the device models compiled in (§3) |
| Toolchain | NASM 2.16.01, GNU ld 2.42 (binutils), Python 3.13, GDB; Ghidra 11.4.2 + JDK 21 for the static index |

The CPU matters more than the rest: the kernel is AMD x86-64 code, and the host
is the same family, so it runs directly. The relevant processor features are
present and used — `svm`/`npt` for nested KVM, `vmmcall` for the hypervisor-call
path, and `smap`/`smep`, which the kernel enforces.

## 2. The kernel you supply

The harness expects a raw kernel image at the path in `PS5_KERNEL_RAW`:

```sh
export PS5_KERNEL_RAW=/path/to/your/kernel_raw_1422.bin
```

Check it against the identity in [`provenance.md`](provenance.md) before you
start — a reproduction against a different image is a different experiment.
This project does not provide the image, a download for it, or a way to extract
one. (The fork's experiments were run against `kernel_raw_1422.bin` and its
patched derivatives — `.preauth`, `.stubbed_29a9f0`, etc. — all derived from the
same base; see `V7_EXEC_AUTH_BYPASS.md` for which image each milestone used.)

## 3. Build QEMU with the device models

The baseline boot needs a QEMU 8.2.2 that presents the platform the kernel
probes for. The device models live in `harness/qemu-device-models/`:

- **`aeolia_hpet.c`** — the HPET southbridge, needed to reach device configuration.
- **`ps5_belize.c`** — the Belize PCIe/HPET (`belize-glue`, `0x104d:0x90ec`) and
  the `ari-stub` endpoint model. Added for the A53/MP4 coprocessor path; not
  required for the baseline or userspace-exec boots.
- **`hvmodel.patch`** — three source edits that model the PSP mailbox and the
  boot-reached hypervisor calls, so the kernel's own code drives them.
  Full notes: [`../harness/qemu-device-models/hvmodel.md`](../harness/qemu-device-models/hvmodel.md).

```sh
# extract qemu-8.2.2 source, then:
cd <qemu-8.2.2>
patch -p1 < <repo>/harness/qemu-device-models/hvmodel.patch
cp <repo>/harness/qemu-device-models/aeolia_hpet.c  hw/misc/
cp <repo>/harness/qemu-device-models/ps5_belize.c   hw/misc/   # optional: A53/MP4 path
# register the models: append to hw/misc/meson.build
#   system_ss.add(files('aeolia_hpet.c'))
#   system_ss.add(files('ps5_belize.c'))
# ps5_belize.c also needs TYPE registration + a -device hookup; see its header
# comments and A53_QEMU_NOTES.md for the exact QEMU line used.
./configure --target-list=x86_64-softmmu --enable-debug
ninja -C build qemu-system-x86_64
cp build/qemu-system-x86_64 build/qemu-system-x86_64-hvmodel   # keep stock QEMU too
```

Point the harness at the model build:

```sh
export QEMU=<qemu-8.2.2>/build/qemu-system-x86_64-hvmodel
```

`INTEGRATION.md` has the HPET integration notes. A rebuilt QEMU binary will
**not** hash-match the one that produced the published logs — QEMU C builds are
not bit-reproducible — so verify the build by booting (§7), not by checksum.

## 4. Build the static index (optional but recommended)

The walls in this project were broken statically before any boot. To work the
same way, build the Ghidra index over your kernel:

```sh
cd harness/analysis-index
python3 build_index.py        # see manifest.json for the expected inputs/outputs
python3 q.py func   0xffffffff804c3150
python3 q.py decomp 0xffffffff804c3150
```

`qcsv.py` is the lighter call-graph/string index; `index-csv-PROVENANCE.md`
documents what it is built from and the one column of it that must not be
trusted. `analysis_20261124_0714/` holds the imgact/execve disassembly and
tracing scripts used to map the SELF/ELF format dispatch.

## 5. The userspace-exec path (this fork's contribution)

Upstream stops at the double fault. This fork's `session_inject_v5.sh` carries
the guest **past execve into CPL3 userspace** via three pieces:

1. **Kernel-side fixes** — `GS_BASE`/`KERNEL_GS_BASE`=percpu (the #DF root
   cause), INT3-hole ret-stubs, the `__mtx_unlock_flags` `td_locks` NOP, and the
   syscall-return lock assertion NOP. Applied by `patch_inject_v5.py` /
   `patch_gs*.py` against your `kernel_raw`.
2. **ACTDSP** — a GDB-side synthetic loader that intercepts the
   `kern_execve` activator call, builds a user page-table hierarchy
   (PML4→PDPT→PD, 2 MiB superpages at VA `0x400000`=code / `0x600000`=stack),
   maps a **plain ELF64** PT_LOAD set, grants IOPL=3 in the `iretq` frame, and
   enters ring 3. It is *our* mechanism — genuine SELF exec needs the secure
   processor (`SELF_DECRYPT_NOTES.md` §8).
3. **A `rootfs/` of plain ELF64 binaries** — ACTDSP resolves the execve'd
   filename (`imgp+0x68 → args → +0x0`) to a basename and loads
   `rootfs/<name>`; `/dev/*` and host files are also reachable via the kernel's
   own `open`/`read`. You supply these — decrypted Orbis binaries or your own
   PoCs.

### Supplying userland

```sh
# the PoC sources in custom/ assemble to ELF64 EXEC @ 0x400000:
cd custom
for s in init child m; do
  gcc -c -o $s.o $s.S                       # or: as --64 -o $s.o $s.S
  ld -o $s.elf -Ttext=0x400000 --entry=_start $s.o console.o
done
# drop the resulting .elf files into your rootfs:
mkdir -p /root/ps5-1422/rootfs
cp *.elf /root/ps5-1422/rootfs/
```

`custom/console.S` is the IOPL console/syscall library (`kprint`/`kputs`/
`knewline`/`kexit`); `init.S` is the resident-init demo; `child.S`/`m.S` are
the exec-chain probes. The PS5 syscall numbers they use are documented in
`console.S`'s header (FreeBSD-amd64 `syscallnames[]`).

### Harness env vars (userspace path)

| Var | Default | Meaning |
|---|---|---|
| `PS5_KERNEL_RAW` | — (required) | your kernel image |
| `QEMU` | `qemu-system-x86_64` | model build |
| `PS5_TEST_ELF` | `/root/ps5-1422/v5_test_elf.bin` | ELF injected at the first ACTDSP hit (falls back to a built-in 160-byte marker ELF) |
| `V5_ELF` | `/root/ps5-1422/userland1360/mini-syscore.elf` | fallback ELF for the dynamic loader |
| `V5_NO_IRETQ` | unset | set to disable the direct-`iretq` user entry (diagnostic) |
| `PS5_PARKED`, `PS5_SNAP2`, `PS5_FIXED_TIMING` | — | park/snapshot/timing controls (see script header) |

The absent-global INT3 stubs are read from `/root/ps5-1422/int3_targets.txt`
(host-side artifact, not in the repo — regenerate from your kernel's int3
holes or omit to skip that stub batch).

### What a userspace run looks like

Read the serial/GDB log for the ACTDSP markers, then the guest's own output:

```
ACTDSP: hit #1 ...            <- loader armed at kern_execve
ACTDSP-PAGES: ...             <- user PML4/PDPT/PD built
IOPL3-CONSOLE-OK              <- CPL3 binary printed via outb(0x408)->isa-debugcon
FILE-READ: ELF-MAGIC-OK       <- real file read through the kernel
AFTER-SYSCALL-OK              <- IOPL survives a syscall
=== PS5 DISTRO INIT ===       <- resident init banner
PID=0x00000033
```

`V7_EXEC_AUTH_BYPASS.md` has the full marker list and the syscall results.

## 6. Boot

```sh
cd harness/boot
bash session157r6.sh          # baseline -> device-config (upstream)
bash session_inject_v5.sh     # userspace-exec -> CPL3 (this fork)
bash session_mp4dev.sh        # A53/MP4 device bring-up (research, in progress)
```

Each script assembles its trampoline from `harness/trampoline/` (including the
PCIST variant `tramp1422_pcist.asm`/`patches_1422_pcist.inc`), refuses to boot a
stale image (it greps the built ELF for signature strings), launches QEMU with
your kernel and the modelled devices, applies the debugger-side injects, and
parks. `session148_q35.sh` is an earlier, fuller build kept for reference.

## 7. What a real boot looks like

Read the log, not the exit code. A reproduction is only valid if the **gates**
pass — these are what separate a genuine kernel boot from a trampoline falling
into arbitrary memory:

- `BTEXT-HIT` at the kernel entry `0xffffffff8045a6c0` — if this is missing,
  **nothing below it in the log is kernel behaviour**, however convincing it
  looks.
- the `CR3-DOMAIN` line showing the kernel's own page-table root at the fault;
- a known-nonzero control read in any memory snapshot (a zeroed read can mean
  "wrong address," not "empty");
- the `SYNTH:` and `SYNTH-HARNESS:` lines, which state exactly which synthetics
  were active for that run.

Baseline result (upstream milestone):

```
SIE CONFIDENTIAL
Copyright (C) 2026 Sony Interactive Entertainment Inc.
...
r230580/releases/14.22 Oct 27 2026 02:17:44 amd64
...
Device configuration finished.
```

Fork result (this fork's milestone): the same banner, then `start_init` →
execve → ACTDSP → CPL3 userspace markers (§5) instead of the upstream
`Fatal double fault`. Both quoted with their log line numbers in
[`../evidence/boot-markers.md`](../evidence/boot-markers.md).

## 8. Asking the VM questions without re-booting

```sh
bash qread.sh <env> "x  /8bx 0xffffffff807ad780"   # virtual read of kernel TEXT
bash qread.sh <env> "xp /32gx 0x3e08ba0"           # physical read of identity-mapped data
bash park-stop.sh <env>                            # shut the parked VM down cleanly
```

The read caveats (virtual vs physical, park-time vs fault-time, mutex blocks not
setting `td_wchan`, the mandatory control read) are in
[`../METHODOLOGY.md`](../METHODOLOGY.md) §3.5. They are not optional; each one
has produced a wrong conclusion at least once.

## 9. A53 / MP4 bridge (research stage)

`a53_bridge.py` is a Unix-socket daemon that owns the Unicorn A53 firmware
emulator and services the QEMU `mp4` device's BAR2/ZCN + deci5s/SDBGP commands.
It is **path-specific** (references `/root/ps5-1422` and the `ps5-jb` A53
sources) and early — treat it as a reference for the transport design, not a
drop-in. The device-model side is `harness/qemu-device-models/ps5_belize.c`;
the PCI/topology findings are in `A53_QEMU_NOTES.md`.
