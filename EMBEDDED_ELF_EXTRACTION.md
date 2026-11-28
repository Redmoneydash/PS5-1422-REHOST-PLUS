# EMBEDDED INIT ELFs — where they live & how to extract (14.22 kernel_raw)

## TL;DR
The real init executables (mini-syscore, safemode, SceSysAvControl, …) are
embedded INSIDE `kernel_raw_1422.bin` as plain ELF64 files, each wrapped in a
Sony `54 14 f5 ee` file-header blob. They are extracted to the md0 rootfs at
boot and are what `start_init`/`execve("/mini-syscore.elf")` actually reads.
They are NOT SELF/fSELF — plain ELF64, loaded by `_exec_self_imgact`'s ELF path.

## The blob format
Each embedded file = `[54 14 f5 ee header (~0xe0 bytes: magic + phdr-like table)]`
then a raw ELF64 at **blob_offset + 0xe0**.

- Blob magic: bytes `54 14 f5 ee`  (== dword 0xeef51454 written by kernel code)
- ELF magic at +0xe0: `7f 45 4c 46`
- ELF header then has normal Elf64_Ehdr + 6 Elf64_Phdr.

## Locations in kernel_raw_1422.bin (file offsets)
Scan for `54 14 f5 ee` — 7 hits, 1 is a code-immediate false positive
(@0x29ac46, the kernel BUILDS these headers at runtime). Real blobs:

| blob file-off | ELF file-off (+0xe0) | extracted size | identity |
|---|---|---|---|
| 0x1b34168 | 0x1b34248 | 0x16e3a4 (1.5 MB) | ? (largest-ish) |
| 0x1bf0168 | 0x1bf0248 | 0x0a2cb8        | ? |
| 0x1cb8168 | 0x1cb8248 | 0x18ff78 (1.6 MB) | **mini-syscore** |
| 0x1d9210b | —           | —               | (no ELF at +0xe0, different) |
| 0x20cc168 | 0x20cc248 | 0x0f1214        | ? |
| 0x213e168 | 0x213e248 | 0x0353c4        | ? |

**mini-syscore = blob @0x1cb8168** — identified by strings:
`[SceSysCore mini]`, `sceKernelSwtichToNeoMode`, `sceFsNTBGetDeviceInfo`,
`make_diag_self`. ELF64 ET_EXEC, entry **0x400080**, 6 phdrs
(LOAD×3 + GNU_EH 0x6474e550 + Orbis 0x61000001 + TLS), all segments in-bounds.

## Extraction (working code)
```python
import struct
d = open("/root/ps5-1422/kernel_raw_1422.bin","rb").read()
BLOBS = [0x1b34168,0x1bf0168,0x1cb8168,0x20cc168,0x213e168]  # skip 0x1d9210b
for blob in BLOBS:
    e = blob + 0xe0
    assert d[e:e+4] == b"\x7fELF"
    phoff   = struct.unpack("<Q", d[e+32:e+40])[0]
    phentsz = struct.unpack("<H", d[e+54:e+56])[0]
    phnum   = struct.unpack("<H", d[e+56:e+58])[0]
    maxend = 0
    for i in range(phnum):
        o = e + phoff + i*phentsz
        p_off    = struct.unpack("<Q", d[o+8:o+16])[0]    # p_offset @+8
        p_filesz = struct.unpack("<Q", d[o+32:o+40])[0]   # p_filesz @+32
        maxend = max(maxend, p_off + p_filesz)
    open("out.elf","wb").write(d[e:e+maxend])
```
NOTE: `p_filesz` is at phdr **+0x20 (32)**, NOT +0x10 — easy off-by-one.
Already-extracted copies live in `/root/ps5-1422/embedded_elves/blobN_0x*.elf`.
mini-syscore copy: `embedded_elves/blob2_0x1cb8168.elf`.

## mini-syscore-1422-stored.bin is NOT this
`/root/ps5-1422/mini-syscore-1422-stored.bin` (444,176 B) is a DIFFERENT ELF —
different vaddr layout (LOAD @0x490000/0x4c8000 vs embedded 0x520000/0x574000),
smaller, every segment overflows EOF (truncated/packed), and has NO syscore
strings. It matches NONE of the embedded blobs (~380/2048 header bytes = ELF
boilerplate only). Do NOT use it as the init payload — use blob2 instead.

## Relevance to exec/userland
- execve("/mini-syscore.elf") reads the md0 copy of the embedded blob2 ELF.
- `_exec_self_imgact` rejects it with ENOEXEC (error 8) — an ELF-path check,
  NOT a SELF/format wall (these are plain ELF).
- Alternative: IRETQ path bypasses execve; once `sv_fetch_syscall_args` is
  populated (fix `null_fetch_syscall_args`), a user stub can open/read/mmap
  blob2's ELF and jump to entry 0x400080 — manual load, no imgact needed.
- fSELF (`make_fself.py`, ps5-payload-dev/sdk) can wrap blob2 →
  `/root/ps5-1422/mini-syscore-1422.self` (ptype system_exec=0x8), but the
  kernel reads its OWN embedded ELF, so injecting a foreign file needs a
  pre-extraction blob patch or md0 page patch — non-trivial.

## RUNNING the embedded init (the ACTDSP path — DONE)

The embedded `mini-syscore` (`blob2`, `ET_EXEC`, entry `0x400080`) is directly
loadable by ACTDSP — its `PT_LOAD` vaddrs (`0x400000`/`0x520000`/`0x574000`)
all fall inside ACTDSP's existing `0x400000`–`0x5fffff` user superpage, and
`e_entry`/`phnum` parse cleanly (6 phdrs: `LOAD`×3 + GNU_EH + Orbis
`0x61000001` + `TLS`; ACTDSP maps only `PT_LOAD`, ignores the rest).

**How to run it:** copy `embedded_elves/blob2_0x1cb8168.elf` over
`/root/ps5-1422/rootfs/mini-syscore.elf` (ACTDSP resolves `execve`'s basename
to `rootfs/<name>`), then boot `session_inject_v5.sh`. Result
(`evidence/logs/session_orbis_msc-*`):

```
ACTDSP-ELF: entry=0x400080 phoff=0x40 phentsize=56 phnum=6 size=0x18ff78
ACTDSP-ELF: LOAD va=0x400000 ... -> pa=0x20000000   (x3 segments)
ACTDSP-STACK: entry=0x400080 rsp=0x7fece0 ... auxv=10
ACTDSP-IRETQ: ... CS=0x43 RIP=0x3002 iopl3=True
=== V5: USER MODE REACHED @0x400080 (mini-syscore entry) ===
  CPL=3 (3=user mode PROVED)
```

The genuine embedded Orbis init binary executes at ring 3 on the genuine
kernel — **the loader is synthetic (ACTDSP), the binary is real Sony code.**

**What it needs next (the open frontier):** TLS/`%fs` setup, `sce*` syscall
coverage, `/dev` nodes, and the service stack before it can do real work.
Whether it advances or stalls on an early syscall is the current question —
trace its syscall stream to find out.
