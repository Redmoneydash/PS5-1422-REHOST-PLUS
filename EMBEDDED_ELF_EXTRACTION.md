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

## RUNNING the embedded init via ACTDSP — it is SELF-encrypted (DIAGNOSED)

Feeding `blob2` through ACTDSP reaches CPL3 but **`#PF`s immediately** — the
embedded init is a SELF: ELF header/program headers are plaintext, but the
`.text`/`.rodata`/`.data` LOAD segments are SELF ciphertext (segment entropy
7.73 vs ~5.8 for real code; entry disasm is garbage vs kyty's clean
`55 48 89 e5` prologue). The CPU executes the ciphertext literally →
`imul ebx,[rdi]` with `rdi=0` → user `#PF` loop at `0x400081`.

```
ACTDSP-ELF: entry=0x400080 ... (3 PT_LOAD segs mapped)
ACTDSP-IRETQ: ... CS=0x43 -> CPL=3 PROVED
int log: v=0e (#PF) e=0004 cpl=3 IP=0x400081 CR2=0x0  (repeats — fault loop)
```

**Conclusion:** the embedded init is SELF-encrypted exactly like external
SELF binaries — the SM/auth-manager wall applies to it too. ACTDSP can only
run *plaintext* ELFs. Genuine Orbis execution needs either a **decrypted**
binary (e.g. kyty's `firmware/decrypted/mini-syscore.elf`, but that's 13.60)
or SELF decryption (secure processor, fused keys). See `SELF_DECRYPT_NOTES.md`.
