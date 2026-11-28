# SELF / Userland Decryption Notes — PS5 14.22 Rehost

Working notes for decrypting the 14.22 init userland (`/mini-syscore.elf` etc.)
so it can be fed to the rehosted kernel as plaintext, and for combining the
14.22 kernel with decrypted userland.

Status: **format fully mapped; decryption NOT yet working** (simple AES ruled
out — needs the real SELF KDF + per-section processing).

---

## 1. Where the userland lives (initrd / md0)

- QEMU cmd: `-kernel wp3_boot/trampoline1422_16g_q35s144r6.elf`
  `-initrd /root/ps5-1422/kernel_raw_1422.bin`  (65,478,720 bytes = 0x3e72040)
- Serial boot sequence (harness/boot/serial1422s157r6.log):
  ```
  md0: Embedded image 7340160 bytes at 0xffffffffffffffff
  Trying to mount root from exfatfs:md0 []...
  mountroot: unable to unlink symlink (error 2)
  start_init: trying /mini-syscore.elf
  Fatal double fault
  panic: double fault
  ```
- Rootfs = **exfatfs on md0**, an "embedded image" of **7,340,160 bytes**.
  The md0 image is **encrypted/encoded** inside kernel_raw — reconstructed by
  the kernel at boot. No plaintext `EXFAT` signature, no UTF-16 filenames
  anywhere in kernel_raw. Whole image (boot sector/FAT/dir/file data) is
  encoded, not just file contents.
- kernel_raw layout (file offsets):
  - `0x00000-0x10000`: zeros (reserved)
  - `0x10000`: plaintext x86-64 boot/kernel code begins (`55 48 89 e5` ...)
  - `0x1b45168` onward: **SELF files** (init userland payloads)
  - kernel string table ~`0x12xxxxx-0x13xxxxx` (incl. `/mini-syscore.elf` path
    string at `0x131474c`, surrounded by kernel strings — NOT a dir entry)
  - sparse manifest-ish records ~`0x1b10fb0`: `/mini-syscore.elf:/orbis-itf-204.elf`,
    `/mini-syscore-cronos.elf` (path→embedded-resource mapping; pointers are
    kernel VAs, set up at runtime)

## 2. The init files are SELF (Signed ELF), not plain ELF

Found **7 SELF files** in kernel_raw (each = SELF header + embedded ELF +
encrypted/compressed segments). ELF-magic offsets (the embedded ELF header):

```
0x1b34248  0x1bf0248  0x1c45248  0x1cb8248  0x1d80248  0x20cc248  0x213e248
```

Each SELF begins ~0xe0 bytes BEFORE its ELF magic (the SELF header + 6-entry
segment table). **`0x1c45248` = encrypted `mini-syscore.elf`** — its ELF
program headers match kyty's decrypted copy (same vaddrs/flags/filesz).

### mini-syscore.elf SELF parse (kernel_raw @ file-start 0x1c45168)

self_head_t (SELF_PS5_MAGIC = 0xEEF51454, bytes `54 14 f5 ee`):

| field | offset | value |
|---|---|---|
| magic | 0x00 | 0xEEF51454 (PS5/Prospero SELF) |
| version/mode/endian/attrs | 0x04-0x07 | 10 01 01 32 |
| key_type | 0x08 | 0x10000301 |
| header_size | 0x0C | 0x02b0 = 688 |
| meta_size | 0x0E | 0x03f0 = 1008 |
| file_size | 0x10 | 0x6c710 = 444,176 |
| num_entries | 0x18 | 6 |
| flags | 0x1A | 0x0052 |

6 × self_entry_t (0x20 bytes each) at file 0x20-0xdf → ELF lands at 0xe0.
Entry = {flags:u64, offset:u64, enc_size:u64, dec_size:u64}:

| seg | flags | offset | enc_size | dec_size | note |
|---|---|---|---|---|---|
| 0 | 0x00130006 | 0x6a0   | 0x5a0   | 0x5a0   | small/meta |
| 1 | 0x00002c0e | 0xc40   | 0x4e660 | 0x8dbac | **.text — ENCR+COMP** |
| 2 | 0x00330006 | 0x4f2a0 | 0x230   | 0x230   | small/meta |
| 3 | 0x00102c0e | 0x4f4d0 | 0x19480 | 0x37c10 | **.rodata — ENCR+COMP** |
| 4 | 0x00530006 | 0x68950 | 0xa0    | 0xa0    | small/meta |
| 5 | 0x00402c0e | 0x689f0 | 0x3d20  | 0xf4c4  | **.data — ENCR+COMP** |

- `flags 0x??2c0e` = is_encrypted|is_signed|is_compressed (low bits 0x0e =
  bits1+2+3). `enc_size < dec_size` → **encryption THEN compression** (deflate/
  zlib class), or compressed-then-encrypted — order TBD by the real loader.
- The three big LOAD segments map to ELF phdrs: .text dec 0x8dbac @vaddr
  0x400000, .rodata dec 0x37c10 @0x490000, .data dec 0xf4c4 @0x4c8000.
- Embedded ELF header at file offset 0xe0: standard ELF64, entry 0x400080,
  phnum 6. phdr types: 3× PT_LOAD + PT_GNU_EH_FRAME (0x6474e550) +
  0x61000001 (0x60-byte Sony seg, likely SELF/crypto metadata) + PT_TLS(7).

## 3. Decryption — what is ruled out / what is needed

- **Simple AES does NOT work.** Tried AES-128 ECB/CBC(zero-IV)/CBC(EAP-IV)/CTR
  on the .text ciphertext head (`eeaa7e7f...`) with candidate keys — no
  high-x86-score output. SELF needs key derivation + per-section IVs, not raw
  AES on the segment.
- SELF decryption = parse header → per encrypted segment: derive AES key from
  keyseed (KDF), AES-decrypt, then decompress (deflate). The KDF + exact IV
  derivation is the hard part — must match the kernel loader.
- Reference implementation exists: **etaHEN `decrypt_self`**
  (`daemon/source/dumper_utils.cpp`) — handles SELF_PROSPERO_MAGIC 0xEEF51454
  and SELF_ORBIS_MAGIC 0x1D3D154F, computes embedded-ELF location from
  segment_count, decrypts PT_LOAD via mmap. NEXT STEP: port/adapt this.
- Other refs: Cryptogenic/PS5-SELF-Decrypter (payload using kernel R/W);
  ps4dev SELF-SPRX wiki (segment table/flags documented above).

## 4. Key material — `PS5 ROM KEYS - FULL DUMP.txt`
(C:\Users\Owner\Downloads\, 728 lines)

> **REDACTED for public release.** This section documents that a full PS5 ROM
> key dump exists and catalogs the *kinds* of keys it contains, but the actual
> key/IV/MAC/RSA values are Sony cryptographic secrets and are NOT reproduced
> here. Obtain them from your own console/dump. See the offline file for the
> real values.

Top block = "PS5 ROM Keys" master key ladder (~17 lines of hex).
Then labeled keyseeds, each with its crypto call:

- `CRYPT_AES(...)` / `KMB_AES_CBC_MP0/MP4` / `KMB_AES_ECB_MP0/MP4` entries for
  **Key 2–9 Keyseeds** (kernel-module-block keys). KMB IV = all zeros.
- `IV` = 16 zero bytes (for the KMB calls).
- **EAP Kernel SELF Cipher Key** + IV — "decrypt SELF files of EAP usermode
  modules", AES-128-CBC-ish. *(value redacted)*
- **EAP Kernel Cipher Key** + IV. *(values redacted)*
- **PKG Metadata RSA-3072** full private key + P/Q/DP/DQ/QP (for pkg, not SELF).
  *(values redacted)*
- **RNPS** AES-128-CBC MAC + RSA-2048/3072. *(values redacted)*
- **EMC IPL Cipher Key** (AES-128-CBC zero-IV, EMC rev c0). *(redacted)*
- **EAP KBL** AES-128-CBC, HMAC-SHA1, Kernel Decryption, MAC; "All EAP KBL
  Keys" list of 9. *(values redacted)*
- **Communication Processor Keys**: EMC IPL Header, EAP KBL, EAP KBL Kernel
  Decryption, etc. *(values redacted)*
- **Portability EncDec Keys** Index -1 master keys + Blob/IV/Hash. *(redacted)*
- "Encrypted and Plaintext Portability Keys" indices 0xA/0x3C/0x40/0x44/0x48/
  0x4C/0x50/0x58/0x5C/0x54 (several "same as PS4"). *(values redacted)*
- **M.2 Keys**: metadata verify, mounter enc ("always used 1.00→12.20").
  *(values redacted)*

Candidate AES-128 keys tried for SELF segments (all failed simple modes):
the EAP_SELF, EAP_KERN, KMB2/4/5/7, and ROM0 keyseeds (prefixes only, values
redacted). None produced valid plaintext under ECB/CBC/CTR — consistent with
SELF needing the real KDF + per-segment IV derivation, not raw AES.

## 5. kyty-ps5-sysboot decrypted userland (reference / fallback)

Repo: https://github.com/Neoexm/kyty-ps5-sysboot (GPL-2.0, ~1.2k commits).
`firmware/` ~4GB via **Git LFS** — needs `git lfs pull`.

Local clone: `/root/kyty/kyty-ps5-sysboot` (sparse-checked-out
`firmware/decrypted` only).

- `firmware/decrypted/mini-syscore.elf` = **decrypted plaintext ELF64**,
  x86-64, statically linked, no section headers, entry 0x400080,
  size 0xdb4c4 (898,244 B). `.text` is REAL code (`e8 8b c1 02 00`,
  `55 48 89 e5` prologue) — NOT ciphertext. **This is firmware 13.60**, NOT
  14.22 → version/service mismatch vs our kernel.
- `firmware/decrypted/` also has `safemode.elf`, `SceSysAvControl.elf`,
  `system/`, `system_ex/common_ex/`.
- `boot_profile.json`: `"game": "{firmware}/decrypted/mini-syscore.elf"`,
  `"sysroot": "{firmware}/decrypted"`, plus DOZENS of `KYTY_DIAGNOSTIC_*`
  env hooks — kyty's OWN emulator (kyty_emulator.exe) emulates kernel
  services/IPMI/execve/RNPS/SBL-decrypt (SBL+RNPS need a real jailbroken
  console provider on 127.0.0.1). So kyty's userland is emulator-dependent,
  not a drop-in for a bare kernel.
- `firmware/console/` = kernel image, devfs, iccnvs4, registry, auth obs
  captured from a live console. `firmware/storage/` = system-storage mirror.
  `firmware/system_b/` = unpacked 13.60 system_b partition.

## 6. Other user files (C:\Users\Owner\Downloads\)

- `mini-syscore.elf` (443 KB) — standalone, **also SELF** (same `5414f5ee`
  magic, slightly different file_size 0x6c5b0 → different build than
  kernel_raw's 0x6c710). Clean offset-0 test case.
- `PS5UPDATE1.PUP.dec` (902 MB) — decrypted PUP; `pup451_out/` has extracted
  `5_kernel.bin`, `_dev_515_ssd0.system_b`, `_dev_516_ssd0.system_ex_b`,
  bls/xml; `pup451_sys_b/`/`pup451_sys_ex/` = partition .dat trees.
- `KIMUNAKI_PS5_kernel_1422.elf` (47 MB), `KIMUNAKI_hypervisor_14.22.elf` —
  alternate 14.22 kernel/hypervisor images.
- Tools: `ps5-pup-decrypt.elf`, `ps5_key_extractV4.c/.elf` (PUP key extractor,
  kernel R/W based, needs running payload), `elfldr-ps5.elf`,
  `ps5debug-ng.elf`, `ProsperoMgr.elf`, kstuff/etaHEN payloads.
- `A53-1360ـby_witchking.elf` = **low-level dump, NOT a runnable payload**
  (ARM64, sectionless) — separate 13.60 A53 research, do not treat as bootable.

## 7. The double-fault wall (unchanged, kernel-side)

- Crash is in KERNEL trap-return (gs state), BEFORE user code runs — so it is
  NOT directly caused by the SELF encryption. BUT a malformed ELF/SELF load
  could produce a bad trapframe → feeding a correct decrypted ELF *might*
  bypass it (unproven).
- Cascade: `copy_to_user` #PF @0xffffffff8046150a → return-side
  `gs:[0x20]` @0xffffffff8045bf71 → `gs:[0]` @0xffffffff805f70a5 → #DF.
- Trap-frame offsets (confirmed): +0x78 code, +0xe8 RIP, +0xf0 CS, +0xf8 RFLAGS,
  +0x100 RSP, +0x108 SS, +0x110 gs-field. Kernel CS=0x20.
- `KernelGSBase` wrmsr site 0xffffffff8045f615 never fired → faulting return
  uses a different gs-restore path than func2.
- cpu_switch @~0xffffffff80a96c80 sets FS/GS/KernelGSBase all to percpu base
  (r15) — so gs=0 is NOT from the normal setter; likely malformed trapframe.

## 8. ROOT CAUSE FOUND — SELF decryption is SM-mediated, not software

**PS5 SELF decryption is performed by the auth-manager Secure Module (SM),
NOT by kernel software AES.** Evidence (PS5-SELF-Decrypter + etaHEN
libSelfDecryptor — identical approach, both call the console SM):

- Kernel exec path modules present in kernel_raw: `authmgr`, `self_load`,
  `elf_load`, `imgact`, `LoadSelf`, `sbl`, `SblDrv`.
- Decrypt flow (per PS5-SELF-Decrypter source):
  - `self_verify_header` → `_sceSblAuthMgrVerifyHeader` (fn 0x01) → service_id
  - `self_decrypt_segment` → `_sceSblAuthMgrSmLoadSelfSegment` (fn 0x02)
  - `self_decrypt_block` → `_sceSblAuthMgrSmLoadSelfBlock` (fn 0x06):
    `{in_pa, out_pa, digest[0x20], extents, size, segment_index, block_index,
    service_id, is_compressed}` — SM decrypts ciphertext@in_pa → plaintext@out_pa
  - `_sceSblAuthMgrSmFinalize` (fn 0x05)
  - All wrapped in `sceSblServiceRequest` → `sceSblDriverSendMsg`:
    copies request to a mailbox buffer, writes `mailbox_pa`→`mmio+0x10568`,
    `cmd<<8`→`mmio+0x10564`, polls status. `mmio_space = dmap_base + 0xE0500000`.
- **No public offline SELF decryptor exists** — every tool calls the SM.
  The AES key/algorithm live inside the secure processor, not in the ROM-key
  ladder we dumped (those keys feed OTHER crypto: PUP, pkg, KBL, portability).

**=> In QEMU there is no secure processor at the SBL MMIO → every
LOAD_SELF_BLOCK fails → mini-syscore loads garbage → malformed process
context → the gs double-fault is a DOWNSTREAM SYMPTOM, not a gs bug.**

Corroboration: serial log shows `sceSblDriverSendMsg -37` /
`sceSblServiceSpawn -37` during module init (SBL service can't start — no SM),
and `a53io_mp4_dmamap failed:6` (A53/MP4 absent). No explicit decrypt error —
the SM call just never returns valid data.

## 8b. Paths to a running userland (re-ranked)

| Path | Effort | Notes |
|---|---|---|
| A. Emulate authmgr SM in QEMU | High | Faithful. Need SM decrypt algo+keys — reverse SM/A53 firmware or locate the crypto-processor dump |
| B. Plaintext ELF injection | Med | If imgact accepts non-SELF ELF64, inject minimal init → bypasses SM. Check imgact format gate |
| C. Fabricate user ctx (GDB/patch) | Med | Skip exec; build user trapframe + syscall stub → syscall oracle for JB research |
| D. Real 14.22 plaintext | High | Needs 14.22 console or SM reversing |

## 8c. A53 / crypto-processor assets on hand

- `ps5-jb\a53_1360_full*.bin`, `a53_1360.bin` (768KB) — A53 firmware/mem image
- `ps5-jb\a53img.bin`, `a53full.bin` — start `A53RW start fw=0x13600007` (A53RW payload logs)
- `ps5-jb\a53_dwarf\a53_0100.elf` (5.8MB) — A53 ELF, possible symbols
- `ps5_dwarf\mp4_fw\{6.50,7.61}\*_mp4\a53.elf` — A53 firmware ELFs
- `ps5-jb\a53_sram_live_1360.bin` — live A53 SRAM (was listed 800KB)
- `C:\ps5build\a53repo\ps5-a53-1360-research-master`, `a53-code-exec`,
  `a53exec`, `mp4rw`, `a53_dwarf` — A53 exploit/RE work
- `C:\ps5build\PS5-SELF-Decrypter` — full SM protocol source (authmgr.c,
  sbl.c, self.h) — the mailbox command format to emulate
- OPEN Q: does authmgr SM run ON the A53, or a separate secure block?
  SBL MMIO = dmap+0xE0500000. If A53-resident, a53_0100.elf has the code.

## 9. Corrected next steps (post-SM-finding)

- ~~Port etaHEN decrypt_self~~ — DEAD END: it calls the console SM, no
  software crypto exists to port.
- ~~Dump decrypted from guest RAM~~ — DEAD END: SM absent → nothing valid
  is ever decrypted in memory.
- REAL next steps:
  1. Determine WHERE authmgr SM runs (A53? dedicated secure block?).
     Locate its firmware dump; reverse the SELF-decrypt routine → extract
     algorithm + keys.
  2. Emulate the SM in QEMU: device on the SBL mailbox MMIO
     (`dmap+0xE0500000`, regs +0x10564 cmd / +0x10568 mailbox_pa) that
     answers cmd=6 authmgr fns (0x01/0x02/0x05/0x06) and writes plaintext
     to out_pa. Needs guest-phys DMA read/write.
  3. OR bypass: check if imgact accepts plain ELF64 → inject minimal init.
  4. OR fabricate user ctx via GDB for a syscall oracle (JB research).

## 9b. Upstream repo issues/forks (Redomic/PS5-1422-REHOST)

Checked 2026-11-23. Repo: 37★, 8 forks, ~20 open issues.

- **All 8 forks are byte-identical to upstream** (same HEAD commit
  `hvmodel.md: boot-confirmed`, same pushed_at, same size) — zero divergent
  work. Nobody has implemented userland/SM/decryption.
- Issues are infra/methodology epics; NONE solve SELF decryption or the gs
  fault directly. Relevant ones:
  - **#15 "Custom root image + static test binary for the syscall surface"**
    (OPEN) — THE sanctioned bypass. Acceptance: custom image supplied
    without modifying kernel image; test binary execs + issues syscalls;
    one OOB syscall arg exercised. => supply own rootfs + plaintext init,
    skip md0/SELF entirely → syscall oracle for JB research.
  - **#5 "Missing device models: ship PSP-mailbox and vmmcall sources"** —
    PSP-mailbox may be the secure-processor mailbox; scoped to device-config,
    not SELF decrypt.
  - **#16 "Scope SMU/MP1 and IOMMU models"** — SMU/MP1 currently fail-soft.
  - **#14 "ICC interrupt-block device model"** — no device interrupts yet.

## 9c. Prior-session context that already pointed here

`docs/synthetic-register.md` S-59: SBL mutex/cv INJECT (`SBL-INJECT`,
hbreak 0xffffffff809c0610) cleared the turnstile wedge → boot crossed into
mountroot+userland ("Phase-2 gate cleared"). BUT "SBL service remains
fundamentally absent → SELF/SBL auth fail-softs -37/-46, so the
`/mini-syscore.elf` SELF-auth path #PFs (userland strlen-SMAP wall, L-430)."
=> SM/SBL absence was already traced; the gs #DF is that SELF-auth failure.

NOTE contradiction to resolve: GS0_TRAP_RETURN_NOTES.md line ~86 claims
"/mini-syscore.elf is plaintext ELF64 (NOT SELF) → SELF-decrypt ruled out" —
that is WRONG for the embedded copy: the ELF *header* is plaintext but the
PT_LOAD *segments* are high-entropy ciphertext (SELF). The SELF header at
0x1c45168 + encrypted segments prove SELF format. (Plaintext-ELF claim may
refer to a different/older observation — flag for re-check.)

## 9d. BREAKTHROUGH — imgact accepts plain ELF; V4 addresses were wrong

Disassembled kernel (VA->foff = VA - 0xffffffff80200000; whole file = kernel
image @ PA 0x200000, KVA=0xffffffff80000000+PA):

- **Real start_init exec loop @ 0xffffffff8074xxxx** (NOT 0x8054xxxx):
  - `lea rsi -> "/mini-syscore.elf"` @ 0x8074097b (edx=0x11=len 17)
  - printf `"start_init: trying %.*s"` lea rdi @ 0x80740a3f, call @ 0x80740a4e
  - argv/envp built on stack @ 0x80740a53-0x80740afd (str copies — ESSENTIAL)
  - logging call 0x80e27870 @ 0x80740b2f ("start_init", line 0x52d)
  - three int-arg calls 0x80ae25d0/0x80a2b3f0/0x8086bfa0 (edi=0xbf,0xbf,0x23)
    + 0x809feb40 — likely cap/sandbox checks, NOT file I/O
  - **execve call @ 0x80740b63 -> 0xffffffff8046dc60**; ret check @ 0x80740b68
- **V4 (patch_inject_v4.py) used 0x80540xxx — off by 0x200000** (=KERN_PHYS,
  PA/VA confusion). Its breakpoints NEVER fired -> "CPU never reaches
  kern_execve" was a WRONG conclusion from a bad breakpoint. The crash is
  almost certainly INSIDE execve's SELF processing (getblk/SM), reached fine.
- V4's 264-byte NOP (0x80540a53-0x80540b5b) would map to 0x80740a53-0x80740b5b
  = argv/envp build + execve arg setup -> NOPing it BREAKS execve. V4's
  approach was doubly wrong: bad addresses AND destructive NOP.

### Format dispatch @ 0xffffffff8049ac16 (imgact sniff)
Iterates activators (`call r13`), then memcmps file magic[0:4]:
- ELF 0x464c457f -> **type=1** @0x8049acfb (ELF header validate, phnum-ish
  [rax+0x38]<=0x48, loader setup) — **PLAIN ELF PATH, NO SM**
- SELF 0xeef51454 / 0x1d3d154f -> **type=2** @0x8049acab (SELF hdr
  size+meta<=0x1000) — SM-decrypt route
- none -> type=0, err -37 (ENOTSUP)

**=> CONFIRMED: overwrite /mini-syscore.elf's SELF with a plaintext ELF64 ->
imgact takes type-1 ELF path -> NO SM decryption -> userland can run.**

### Correct injection recipe (replaces V4)
1. At runtime find md0 exFAT in DMAP (EXFAT   sig) — kernel reconstructs it
   plaintext in guest RAM even though kernel_raw stores it encoded.
2. Locate /mini-syscore.elf's SELF (magic 54 14 f5 ee) in the fs.
3. Overwrite with plaintext ELF64 (custom test ELF ~200B fits the ~444KB
   slot; kyty mini-syscore ~898KB does NOT fit in-place -> needs fs grow or
   custom ELF first).
4. NO NOPs. Let execve->imgact->type1-ELF run. Break at user entry to confirm.
5. For kyty's 13.60 mini-syscore: version drift caveat; test custom ELF first.

## 10. Key file paths

- kernel_raw: `/root/ps5-1422/kernel_raw_1422.bin` (==
  `C:\Users\Owner\Desktop\Sony\ps5-1422\kernel_raw_1422.bin`)
- harness: `harness/boot/session157r6_gs.sh`; logs `harness/gdbstep1422s157r6.log`,
  `harness/serial1422s157r6.log`, `/tmp/opencode/qemu1422s157r6-int.log`
- QEMU FIFO/GDB dir: `/tmp/ps5park.wpEQaR` (gdb.in/out, qmp.in/out, gdb_bridge.py)
- trampoline: `wp3_boot/trampoline1422_16g_q35s144r6.elf` (+ .asm/.inc sources)
- kyty clone: `/root/kyty/kyty-ps5-sysboot` (decrypted userland 13.60)
- key dump: `C:\Users\Owner\Downloads\PS5 ROM KEYS - FULL DUMP.txt`
- patch scripts: `patch_gs.py`, `patch_gs2.py`, `patch_gs3.py`

## 11. V5 injection — PLAIN-ELF EXEC CONFIRMED, new wall = kernel-stack #PF (2026-11-23)

### What works now (measured)
- `patch_inject_v5.py` -> `harness/boot/session_inject_v5.sh`. Arms hbreaks at
  SIP=0xffffffff80740a4e (start_init printf), UEP=0x400078 (test-ELF entry),
  REP=0xffffffff80740b68 (execve ret) after GS setup.
- **QEMU `monitor pmemsave` works via gdbstub** (`gdb.execute('monitor pmemsave
  0xADDR 0xSIZE "FILE"')` — filename MUST be quoted). Dumps guest PHYSICAL RAM
  fast (QEMU-internal, NOT the slow gdbstub). All populated RAM is PA 0-512MiB;
  everything above is zeros (only ~512MiB actually used despite -m 16G).
- **The embedded userland image is NOT a plaintext exFAT in RAM.** No
  `EXFAT   ` sig, no uppercase `MINI-SYSCORE` dir entries -> md0 presents an
  exFAT synthesized from an ENCODED container and decodes on read. The decoded
  fs image is never materialized contiguously.
- BUT the SELF payloads ARE plaintext in RAM: 7 real SELF headers
  (magic `54 14 f5 ee`, fsz@0x10, nseg@0x18) found at PA 0x1d34168..0x233e168
  (+1 coincidental hit @0x49ac46 in code). These are the embedded-image blobs
  md0 serves as file content.

### The write that unblocked it
- DMAP VA `0xffffff80000000+PA` FAILS (`Cannot access memory`) — the low-KVA
  DMAP region is torn down by the kernel's densify/pmap.
- **kernel_raw is loaded at PA 0x200000 -> VA 0xffffffff80200000**, so the
  embedded image lives at **VA = PA + 0xffffffff80000000** (e.g. SELF@PA
  0x1e45168 -> VA 0xffffffff81e45168). `inf.write_memory` there WORKS.
- mini-syscore = the SELF with fsz=0x6c710=444176 @PA 0x1e45168.

### RESULT: PLAIN-ELF EXEC REACHED PROCESS CREATION
- All 7 SELFs overwritten with a 160-byte plaintext ELF64 (entry 0x400078,
  sets RBX=0xCAFEBABE/RBP=0x55AA55AA, syscall 0xDEADBEEF, ESI marker, pause).
- `start_init: trying /mini-syscore.elf` -> execve -> **imgact took type-1 ELF
  path (SELF auth wall GONE)** -> ELF load proceeded -> process creation.

### NEW WALL (measured, NOT yet solved)
- `Fatal double fault` at rip=0xffffffff8045c167 during execve->user transition.
- int-log: `v=0e` (#PF) err=0x2 supervisor-write-not-present, CR2=0xffffff8094dfbfa8
  = kernel-stack/IST page (same page as RSP 0xffffff8094dfbf30), CPL=0, CR3=0x94e9000.
- Faulting insn is a TRAP-HANDLER prologue `sub rsp,0xe0; mov [rsp+0x78],0xc`
  @0x8045c160 — the stack page 0xffffff8094dfbxxx is NOT present in CR3, so the
  #PF frame write faults -> #DF. Root cause = a kernel-stack/IST VA range the
  rehost page tables don't back (grafting gap), NOT an ELF-content problem.
- Likely the new process's kernel stack or an IST stack first touched during
  execve->activate. Needs page-table coverage for 0xffffff8094dfxxxx, or the
  stack allocation/mapping path the rehost doesn't emulate.

### Next options
1. Map/back the 0xffffff8094dfxxxx stack region in the harness page tables
   (find which PML4/PDPT/PD slot, graft the PA) — the stack PA exists, the PTE
   is just missing in CR3 0x94e9000.
2. OR identify whether it's an IST stack vs per-process kernel stack and ensure
   the rehost allocates/maps it.
3. Once user entry @0x400078 is hit: swap the 160B test ELF for a syscall-oracle
   ELF, or write stored.bin (real decrypted mini-syscore ELF64, 444176B, entry
   0x400080, valid readelf) into the mini-syscore SELF slot for real userland.
