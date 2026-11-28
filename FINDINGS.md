# PS5 14.22 Kernel Rehost — Findings Index

**Purpose of this file:** a map for reviewers. It summarizes the milestone
chain, points at the authoritative notes, and flags what is *genuine*
rehosted-hardware behavior vs. *synthetic* emulation scaffolding. Read this
first, then drill into the linked notes.

> **Scope / legality:** This repo contains only original research code, notes,
> and harness scripts. It contains **no Sony firmware, binaries, PUPs, dumps,
> or cryptographic key material** (those are excluded by `.gitignore` and
> redacted in the notes). Sony keys that were referenced are marked
> `*(value redacted)*` — obtain them from your own console/dump.

---

## Delta vs upstream (`Redomic/PS5-1422-REHOST`)

This is a **fork that continues upstream past its documented endpoint.**

**Upstream's wall** — their own `evidence/logs/session157r6-serial.log` ends:

```
start_init: trying /mini-syscore.elf
Fatal double fault
rip = 0xffffffff8045c167
panic: double fault
```

The genuine 14.22 kernel boots under QEMU all the way to the
`execve("/mini-syscore.elf")` call, then dies on a double fault during the
execve→user transition. That is upstream's stopping point.

**What this fork adds on top:**

- **Root-caused the double fault** — `GS_BASE=0` → recursive #PF → IST stack
  exhaustion → #DF. Fixed by setting `GS_BASE`/`KERNEL_GS_BASE` to the
  percpu base. (`GS0_TRAP_RETURN_NOTES.md`, `V6_GS_FIX_NOTES.md`)
- **Replaced the panic with working CPL3 userspace** — ACTDSP, a synthetic
  GDB-side ELF loader that maps a plain ELF64 and `iretq`s to ring 3.
  Dynamic per-`execve` (basename → `rootfs/<name>`), chain depth 16.
  (`V7_EXEC_AUTH_BYPASS.md`)
- **Mapped the PS5 syscall ABI** (FreeBSD-amd64 `syscallnames[]`) and verified
  `open`/`read`/`write`/`getpid`/`execve`; fixed the `read()`
  `__mtx_unlock_flags` `td_locks` underflow panic; IOPL console → serial.
  (`custom/*.S`, `V7_EXEC_AUTH_BYPASS.md`)
- **Diagnosed the SELF wall** — native Orbis exec needs the secure
  processor's SM (fused keys); no offline decryptor exists. (`SELF_DECRYPT_NOTES.md`)
- **Opened the coprocessor path** — A53/MP4 ("Belize") PCI topology, BAR2/
  mailbox, QEMU device models, `a53_bridge.py`. (`A53_QEMU_NOTES.md`)
- **Proved the embedded init is SELF-encrypted** — fed the kernel's embedded
  `mini-syscore` through ACTDSP: it reaches CPL3 but the `.text` is SELF
  ciphertext (entropy 7.73) → immediate `#PF`. Confirms the SELF/SM wall
  applies to the *embedded* init too, not just external binaries.
- **Ran real decrypted Orbis code at CPL3** — fed kyty's *decrypted*
  `mini-syscore` (plaintext ELF64, 13.60): solved the Orbis entry contract
  (`rdi` = args-block ptr), reached CPL3, and made a genuine syscall
  (`#202 __sysctl`). Now blocked on TLS/`%fs` init + an init abort.
  (`REAL_ORBIS_USERLAND.md`, `evidence/logs/session_orbis_kyty-*`)
- **Located a real 13.60 NAND dump** and confirmed its OS binaries are
  SELF-encrypted → the plaintext-binary path to Orbis boot.

In short: **upstream reaches `start_init`→#DF; this fork reaches synthetic
CPL3 userspace, proves the embedded init is SELF-encrypted, runs *real
decrypted* Orbis code at ring 3 (genuine syscalls), and maps the route to
the A53/MP4 bridge.**

---

## 1. What this is

A rehost of the **genuine retail PS5 14.22 (KIMUNAKI) FreeBSD kernel** under
QEMU on PC, pushing it as far toward real Orbis userspace and the
coprocessor/device path as possible **without** fabricating unrelated
hardware. Long-term goal (per project notes): genuine PCI enumeration →
`a53mm`/`a53io`/`mp40` → emulated MP4/A53 firmware → shared-memory rings →
deci5s service protocol.

- Kernel image: `kernel_raw_1422.bin` (not in repo — Sony firmware).
- Boot vehicle: multiboot trampoline ELF + GDB-orchestrated patch/inject
  harness (`harness/boot/session_inject_v5.sh`, `patch_inject_v5.py`).

## 2. Milestone chain (what actually works, in order)

| # | Milestone | Status | Where documented |
|---|-----------|--------|------------------|
| 1 | Kernel boots past early double-fault | DONE | `A53_QEMU_NOTES.md`, `GS0_TRAP_RETURN_NOTES.md` |
| 2 | `GS_BASE`/`KERNEL_GS_BASE` = percpu fix (root-caused #DF) | DONE | `GS0_TRAP_RETURN_NOTES.md`, `V6_GS_FIX_NOTES.md` |
| 3 | INT3/absent-code stubs + HPET/timer + legacy-8259 quiesce | DONE | `A53_QEMU_NOTES.md`, `evidence/logs/*` |
| 4 | Reach `start_init` → `execve("/mini-syscore.elf")` | DONE | `V7_EXEC_AUTH_BYPASS.md` |
| 5 | Native exec hits `sceSblAuthMgrAuthHeader` → `ENOEXEC` | DIAGNOSED | `SELF_DECRYPT_NOTES.md` §8 |
| 6 | **ACTDSP**: synthetic GDB ELF loader → plain ELF64 runs at **CPL3** | DONE | `V7_EXEC_AUTH_BYPASS.md` |
| 7 | Dynamic per-`execve` loader (basename → `rootfs/<name>`), chain depth 16 | DONE | `V7_EXEC_AUTH_BYPASS.md` |
| 8 | PS5 syscall ABI mapped (FreeBSD-amd64 `syscallnames[]`) | DONE | `V7_EXEC_AUTH_BYPASS.md` |
| 9 | Custom asm userspace: `open`/`read`/`write`/`getpid`/`execve` verified | DONE | `custom/*.S`, `V7_EXEC_AUTH_BYPASS.md` |
| 10 | `read()` panic fix (`__mtx_unlock_flags` `td_locks` underflow NOP) | DONE | `V7_EXEC_AUTH_BYPASS.md` |
| 11 | Console output via IOPL=3 `outb(0x408)`→`isa-debugcon`→serial | DONE | `custom/console.S`, `V7_EXEC_AUTH_BYPASS.md` |
| 11b | Embedded `mini-syscore` via ACTDSP → CPL3, but `.text` is SELF ciphertext → `#PF` (proves embedded init is encrypted too) | DIAGNOSED | `evidence/logs/session_orbis_msc-*`, `SELF_DECRYPT_NOTES.md` |
| 11c | **Real decrypted Orbis `mini-syscore` (kyty, 13.60) at CPL3 — genuine code + syscall #202; entry contract (`rdi`=args) solved; blocked on TLS/`%fs` + init abort** | DONE (executes + syscalls; full init needs TLS + runtime env) | `REAL_ORBIS_USERLAND.md`, `evidence/logs/session_orbis_kyty-*` |
| 12 | A53/MP4 PCI bridge: topology, BAR2, mailbox, QEMU device models | IN PROGRESS | `A53_QEMU_NOTES.md` |
| 13 | Boot real Orbis userspace to a working shell/services | BLOCKED→IN PROGRESS (real Orbis code runs; needs TLS + genuine loader or `sce*` coverage) | `REAL_ORBIS_USERLAND.md`, `SELF_DECRYPT_NOTES.md` |

## 3. The two execution paths (do not conflate)

- **Genuine kernel** — the rehosted 14.22 kernel is real Sony code; all
  memory/device/exec behavior below the syscall boundary is genuine.
- **Synthetic userspace (ACTDSP)** — a GDB-side loader that intercepts
  `execve`, maps an ELF64 into the new process, and `iretq`s to CPL3.
  This is **our** mechanism, not Sony's SELF loader. It exists because the
  genuine path is gated by the secure processor (next section). Treat every
  ACTDSP behavior as an emulation decision, not hardware fact.
- **ACTDSP can load any plain ELF64 — including real Orbis** — the *embedded*
  init binaries are SELF (encrypted), but a **decrypted** Orbis ELF (kyty's
  `mini-syscore`) runs genuine code at CPL3 and makes real syscalls once the
  Orbis entry contract (`rdi` = args-block) is supplied. Blocked next on
  TLS/`%fs` and the runtime env. This is the current frontier.

## 4. The SELF / secure-processor wall (the central finding)

Native Orbis binaries are **SELF**-encrypted (`0xEEF51454`). The kernel's
`imgact` sniffs magic: it *recognizes* ELF and tries an ELF path, but **no
imgact cleanly loads a bare ELF** (`_exec_self_imgact` is the only one and it
rejects → `ENOEXEC`) — that gap is exactly why ACTDSP exists. SELF files take
the SM route. SELF decryption is performed by the **auth-manager Secure
Module inside the secure processor**, *not* kernel software AES — the AES
key/algorithm live in that processor (fused). Consequences:

- **No offline SELF decryptor exists** — every tool calls the console SM.
- **Emulating the SEP/PSP cannot yield real decryption** without the fused
  keys (Path B assessed and parked — see notes).
- **Plaintext is the only route**: already-decrypted binaries (kyty set,
  ~4 files @13.60) or **dump decrypted binaries from a live jailbroken
  console** (its SM works). This is the recommended next step (Path A).

`SELF_DECRYPT_NOTES.md` §8–§9 has the full evidence chain and the ranked
options table.

## 5. A53 / MP4 / coprocessor path (the real-device goal)

PS5 PCI topology (from `A53_QEMU_NOTES.md`):

```
0.0 gc0 (AMD GPU)   0.1 az0   0.2 sbl0 (AMD PSP 0x1022:0x13ec)   0.3 mp40 (A53 coprocessor)
```

- **MP4/A53 — the dual-Cortex-A53 service/management coprocessor** (ICC,
  power management, deci5s debug), reached via the **Belize** PCIe complex /
  `mp40` device; kernel drives it through `a53mm`/`a53io`/`mp40` + BAR2
  scratch regs + rings + deci5s mailbox. (`Belize` is the PS5 southbridge/
  PCIe name — *not* "Aeolia", which is the PS4 southbridge and a decoy PCI
  function here; see `A53_QEMU_NOTES.md`.)
- Work in progress: QEMU device models (`harness/qemu-device-models/`),
  PCI enumeration fixes, BAR2/ring/mailbox bring-up, Unicorn A53 firmware
  (`_a53smp.py`, `a53_bridge.py`).
- Note: `sbl0` (the AMD PSP) is the SELF-decrypt secure processor — a
  *separate* element from the A53. Do not conflate them.

## 6. File map (where to look)

| File | Contents |
|------|----------|
| `V7_EXEC_AUTH_BYPASS.md` | exec→CPL3, ACTDSP loader, syscall map, read/console fixes — **start here for userspace** |
| `REAL_ORBIS_USERLAND.md` | real decrypted Orbis code at CPL3 — entry contract, syscall #202, TLS wall — **the current frontier** |
| `SELF_DECRYPT_NOTES.md` | SELF format fully parsed; SM-mediated decrypt; why offline decrypt fails |
| `A53_QEMU_NOTES.md` | kernel RE log, PCI topology, A53/MP4 bridge, PUP extraction, key-material catalog (redacted) |
| `GS0_TRAP_RETURN_NOTES.md` / `V6_GS_FIX_NOTES.md` | the GS/CR3 double-fault root cause + fix |
| `EMBEDDED_ELF_EXTRACTION.md` | how the embedded md0 userland image is laid out |
| `harness/boot/session_inject_v5.sh` | main GDB-orchestrated boot+inject harness (209 KB) |
| `patch_inject_v5.py`, `patch_gs*.py`, `_*.py` | kernel binary patchers / GDB helpers |
| `custom/*.S` | userspace PoC: `console.S` (IOPL→0x408), `init.S`, `child.S`, `m.S` |
| `harness/qemu-device-models/ps5_belize.c` | custom QEMU device model |
| `harness/trampoline/tramp1422_pcist.asm`, `patches_1422_pcist.inc` | boot trampoline + PCIST patch table |
| `analysis_20261124_0714/` | imgact/execve disassembly & tracing tools |
| `a53_bridge.py` | A53↔QEMU shared-memory/mailbox bridge |
| `evidence/logs/*.log` | boot serial + GDB step logs (synthetic-patch manifest inline) |

## 7. Known limitations / honest caveats

- The *loader* is **synthetic** (ACTDSP + IOPL console), not Sony's SELF
  loader — but it can now run *real decrypted* Orbis code (kyty
  `mini-syscore`), which reaches CPL3 and makes genuine syscalls. Genuine
  SELF *exec* is still blocked (next bullet).
- The embedded `mini-syscore` reaches CPL3 via ACTDSP but `#PF`s immediately —
  its `.text` is SELF ciphertext. The **decrypted** kyty binary runs real
  code but stalls on TLS/`%fs` init + an init abort (see
  `REAL_ORBIS_USERLAND.md`).
- Many kernel functions are INT3 holes → synthetic ret-stubs (documented per
  patch in `evidence/logs` SYNTH manifest and `A53_QEMU_NOTES.md`).
- `fork()`/full process model is stubbed; `mmap`/`openat`/`stat`/`getdents`
  are **untested** (per `V7_EXEC_AUTH_BYPASS.md`).
- No real UART/`ttyu0` binding yet (IOPL path suffices for our binaries).
- Orbis boot blocked on SELF decrypt — applies to *external* binaries AND the
  *embedded* init (its segments are SELF ciphertext). Needs plaintext
  (decrypted) binaries or SM keys.

## 8. Suggested reading order for a reviewer

1. `README.md` + `METHODOLOGY.md` (upstream base) for repo conventions.
2. `V7_EXEC_AUTH_BYPASS.md` — the userspace-exec breakthrough.
3. `SELF_DECRYPT_NOTES.md` §8 — why real SELF exec needs the secure processor.
4. `A53_QEMU_NOTES.md` — the device/bridge frontier.
5. `custom/console.S` + `custom/init.S` — the CPL3 proof, in 200 lines of asm.
