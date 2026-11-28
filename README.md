<div align="center">

# PS5-1422-REHOST-PLUS

**The genuine PS5 14.22 kernel, booted under QEMU on PC — pushed past the
upstream double-fault wall into CPL3 userspace, now executing real decrypted
Orbis code, and on toward the A53/MP4 coprocessor bridge.**

![kernel](https://img.shields.io/badge/kernel-14.22%20r230580-informational)
![hypervisor](https://img.shields.io/badge/Sony%20hypervisor-none-success)
![qemu](https://img.shields.io/badge/QEMU-8.2.2-blue)
![userspace](https://img.shields.io/badge/userspace-CPL3%20synthetic-green)
![license](https://img.shields.io/badge/license-MIT-lightgrey)

<br/>

<img src="docs/assets/architecture.png" width="860"
     alt="A genuine PlayStation 5 14.22 kernel booted under QEMU on an ordinary PC. Upstream reached 'start_init: trying /mini-syscore.elf' then died on a double fault. This fork root-causes that fault and gets synthetic CPL3 userspace executing, then maps the path to the A53/MP4 coprocessor and SELF decryption.">

</div>

---

> **Fork of [`Redomic/PS5-1422-REHOST`](https://github.com/Redomic/PS5-1422-REHOST).**
> Upstream proved the genuine kernel *boots* to the init-exec wall. This fork
> continues it **past that wall into userspace execution** and opens the
> coprocessor / SELF-decrypt frontier. Upstream's write-up is preserved in the
> docs; **[`FINDINGS.md`](FINDINGS.md)** is the map of what this fork adds.

## What this fork achieves that upstream didn't

Upstream's boot ends at `start_init: trying /mini-syscore.elf` →
`Fatal double fault` → `panic`. This fork gets past it:

- **Root-caused the double fault** — `GS_BASE=0` → recursive #PF → IST stack
  exhaustion → #DF. Fixed via `GS_BASE`/`KERNEL_GS_BASE` = percpu base.
- **Working CPL3 userspace** — ACTDSP, a synthetic GDB-side ELF loader, maps a
  plain ELF64 into the new process and `iretq`s to ring 3. Dynamic per-`execve`
  loading (`rootfs/<name>`), chain depth 16.
- **Mapped the PS5 syscall ABI** (FreeBSD-amd64 `syscallnames[]`) and verified
  `open`/`read`/`write`/`getpid`/`execve` on real files; fixed the `read()`
  `__mtx_unlock_flags` `td_locks` panic; IOPL console → serial.
- **Real decrypted Orbis code at CPL3** — feed kyty's *decrypted*
  `mini-syscore` (plaintext ELF64) through ACTDSP: solved the Orbis entry
  contract (`rdi` = args-block ptr), reached ring 3, and made a genuine
  syscall (`#202 __sysctl`). Now blocked on TLS/`%fs` + init abort.
  (`REAL_ORBIS_USERLAND.md`, `evidence/logs/session_orbis_kyty-*`)
- **Proved the embedded init is SELF-encrypted** — the kernel's embedded
  `mini-syscore` is a SELF: ELF header plaintext but `.text`/`.rodata`/`.data`
  segments encrypted (entropy 7.73). ACTDSP reaches CPL3 but executes
  ciphertext → `#PF`. Real Orbis needs decrypted binaries or the SM.
- **Diagnosed the SELF wall** — native Orbis exec is gated by the secure
  processor's auth-manager SM (fused keys); no offline decryptor exists.
- **Opened the A53/MP4 ("Belize") bridge** — PCI topology, BAR2/mailbox, QEMU
  device models, `a53_bridge.py`, Unicorn A53 firmware bring-up.
- **Located a real 13.60 NAND dump** — confirmed its OS binaries are
  SELF-encrypted, mapping the plaintext-binary path to Orbis boot.

## Seeing it work

**The headline:** kyty's *decrypted* Orbis `mini-syscore` — genuine Sony
userland — runs at CPL3 on the genuine kernel and issues a real syscall
([`evidence/logs/session_orbis_kyty-gdbstep.log`](evidence/logs/session_orbis_kyty-gdbstep.log):
`size=0xdb4c4` → `rdi=0x7fece0` → `USER MODE REACHED` → `SYSCALL[0] #=202`).
See [`REAL_ORBIS_USERLAND.md`](REAL_ORBIS_USERLAND.md) for the entry contract
and the TLS wall ahead.

Custom userspace also runs at CPL3 and talks to the kernel through real
syscalls.
`custom/console.S` + `custom/init.S` are the proof — a few hundred
lines of asm that `open`/`read`/`write`/`getpid`/`execve`-chain and print to
serial via an IOPL `outb(0x408)` console. The committed run is in
[`evidence/logs/session_inject_v5-serial.log`](evidence/logs/session_inject_v5-serial.log)
(`PS5 DISTRO INIT` → `PID=` → `FILE-READ`) with the full ACTDSP sequence in
[`session_inject_v5-gdbstep.log`](evidence/logs/session_inject_v5-gdbstep.log).
See [`V7_EXEC_AUTH_BYPASS.md`](V7_EXEC_AUTH_BYPASS.md) for the full chain.

## What's genuine vs. synthetic — read this first

- **Genuine:** the 14.22 kernel is the real signed retail build executing its
  own code; syscall/file/device behavior below the boundary is real — and the
  *binary* can now be real decrypted Orbis (kyty `mini-syscore` runs at CPL3).
- **Synthetic:** the *loader* is ours (ACTDSP + IOPL console), not Sony's
  SELF loader — it exists because genuine SELF exec needs the secure
  processor. The Orbis process *environment* (TLS, `sce*` coverage, `/dev`,
  services) is still being built. Kernel substitutions are registered as
  `S-xx`/`FS-xx` in
  [`docs/synthetic-register.md`](docs/synthetic-register.md).

Every substitution is written down with its address and how to undo it. The
accounting is as much the point as the boot.

## Where to start

| If you want to… | Read |
|---|---|
| see the whole picture + file map | [`FINDINGS.md`](FINDINGS.md) |
| understand the userspace-exec breakthrough | [`V7_EXEC_AUTH_BYPASS.md`](V7_EXEC_AUTH_BYPASS.md) |
| understand the SELF / secure-processor wall | [`SELF_DECRYPT_NOTES.md`](SELF_DECRYPT_NOTES.md) |
| follow the A53/MP4 coprocessor bridge | [`A53_QEMU_NOTES.md`](A53_QEMU_NOTES.md) |
| see the double-fault root cause + fix | [`GS0_TRAP_RETURN_NOTES.md`](GS0_TRAP_RETURN_NOTES.md), [`V6_GS_FIX_NOTES.md`](V6_GS_FIX_NOTES.md) |
| understand the base rehost + method | [`METHODOLOGY.md`](METHODOLOGY.md), [`docs/`](docs/) |
| audit every substitution (incl. the fork's `FS-xx`) | [`docs/synthetic-register.md`](docs/synthetic-register.md) |
| reproduce the userspace-exec boot | [`docs/reproducing.md`](docs/reproducing.md) §5 |
| run it against your own kernel | [`docs/reproducing.md`](docs/reproducing.md) |

## Repository layout

```
PS5-1422-REHOST-PLUS/
├── FINDINGS.md                  ★ start here — milestone map + file guide
├── README.md                    this file
├── METHODOLOGY.md               the approach and toolchain (upstream)
├── V7_EXEC_AUTH_BYPASS.md       exec→CPL3 userspace breakthrough
├── SELF_DECRYPT_NOTES.md        SELF format + SM-mediated decrypt wall
├── A53_QEMU_NOTES.md            kernel RE log + A53/MP4 bridge
├── GS0_TRAP_RETURN_NOTES.md     GS/CR3 double-fault root cause
├── V6_GS_FIX_NOTES.md           GS fix details
├── EMBEDDED_ELF_EXTRACTION.md   embedded md0 userland layout
├── custom/                      userspace PoC (console.S, init.S, child.S, m.S)
├── patch_inject_v*.py, patch_gs*.py, _*.py   kernel patchers / GDB helpers
├── a53_bridge.py                A53↔QEMU shared-mem/mailbox bridge
├── analysis_20261124_0714/      imgact/execve disasm & tracing tools
├── docs/                        faq, glossary, synthetic-register, reproducing, provenance
├── harness/
│   ├── boot/session_inject_v5.sh   main GDB-orchestrated boot+inject harness
│   ├── qemu-device-models/         QEMU device models (ps5_belize.c, aeolia_hpet.c, hvmodel)
│   ├── trampoline/                 boot trampoline + PCIST patch tables
│   └── analysis-index/             static-analysis tooling
└── evidence/logs/               boot serial + GDB step logs (incl. session_inject_v5 userspace run)
```

## What you won't find here

No firmware. No kernel/hypervisor image, no memory dump, no reconstructed code,
**no keys**, no game content. Sony cryptographic key material referenced during
research is **redacted** — obtain it from your own console/dump. You bring your
own legally-obtained 14.22 kernel; the harness builds around it. Artifact
identities/checksums are in [`docs/provenance.md`](docs/provenance.md).

## Scope and ethics

Security research and interoperability work on firmware obtained for that
purpose. It distributes no copyrighted code or keys and enables no piracy.
Findings that could affect users are disclosed privately to the vendor. Full
statement in [`docs/provenance.md`](docs/provenance.md).

## Credits

- **Upstream:** [`Redomic/PS5-1422-REHOST`](https://github.com/Redomic/PS5-1422-REHOST)
  — the base rehost this fork continues.
- **Firmware:** supplied by **KIMUNAKI** ([@iamWitchKing](https://x.com/iamWitchKing)).
- See [`ACKNOWLEDGEMENTS.md`](ACKNOWLEDGEMENTS.md) and
  [`CITATION.cff`](CITATION.cff).
