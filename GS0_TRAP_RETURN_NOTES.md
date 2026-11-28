# QEMU 14.22 rehost — mini-syscore double-fault analysis (CORRECTED)

## ⚠️ METHOD CORRECTION (important)
An ad-hoc QEMU launch (no harness injects) crashes EARLY at `kernel trap 12` /
pcb=0 — that is a **REPLICATION ARTIFACT**, not the real wall. The validated
baseline `session157r6.sh` applies gdb-driven injects my ad-hoc run lacked:
DENSIFY+P14 page-table graft, MPERF/APERF rdmsr injects, A53 NAPS dma-tag,
SBL-mailbox mutex, bootverbose. Without them the boot dies before device-config.

**The REAL wall** (evidence/logs/session157r6-*.log, 62-patch baseline):
```
Device configuration finished.          <- reached (Phase-2 gate OK)
Trying to mount root from exfatfs:md0
mountroot: unable to unlink symlink
start_init: trying /mini-syscore.elf    <- userland exec
Fatal double fault
rip = 0xffffffff8045c167                <- trap-12 entry stub (mov [rsp+0x78],0xc)
rsp = 0xffffff8094dfbf30                <- WILD stack ptr (0xffffff80... kernel-ish)
rbp = 0xffffff8094dfc200
CR2 = 0xffffff8094dfbf28
panic: double fault
```
Register dump at panic: GS=0028 base=0xffffffff83e08f80 (**VALID percpu**, NOT 0),
CS=0020 kernel, **SS=0000**, RIP=0xffffffff809f5273 (hlt/panic loop).

## What this means
- The crash is at **userland exec / return-to-user**, NOT pre-userland. The
  earlier "GS=0 pre-userland" and "pcb=0 thread" findings were PHANTOMS of the
  broken ad-hoc boot — disregard them.
- The double fault has a **wild user RSP = 0xffffff8094dfbf30** — a kernel-ish
  address where a user stack VA is expected. The exec/load path produced a
  broken initial user context (bad RSP, SS=0).
- Prime suspect: **`/mini-syscore.elf` in md0 is an encrypted SELF**
  (magic 0xEEF51454). SELF decryption needs the secure processor / SBL
  (`sbl_sm_service` is REFUSED → ENOTSUP, patch P43). If the SELF loader
  proceeds on undecryptable data (or a stub returns fake-success), the resulting
  load info is garbage → bad user RSP/segments → iretq double-fault.

## Why the decrypted-ELF bypass is BACK ON THE TABLE
A plain ELF takes the kernel's ELF loader path (magic 0x464c457f → type=1,
no secure processor) and would produce a VALID user context → correct RSP/SS →
no double fault. Kyty's `decrypted/mini-syscore.elf` is a clean ELF64
(entry 0x400080, 6 phdrs, ~898 KB). Caveats: it is 13.60 (kernel is 14.22 —
ABI may differ for early init), and it is LARGER than the ~443 KB encrypted
SELF slot in md0 — in-place replacement needs filesystem surgery or a
redirect of the exec read to a plaintext ELF elsewhere.

## CONFIRMED REAL MECHANISM (session157r6 reproduced + int-log)
Reproduced the real boot parked (`ps5-park-ps5park.q1ycyO.env`). The int log
(`/tmp/opencode/qemu1422s157r6-int.log`) shows the exact cascade:

- ~18 nested `#PF`s at **`0x805f70a5` `CR2=0`** — the `mov rbx, gs:[0]` NULL
  deref in trap-return bookkeeping `0x805f7080`, with **gs_base=0** (swapgs
  imbalance). Each #PF consumes kernel stack.
- First trigger: `#PF` at `0x8045bf71` `CR2=0x20` (NULL+0x20) — trap-return path.
- Stack walks `0xffffff8094dff120 → … → 0xffffff8094dfc040`, then a stack access
  faults (`CR2=0xffffff8094dfbfa8`) → **`#DF` → panic: double fault**.

So the real wall **IS the GS=0 trap-return bookkeeping NULL-deref** — my
ORIGINAL mechanism was correct; only the "pre-userland" conclusion was wrong
(it happens at the mini-syscore user-return). Registers at fault mix user
values (`RDX=0x7efffbfff`) with kernel-stack addrs — a user trapframe being
returned to has a bad segment/context → swapgs imbalance → gs_base=0.

The kernel stack lives at `0xffffff8094dfxxxx` = **PML4[511]/PDPT[2]** — the
range **DENSIFY intentionally skips** ("kernel low-KVA map it tears down").
That range being unmapped is why the #PF cascade can't push frames forever —
but the PRIMARY fault is gs:[0]=NULL, not the stack.

## Root-cause hypothesis (set_mcontext, matches 14.10 research)
Per the 14.10 project's documented finding: `set_mcontext()` copies **SS raw
(unvalidated)** into `tf_ss` and **never reads CS** — a zeroed/garbage ucontext
yields `SS=0`/bad segments → trap return faults. A **garbage context is exactly
what failed SELF decryption produces** (secure processor / SBL refused →
`ENOTSUP`). So `/mini-syscore.elf` being an encrypted SELF is the prime suspect:
undecryptable → broken user context → GS=0 trap return → double fault.

## Fix candidates
1. **Decrypted-ELF bypass** — plain ELF → ELF loader path → valid context.
   BLOCKER: kyty's ELF is ~898 KB > ~443 KB encrypted SELF slot in md0.
2. **Kernel patch** — supply valid CS=0x43/SS=0x3B (or fix gs-base/swapgs)
   in the context/trap-return path, independent of binary. Needs the exact
   bad field confirmed (trapframe SS/CS/gs-base).

## DEFINITIVE ROOT CAUSE (trap-return disasm)
`/mini-syscore.elf` is **plaintext ELF64** (NOT SELF) → SELF-decrypt ruled out.
The fault is a genuine gs-base bug in the trap-return path.

Two return paths call bookkeeping `0x805f7080` (reads `gs:[0]`=curthread,
`[rbx+8]`, `[rbx+0xed]` — needs gs=percpu):
- **Path A `0x8045c7c1`** (user): `swapgs` then reads `gs:[0x7a0]`(kstack),
  `gs:[0x20]`(pcb), `gs:[0]`(curthread) — all percpu fields AFTER swapgs.
- **Path B `0x8045c9d3`** (user): `inc ebx; swapgs` then `call 0x805f7080`.
  User continuation `0x8045f57b` reads `gs:[0x20]`/`gs:[0x7a0]` again.

**PS5 design: user `gs_base` MUST = percpu (`0xffffffff83e08f80`)** — the
percpu stays gs-addressable in user mode. `swapgs` exchanges
GS_BASE(0xc0000101)↔KernelGSBase(0xc0000102); if KernelGSBase=0, after
swapgs `gs=0` → every `gs:[X]` percpu read faults → `CR2=0` NULL deref.

MSR writers found:
- `cpu_switch` `0x80a96dxx`: `GS_BASE=KernelGSBase=r15` (percpu-derived) — OK.
- **`0x80c1b7c0` region: `GS_BASE=percpu` (lea r15=0x83e08f80) but
  `KernelGSBase=0` (`xor eax,eax;xor edx,edx` @0x80c1b7f5 → wrmsr 0xc0000102).**
  Candidate source of user-gs=0 for the exec'd thread.

## Fix direction
Ensure the user thread's **KernelGSBase = percpu** so `swapgs`-to-user keeps
`gs=percpu`. Options:
1. Patch the context-setup that zeroes KernelGSBase (verify `0x80c1b7c0` is the
   user-thread path — it may be a kernel-thread-only setter).
2. Ensure `cpu_switch`/`setregs` writes KernelGSBase=percpu for user threads.
3. Surgical: in path-B user branch, set GS_BASE=percpu before bookkeeping and
   restore appropriately (riskier — must preserve iretq gs semantics).

## NEW FINDINGS (session_inject_v5.sh runs, 2025-11-23)

**Injection confirmed working:** `v5_patch_md0()` dumps PA 0–2 GiB at the
start_init printf bp (`0x80740a4e`), finds SELF magic `0xeef51454`, validates
the SELF header, and overwrites 7 embedded-image SELFs (PA `0x1d34168`–
`0x233e168`, va = PA + `0xffffffff80000000`) with a plaintext ELF64. Readback
verified (`5414f5ee` → ELF). GDB stays attached through the whole exec path.

**1. NO second/decompressed md0 copy exists.** Widened scan to full 2 GiB:
`self-count=8` — identical to the 512 MiB scan (7 valid + 1 coincidental
`0x49ac46`). If md0 decompressed the fs image to a separate plaintext-SELF
buffer, a second cluster of SELF magics would appear. It does not. → the
"md0 decompresses to a separate location" hypothesis is **unsupported**; md0
appears to serve the embedded-image SELFs that are already patched.

**2. imgact format dispatch is NOT reached.** Software breakpoints (not
hbreak — the session already saturates the 4 DR regs) at the imgact
type-assigns `0xffffffff8049acfb` (type=1 ELF) and `0xffffffff8049acab`
(type=2 SELF), plus execve thunk `0xffffffff8046dc60`, were armed but **none
fired** before the double fault. → the file's format is never sniffed; the
fault precedes imgact. Caveat: a dedicated PS5 SELF loader could bypass this
generic imgact, and the execve thunk index is unverified — but the ELF path
(type=1) would still hit `0x8049acfb` for a plaintext ELF.

**3. First #PF re-confirmed at `0x8045bf71` `CR2=0x20`** = `mov rdi,gs:[0x20]`
immediately after `swapgs` at `0x8045bf6e` (user-return detected via
`test [rsp+0xf0],0x3`). gs_base=0 after swapgs → NULL+0x20 deref → then the
~18× `gs:[0]` `0x805f70a5` cascade → stack exhaustion → #DF. Same wall.

**Implication:** the double fault is hit on a kernel→user return BEFORE the
file is format-sniffed. SELF-vs-ELF content may be irrelevant to *this*
fault — the gs/swapgs user-return bug is the wall, and it needs the
KernelGSBase=percpu fix for whichever thread/context is being returned to.
NEXT: identify WHICH user-return faults — break at the `swapgs` site
`0x8045bf6e` and dump the saved trapframe RIP/CS/RSP to see the return target.

## FREEBSD SOURCE MODEL (pulled 2025-11-23) — the exact field

PS5 kernel ≈ FreeBSD r230171 (amd64). Mapped the GS/segment machinery:

**`struct pcb` (sys/amd64/include/pcb.h)** — 8 saved regs then:
```
pcb_fsbase  @0x40  -> MSR_FSBASE  (0xc0000100)
pcb_gsbase  @0x48  -> MSR_GSBASE  (0xc0000101)
pcb_kgsbase @0x50  -> MSR_KGSBASE (0xc0000102)  <-- USER gs after swapgs
pcb_cr0/2/3/4 @0x58-0x70  (matches setregs disasm exactly)
```

**`exec_setregs()` (exec_machdep.c):** sets `pcb->pcb_fsbase=pcb->pcb_tlsbase=0`
and **`pcb->pcb_gsbase=0`** (stock FreeBSD = user gs 0). It does NOT touch
`pcb_kgsbase` here — that's populated by the switch/return path.

**`cpu_switch()` (cpu_switch.S):** on switch-OUT saves `MSR_KGSBASE -> PCB_GSBASE`;
on switch-IN it does **NOT** write the GS MSRs — it only patches the GDT FS/GS
descriptor bases (`PCPU(FS32P/GS32P)`). KGSBASE stays = current thread's user-gs
throughout kernel mode (it's only swapped on trap entry/exit).

**`savectx()`** (suspend path) saves all three: FSBASE/GSBASE/KGSBASE ->
PCB_FSBASE/PCB_GSBASE/PCB_KGSBASE.

**`cpu_setregs`-style full restore** = the function at kernel `0x8045a520`:
writes FS_BASE=[rdi+0x40], GS_BASE=[rdi+0x48], **KGSBASE=[rdi+0x50]=pcb_kgsbase**,
then cr0/2/3/4, IDT/LDT/TR, syscall MSRs — i.e. restores the whole pcb.

**Trap-return (the fault site):** `0x8045bf64 test [rsp+0xf0],0x3` (user CS?)
-> `0x8045bf6e swapgs` -> `0x8045bf71 mov rdi,gs:[0x20]`. It does **NOT** reload
KGSBASE first — it trusts KGSBASE already = user gs. For PS5 user gs MUST =
percpu (`0xffffffff83e08f80`), so KGSBASE must = percpu at every user return.
Since user gs == kernel gs == percpu on PS5, GS_BASE and KGSBASE are *both*
percpu — swapgs is effectively a no-op on the base. A 0 anywhere breaks it.

**=> The bug is `KGSBASE=0` (or `pcb_kgsbase=0`) on the user-returning thread.**
Two candidate sources: (a) `setregs`/`cpu_setregs` loading `pcb_kgsbase=0`,
(b) the thread's user-gs never being set to percpu at creation. NEXT: read
`pcb_kgsbase` ([pcb+0x50]) and the KGSBASE MSR at the `0x8045bf6e` swapgs to
confirm which is 0, then patch the writer to percpu.

## GITHUB FINDINGS (2025-11-23)

- **Redomic/PS5-1422-REHOST = this project** (public). Ceiling = device-config,
  62 patches. No public userland work — we're past the documented floor.
- **R0nov4/ps5-kernel-qemu (13.60)** also stops pre-userland; its user-mode
  attempt hit a *different* wall (kernel #PF `0xffffff809a00effe`, same
  `0xffffff80…` low-KVA range as our kernel stack).
- **anyps5 / PS5-14.10-Research:** `sysarch GET_GSBASE` returns **0** on real
  PS5 userland; `SET_GSBASE` rejects base `>= 0x800000000000`. → **normal user
  GS base = 0, NOT percpu.** The "user gs=percpu" need is therefore specific to
  the mini-syscore/secure-boot trap-return bookkeeping (`gs:[0x20]` post-swapgs),
  not a general userland invariant. Threads inherit creator's GS base.
- **KGSBASE wrmsr sites (only 3 real writers):**
  `0x8045a55e` setregs→`pcb_kgsbase`; `0x80a96e10` cpu_switch→percpu;
  `0x80c1b7f9` percpu-init→0. GSFIX bp at setregs never fired → faulting return
  does NOT reload pcb → KGSBASE = user gs left by trap-entry.

## GSWALL PROBE RESULT (2025-11-23, session_inject_v5 + hbreak @0x8045bf71)

The path `0x8045bf60..0x8045bf97` is a **trap/return-frame builder**, NOT a plain
user-return. It saves GPRs, tests `[rsp+0xf0]&3` (CS RPL), and for "user" does
`swapgs` then `mov rdi,gs:[0x20]` bookkeeping. Three `swapgs`+`gs:[0x20]` sites
exist in the function (`0x8045be7e`, `0x8045bf6e`, `0x8045c14e`).

Captured anomaly (gs_base=0 after swapgs):
```
RIP=0xffffffff8045bf71  CS=0x20(kernel)  gs_base=0x0  k_gs_base=0xffffffff83e08f80(percpu)
tf_rip=0xffffffff802b7931  tf_cs=0x20  tf_ss=0x28  tf_rsp=0xffffff8094dff518  tf_rflags=0x202
```
- `k_gs_base=percpu` is CORRECT; only `GS_BASE` became 0.
- The swapgs ran kernel→user direction (GS_BASE percpu→0, KGSBASE 0→percpu).
- `tf_rip=0xffffffff802b7931` is **int3 fill** → the return context/frame is
  CORRUPT, not a clean user return. gs=0 is likely a SYMPTOM of the bad frame.
- This bp only fired ONCE (anomaly #1) — it is a RARE/special path, not the
  normal syscall-return path (normal returns use a different stub).

### Fix attempts (runtime gdb patch, session_inject_v5.sh)
1. `mov rdi,gs:[0x20]` -> `mov rdi,[rip+percpu+0x20]` (absolute read): fixed the
   FIRST read but the cascade moved to the next `gs:` access (`mov rbx,gs:[0]`
   @0x805f70a5) -> same double fault. WHACK-A-MOLE: gs=0 is systemic.
2. **NOP the `swapgs` @0x8045bf6e (0f 01 f8 -> 90 90 90)**: gs stays percpu,
   GSWALL-ENTRY #1-3 read gs_base=percpu (OK). The gs:[0x20] fault CLEARED.
   Double fault MOVED to `rip=0xffffffff8045a6f7` = `mov [rsp+0x78],3` — a
   STACK WRITE to `0xffffff8094dfbf20`. => gs wall broken; next wall is the
   **kernel-stack VA `0xffffff80…` page-table gap** (CR3 0x94e9000), matching
   the earlier open question.

### Kernel-stack wall (post-GS-fix) — page-table walk, CR3 0x94e9000
Double fault now at `rip=0xffffffff8045a6f7` (`mov [rsp+0x78],3`),
`#PF e=0002 write/not-present/supervisor`, `CR2=0xffffff8094dfbf98`,
`rsp=0xffffff8094dfbf20`. Walk for `0xffffff8094dfbf98`:
```
PML4[511] -> PDPT @0x9134000  (present)
PDPT[2]   -> PD  @0x93f7000   (present)   ; PDPT[2] NOT torn down in this CR3
PD[166]   -> PT  @0x949e000   (present)
PT[507]   @0x949efd8 = 0x0    <- NOT PRESENT  => #PF
```
PT @0x949e000 has only 46/512 present, clustered at idx 206-255
=> mapped pages ~0xffffff8094cce000-0xffffff8094cfffff (~132 KiB).
Faulting page 0xffffff8094dfb000 (PT[507]) sits ~1 MiB ABOVE the mapped
region -> rsp is pointing outside the populated kernel-stack area.
So: page tables exist to PT level, but this kernel-stack 4K page is empty.
Either the per-thread kernel stack isn't fully populated in the execve->user
CR3 kernel-half, or the return rsp/context is itself corrupt (~1MiB high).

## Open questions / next steps
1. Confirm the double fault is at the user-return iretq with the bad context
   (read the trapframe the #DF interrupted — the IST1/DFFRAME dump was zeros,
   need the real trapframe). Instrument the REAL harness boot at the
   exec/set_mcontext/return path.
2. Determine whether SELF decryption is actually invoked and fails, vs a
   generic context bug. Check if `sbl_sm_service`/SELF-decrypt is on the
   mini-syscore load path.
3. If SELF is the cause: solve the size problem (grow md0 slot / patch exec to
   read a plaintext ELF appended to the image / find a smaller decrypted init).

## Rehost patch context (session s157r6, 62 patches — measured floor)
- Remaining synthetics: loader/trampoline plumbing, 2 absent-crypto refuses
  (secure processor — cannot be honestly modelled), 7 reached int3 holes,
  device-refuse guards awaiting QEMU models.
- Boot gates that PASS: BTEXT-HIT, CR3-DOMAIN, Device-configuration-finished.

## KSTACK / #BP-storm cascade — root-cause analysis (session s157r6, 14.22)

The "kernel-stack fault" @0xffffffff8045a6f7 (mov [rsp+0x78],3) is a SYMPTOM,
not the root cause. Full cascade reconstructed from -d int + QMP page-table walks:

1. execve->user does copyout (stac; mov [rdi],al @0x8046150a) to user VA
   0x7efffbfff. That #PF is NORMAL demand-paging (PTE present+writable after
   fault-in) — NOT the killer.
2. rip lands in a 662 KiB pure-int3 RESERVED region kernel_raw 0x80210090-
   0x802b1bc8 (boundaries referenced by a descriptor table @0x80f3fc30/
   0x81c95590 => dead/reserved space, NOT a decrypt target). rip is PINNED at
   0x80233780 for every #BP => a bad rip/function-pointer from trap-frame or
   context corruption (the GS/swapgs problem), NOT an IDT bug (IDT[3]=
   0xffffffff80472a98 is a real handler).
3. Each #BP builds a ~0x270-byte trap frame on the 20 KiB kernel stack
   (0xffffff8094dfb000-0xffffff8094dff000). The infinite #BP loop exhausts it.
4. Stack write #PF -> #DF -> exception REPORT handler 0x805f7080 does
   mov rbx,gs:[0] / inc gs:[0x4c]; gs_base=0 there => #PF CR2=0 cascade on the
   percpu stack 0xffffffff83dfxxxx -> panic.

### KSTACK-FIX (working mechanism, symptom-level)
session_inject_v5.sh arms a sw breakpoint @0xffffffff8045a6f0 (the trap stub
sub rsp,0xe8; frame writes). Handler walks the page tables via the physmap
(VA = PA + 0xffffafe100000000) and, when it finds a present-neighbour gap in
the kernel-stack VA range, writes the missing PTE(s) to contiguous PAs
(newpte = neighbour - 0x1000*k). VERIFIED: mapped PT[507]=0x80000004443e3163
(VA 0xffffff8094dfb000 -> PA 0x4443e3000) and PT[506..] range. It cannot stop
the infinite #BP storm — only delays stack exhaustion.

### Real blocker
Bad rip (0x80233780, reserved int3 region) driven by trap-frame/context
corruption. Likely the same GS/swapgs imbalance the NOP @0x8045bf6e papers
over: KernelGSBase/GS.base context for the execve->user transition is 0/wrong,
so trap frames carry a corrupt rip and/or gs_base. Needs a PROPER gs_base +
frame fix (not the NOP), then re-verify.
