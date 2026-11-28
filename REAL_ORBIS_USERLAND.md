# Real Orbis userland executes — kyty decrypted `mini-syscore` at CPL3

**Status: genuine decrypted Orbis code runs on the genuine 14.22 kernel and
makes real syscalls.** Loader is still synthetic (ACTDSP), but the *binary*
is real Sony Orbis userland (decrypted, not ciphertext).

This note corrects an earlier over-claim and records the real result.

---

## 1. Correction — the embedded init is SELF-encrypted

An earlier run fed the kernel's *embedded* `mini-syscore` (`blob2`) through
ACTDSP and appeared to reach CPL3 "alive in user mode." That was **wrong**:

- `blob2` is a SELF — ELF header/program headers plaintext, but the
  `.text`/`.rodata`/`.data` LOAD segments are SELF ciphertext
  (segment entropy **7.73** vs ~5.8 for real code).
- ACTDSP `iretq`'d to `0x400080` and the CPU executed the ciphertext
  literally → `imul ebx,[rdi]` with `rdi=0` → user `#PF` loop at `0x400081`
  (`int` log: `v=0e e=0004 cpl=3 IP=0x400081 CR2=0x0`, repeating).

So the embedded init is SELF-encrypted exactly like external SELF binaries —
the auth-manager SM wall applies to it too. See `SELF_DECRYPT_NOTES.md`.

## 2. The real binary — kyty decrypted `mini-syscore`

`firmware/decrypted/mini-syscore.elf` from `Neoexm/kyty-ps5-sysboot` is a
**plaintext ELF64** (code entropy ~5.8, clean `55 48 89 e5` prologue),
`ET_EXEC`, entry `0x400080`, statically linked, all `PT_LOAD` VAs inside
ACTDSP's `0x400000`–`0x5fffff` window. **Version is 13.60** (kernel is 14.22)
— syscall ABI is FreeBSD-amd64-compatible but service/behavior may drift.

## 3. The Orbis entry contract (solved)

The Orbis CRT entry does **not** read `argc` from `[rsp]` like a normal
`_start`. It expects **`rdi` = pointer to the `[argc][argv][envp][auxv]`
block** — i.e. `rdi == rsp`.

Proof (kyty `0x48d590`, the init fn that receives `rdi`):

```
mov rax,[rdi]              ; rax = argc
movsxd rcx,eax             ; rcx = argc
lea rdx,[rdi+rcx*8+0x10]   ; rdx = rdi + argc*8 + 0x10 = &envp[0]
add rdi,0x8                ; rdi = &argv[0]
mov [rip+..],rdx           ; store envp ptr to global
; loop stores each argv[i] basename ptr to a global array
```

ACTDSP already builds exactly that block at `_blk_va`/`_rsp_init`
(`[argc][argv0][NULL][envpNULL][auxv…]`). Fix: `set $rdi = _rsp_init` (and
`$rsi = 0`) in kernel context before the `iretq` trampoline — GPRs pass
through `iretq` unchanged, so the user entry sees `rdi` = args-block ptr.
Implemented in `session_inject_v5_syscalltrace.sh` (ACTDSP-IRETQ rdi-set).

## 4. Result — real Orbis code + real syscalls

```
ACTDSP-ELF: entry=0x400080 phoff=0x40 phentsize=56 phnum=6 size=0xdb4c4
ACTDSP-IRETQ: set rdi=0x7fece0 (args-block ptr) rsi=0
=== V5: USER MODE REACHED @0x400080 ===
  CPL=3 (3=user mode PROVED)
  SYSCALL[0] #=202 arg0=0x7fec98        ; amd64_syscall entry, rax=202
```

`amd64_syscall` entry = `0xffffffff80472a90` (LSTAR target, found via the
`0xc0000082` wrmsr sites). Syscall **#202 = `__sysctl`** (kernel
`syscallnames[]` @ file `0x258c280`), `arg0` = a stack pointer (sysctl args
struct). This is a genuine Orbis userspace making a genuine syscall on the
genuine kernel.

Evidence: `evidence/logs/session_orbis_kyty-gdbstep.log`,
`session_orbis_kyty-serial.log`.

## 5. Current wall — TLS / `%fs`

After syscall #202, init reaches an **abort** at `0x483a80`:

```
483a80: push rbp
483a81: mov rbp,rsp
483a84: mov DWORD PTR fs:0x28, 0xa002008b   ; TCB stack_guard write
483a90: int 0x45                            ; debug break
483a93: ud2                                 ; abort
```

`fs:0x28` = the `tcbhead_t.stack_guard` slot. **`%fs` base = 0** because
ACTDSP does not initialize TLS → `fs:0x28` = absolute `0x28` → user `#PF`
write (`int` log: `v=0e e=0006 cpl=3 IP=0x483a84 CR2=0x28`, repeating).

Two distinct problems:
1. **TLS/`%fs` is not set up** — need a TLS/TCB block + `fs_base`
   (`pcb+0x40` per the GS-restore disasm) populated from the `PT_TLS`
   segment. ACTDSP ignores `PT_TLS` today.
2. **An init check failed** — the abort was *reached* because something
   returned an error (candidate: `__sysctl` arg/return, or an earlier
   init assertion). Fixing TLS lets the abort *complete* but does not
   remove the underlying failure.

## 6. Next steps (ranked)

- **Path B — genuine `imgact` loader (preferred).** `SELF_DECRYPT_NOTES.md`
  §9d: kernel `imgact` has a type-1 plain-ELF path (`0x464c457f` → ELF
  loader, no SM). Inject a plaintext ELF into md0's `/mini-syscore.elf`
  (overwrite the SELF) + `V5_NO_IRETQ=1` → the **real kernel loader** sets
  up TLS/stack/registers/`sysent` natively. More upfront work (exfat
  injection; kyty's 898 KB > the ~444 KB SELF slot → needs a smaller
  binary or fs room) but far more capable — it is the actual Orbis
  mechanism, not a synthetic approximation.
- **Path A — ACTDSP TLS.** Allocate a TCB/TLS page, copy `PT_TLS`, set
  `pcb->fs_base` (`+0x40`) before `iretq`. Incremental; then iterate on
  `sce*` syscalls → `/dev` → services — a long wall-by-wall climb.
- **Version note.** kyty is 13.60 vs kernel 14.22 — even with TLS fixed,
  expect syscall-number/service drift; treat early progress as
  proof-of-execution, not a bootable system.
