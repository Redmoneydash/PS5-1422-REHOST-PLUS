# V7 EXEC / SELF-AUTH BYPASS — session notes (14.22 QEMU rehost)

## GOAL
Get `execve("/mini-syscore.elf")` to succeed so userland init boots.
Payload `mini-syscore-1422-stored.bin` = valid ELF64 ET_EXEC x86-64,
entry 0x400080, 6 phdrs (LOAD x3, GNU_EH, ph3 type=0x61000001 Orbis-specific, TLS).

## HARNESS BUGS FIXED THIS SESSION (were blocking ALL progress)
1. `b'\x90'*6` inside the embedded gdb-python heredoc became a literal
   non-ASCII byte -> `SyntaxError: bytes can only contain ASCII literal` ->
   ENTIRE gdb python block failed to load -> guest ran with NO breakpoints.
   FIX: use `bytes([0x90])*6` (and `bytes([0x31,0xc0,0xc3])` etc).
   RULE: never put non-ASCII inside b'...' in session_inject_v5.sh.
2. `except Exception as _re:` in process_stop shadowed `import re as _re`
   -> KSTACK-FIX `UnboundLocalError: '_re'` -> kernel-stack faults unhandled
   -> repeated faults -> `panic: double fault` (looked like K64A/K64B wall).
   FIX: renamed to `_lbe`. KSTACK-FIX-ERR now 0.
3. Background launches are FLAKY: `wsl -e bash -c '...script...'` with
   timeout:0 sometimes never spawns (no runN.out, no .gdb). RELIABLE method:
   `setsid env VAR=.. bash session_inject_v5.sh > runN.out 2>&1 </dev/null & disown`
   then verify a NEW /tmp/opencode/p14sess_<pid>.gdb appears (~60s) before waiting.
   STALE .gdb trap: `ls -t /tmp/opencode/p14sess_*.gdb|head -1` may be an OLD run;
   always check mtime is AFTER launch and grep for your patch marker.

## KEY FACT: offline kernel_raw file patches DO NOT reach executing kernel
pre-bytes read via inf.read_memory at runtime = ORIGINAL (kernel self-relocates/
decrypts). Only GDB `inf.write_memory` runtime patching works.

## RUNTIME PATCHES (applied in IMGELF handler @0x8049acfb, fires before auth)
File offset -> VA = file + 0xffffffff80200000.
  af4bc0        VA 0xffffffff80cf4bc0  -> mov eax,1;ret   (unsigned-ELF gate)
  je@29ad33     VA 0xffffffff8049ad33  -> 6xNOP            (its consumer branch)
  0x9d1f90       VA 0xffffffff809d1f90  -> xor eax,eax;ret (auth wrapper:
                 calls gate 0x340220[already xor;ret stub] then jmp 0x340540)
  0x340540       VA 0xffffffff80540540  -> xor eax,eax;ret (real AuthHeader/PSP)
  0x340270       VA 0xffffffff80540270  -> xor eax,eax;ret (sceSblAuthMgrFinalize)

## AUTH BYPASS STATUS — imgact auth FULLY bypassed
AUTHRET trace (all return 0 / success):
  f_af4bc0=1, f_3569f0=0, f_29bcb0=0, f_260ce0=0xa93c000, f_9d1f90=0,
  f_29afd0=0, f_29a8e0xlat=0  (was 0x2e=46 before patches)
ELFGATE-RT confirms all 5 writes land (pre=orig, post=patched).
NO MORE error 46, NO detach_authmgr panic.

## CURRENT WALL: execve still returns error 8 (ENOEXEC) -> panic: no init
imgact handler returns cleanly; failure is POST-AUTH in ELF load/exec framework.
Candidates: ELF structural req (Orbis phdr/interp), post-auth load stage
expecting SELF-decrypted data/SelfContext, or another validation gate.
NEXT: find exact ENOEXEC return site. NOTE offset math:
  VA 0xffffffff8046dc60 (sys_execve EXECVE bp) = FILE 0x26dc60  (NOT 0x46dc60!)
  VA 0xffffffff8049a9f0 (imgact)              = FILE 0x29a9f0
  VA 0xffffffff8083bc80 (self_pager_activate) = FILE 0x63bc80
  VA 0xffffffff8049b090 (detach_authmgr)      = FILE 0x29b090

## detach_authmgr @file 0x29b090 calls: 0x340270(Finalize)@0x29b134,
##   0x29afd0@0x29b163 (shared helper, returned 0 naturally - do NOT ret0 it,
##   it's used by imgact too). self_pager_activate calls 0x29a9f0@0x63ccce.

## Useful probes already in script: V5-EXECVE-ENTRY/RET, V5-IMGACT, IMGELF,
##   IMGLOOP/IMGCALL/IMGHDL/IMGRET, AUTHRET (10 sites, unconditional now),
##   ACTRET, FAULTX, LIVEBYTES, ELFGATE-RT.

## UPDATE4 — auth FULLY bypassed; ENOEXEC is inside _exec_self_imgact

_run30 confirmed all 5 patches land; imgact auth returns clean (no 46,
no detach_authmgr panic). execve still returns error 8.

_exec_self_imgact = the ONLY imgact (no separate elf_imgact exists).
  entry file 0x397f50 / VA 0xffffffff80597f50 ; ~3000+ insns (huge SELF loader).
  sets r15d=8 (ENOEXEC) as DEFAULT return @0x3980d3; success must clear it.
  calls: 0x3957a0(early chk), 0x466920(new vmspace), 0x63c940 @0x398066
  (pager/self helper, complex lock+panic path), 0x63d3b0, many more.
  xref string "_exec_self_imgact" sites VA 0xffffffff80598076..0xffffffff805990fc.

0x29a9f0 (self_pager_activate->call) has explicit "ELF path type=1" branch
=> plain ELF IS a recognized format, so ENOEXEC is a specific rejection
inside the loader, not a fundamental format wall. Need to find which branch
sets r15d=8 / returns ENOEXEC for our ELF.

OFFSET MATH (file<->VA): file = VA - 0xffffffff80200000.
  sys_execve bp VA 0xffffffff8046dc60 = file 0x26dc60
  _exec_self_imgact VA 0xffffffff80597f50 = file 0x397f50
  self_pager_activate VA 0xffffffff8083cb00 = file 0x63cb00
Reusable disasm: /tmp/dis.py <fileoff_hex> <end_hex>  (prints VA+insn)

## UPDATE5 — IRETQ syscall test: null_fetch_syscall_args (2026-11-24)

### Mini-init injected via IRETQ trampoline
Bypassed _exec_self_imgact entirely. At ACTDSP, inject 66-byte mini-init:
  write(1, "INIT ALIVE\n", 11) -> getpid() -> int3 (with 0x1337 marker in rbx)
Page tables: PML4[0]->PDPT[0]->PD[2] 2MiB superpage VA 0x400000->PA 0x20000000
IRETQ frame: SS=0x3b RSP=0x5fff00 RFLAGS=0x002(IF=0) CS=0x43 RIP=0x400078

### Result
User mode reached (cs=0x43 CPL=3 confirmed). Syscall instruction FIRED.
Kernel received the syscall BUT panicked:
  panic: null_fetch_syscall_args
Serial also showed:
  start_init: trying /mini-syscore.elf
  ICC error: not available
  panic: null_fetch_syscall_args

### Root cause
The init process sysentvec at PA 0xc9c4d80 has sv_fetch_syscall_args = NULL.
We bypassed kern_execve so the sysentvec was never updated from default.

FIX: find amd64_fetch_syscall_args VA, find sv_fetch_syscall_args offset in
struct sysentvec, patch it at ACTDSP before the IRETQ.

Possibly also need to patch sv_set_syscall_retval and sv_sendsig.

### _exec_self_imgact static analysis
Function at file 0x397f50, VA 0xffffffff80597f50.
  imgp saved in rbx on entry
  Early check at 0x3957a0: recognizes ELF magic, returns 0 for valid ELF
  r15d=8 ENOEXEC sites: 0x3980d3 default, 0x3981e8, 0x39850f, 0x3987b3, 0x398d91, 0x399002
  SUCCESS xor r15d,r15d: 0x39831b, 0x398328, 0x399122
  First epilogue ret at 0x3980fb; second at 0x3991c0
  Call 0x63c940 self_pager at 0x398066: if nonzero -> error -> r15d=8 -> ret
  81 total CALL sites in function

### Heredoc bug fix
  b'INIT ALIVE\n' in triple-quoted py=''' heredoc: backslash-n became real newline
  causing SyntaxError unterminated string literal at line 1142.
  FIX: use hex bytes [0x49,0x4E,...,0x0A]. RULE: NO backslash escapes in py heredoc.


---

## RESOLUTION — real execve autopsy + pivot to dynamic synthetic loader (2026-11-28)

Follow-up to the auth-bypass work above. Built `session_realexec.sh` (inject_v5
copy with ACTDSP synthetic IRETQ DISABLED -> the REAL `call rbx` imgact runs)
and traced the genuine execve path with the imgact/imghdl/authret probes.

### Real execve ENOEXEC — root cause chain
- `0xffffffff8049a9f0` is **`sceSblAuthMgrAuthHeader`** (SCE Secure Boot
  Loader auth orchestrator), NOT exec_elf64. Confirmed by embedded error
  strings (`sceSblAuthMgrAuthHeader:readHeader`, `elf header not found`).
- Caller = `self_pager_activate` @`0x8083bc80`; it calls auth @`0x8083ccce`,
  then `test eax,eax; je 0x8083cd8c` (success) else -> ENOEXEC.
- The imgact that ran (`0x80c124f0` via jmp-stub `0x80470500`) returns -1
  (unclaimed); ACTDSP's "INT3-FILL" label was a range heuristic that
  mislabels jmp-stub imgacts.

### Bypass attempted — did NOT cure ENOEXEC
- Patched `@0x8083ccd9` `je`->`jmp` (force auth-success). FIRST try silently
  failed: **TCG had cached the translated block**. Added `monitor tb_flush`
  after write_memory -> patch confirmed live (`post=e9ae00000090`) — but
  execve STILL returned eax=8, IDENTICAL trace. => ENOEXEC is DOWNSTREAM of
  the auth gate (the actual image-activation / ELF-imgact claim still fails).

### Structural finding
`kernel_raw` has **NO `exec_elf64_imgact`/`exec_elf`** (0 string hits). PS5
exec is SELF/SBL-based, not stock FreeBSD ELF. Plain-ELF support is partial:
sceSblAuthMgrAuthHeader recognizes ELF magic and takes an "ELF path", but no
imgact cleanly claims+loads a bare ELF -> activator loop stays unclaimed ->
ENOEXEC. Fixing natively = reimplementing exec_elf64 inside the SELF/pager
framework (deep RE, deferred).

### PIVOT — ACTDSP became a dynamic per-execve loader (the distro path)
- `iretq_done` one-shot guard replaced by `actdsp_n` counter (cap 16) so
  EVERY execve is serviced.
- Reads execve filename from `imgp+0x68 -> args -> +0x0`; resolves to
  `/root/ps5-1422/rootfs/<basename>`; loads that ELF; iretq.
- PS5 syscall ABI fully extracted from kernel `syscallnames[]` (index=num,
  FreeBSD-amd64): exit=1 read=3 write=4 open=5 execve=59 mmap=477 openat=499.
- PROVEN: custom asm init runs CPL=3; open("/dev/console") OK; execve CHAIN
  init->child->opok all load+run on the genuine kernel.
- Remaining: userland console I/O (isa-debugcon is kernel-only; need a UART
  device for a user tty). See A53_QEMU_NOTES.md "DISTRO PATH" section.

### UPDATE — read() panic FIXED, file I/O green (2026-11-28 cont.)
- `read()` was the sole broken syscall: `panic: __mtx_unlock_flags:
  td_locks -1`. Root-caused via gdb backtrace at the halted panic (port 1234):
  __mtx_unlock_flags @0xffffffff806cfe70 decrements td->td_locks (int16 @
  thread+0x10a); the synthetic exec leaves lockstat counters unbalanced (same
  class as ACTDSP-LOCKCHK). NOPed the `js`->panic @0xffffffff806cff47
  (ACTDSP-TDLOCKS, 2B). Real release already ran; only debug counter panicked.
- VERIFIED: open("/dev/zero")+read->16; open("/mini-syscore.elf")+read->4 ==
  ELF magic 0x464c457f => real file read end-to-end, no panic.
- Syscall status now ALL GREEN: exit read write open execve getpid verified
  CPL=3. mmap/openat/close untested. File+device I/O fully working.
- ONLY remaining userspace blocker: console OUTPUT (no tty framework; kernel
  printf->isa-debugcon is custom/low-level; need uart_pci PCI-ID match or a
  custom QEMU UART device). See A53_QEMU_NOTES.md.

### UPDATE — CONSOLE SOLVED via IOPL=3 (2026-11-28 cont.)
- Last blocker (userland console OUTPUT) FIXED. Kernel has no tty framework;
  kernel printf->isa-debugcon(0x408) is custom low-level; uart_pci/uart_acpi
  need UART HW fn_loop wont devinfo (Sony-vendor-only). Solution: ACTDSP iretq
  RFLAGS gets IOPL=3 (V5 user_iopl3) -> user binaries `outb(0x408)`->serial.
  IOPL persists across syscalls. console.S lib: kprint/kputs/knewline/kexit.
- VERIFIED: banner+getpid-hex+file-read(ELF magic)+kexit(0) all printed+ran.
  "panic: Going nowhere" = expected (PID1 init exited; real init stays resident).
- Userspace now FUNCTIONAL: CPL3 + console + exit/read/write/open/execve/
  getpid + file I/O. Remaining: resident init, fork, write-to-file, mmap/openat.
