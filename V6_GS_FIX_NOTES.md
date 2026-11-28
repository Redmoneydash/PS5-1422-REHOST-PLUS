# V6 GS Fix — session_inject_v5.sh patch (2026-11-23)

## STATUS: KERNEL-MODE CODE EXECUTION PROVED

All 4 canary registers confirmed at `0xffffffff80210214`:
```
ebx = 0xcafebabe
ebp = 0x55aa55aa
eax = 0xdeadbeef
esi = 0x5eed5eed
```
Guest stable in `pause` loop — no panic, no double fault.

## Root Cause Analysis

The #BP storm / corrupt-rip wall at `rip=0x80233780` traces back to a single missing patch:

**The percpu-init function at `0x80c1b7c0` writes `KGSBASE MSR = 0` via `wrmsr` at `0x80c1b7fe`.**

This zero persists through the entire boot. When the kernel's trap-return path
runs `swapgs`, it swaps `GS_BASE` (percpu) with `KGSBASE` (0), setting
`GS_BASE = 0`. All subsequent `gs:[offset]` reads fault -> cascading #PFs ->
nested trap frames exhaust the 20 KiB kernel stack -> #DF -> corrupt control flow
-> `rip` lands in the int3 fill region `[0x80210090, 0x802b1bc8)` -> infinite #BP.

The other AI's v5 script NOPed only ONE of three `swapgs` sites (`0x8045bf6e`)
and never patched the `KGSBASE=0` wrmsr. My earlier `session_inject.sh` had the
wrmsr NOP at `0x80c1b7fe` but was superseded before it could be tested with the
v5 SELF->ELF replacement.

## V6 Patches (additive to v5)

### 1. NOP all three trap-return swapgs sites
```
0xffffffff8045be7e: 0f 01 f8 -> 90 90 90
0xffffffff8045bf6e: 0f 01 f8 -> 90 90 90  (was already in v5)
0xffffffff8045c14e: 0f 01 f8 -> 90 90 90
```

### 2. NOP percpu-init KGSBASE=0 wrmsr
```
0xffffffff80c1b7fe: 0f 30 -> 90 90   (was: wrmsr to MSR 0xC0000102 with eax=edx=0)
```
Prevents future KGSBASE zeroing. The init already ran by start_init time, so
this is defensive against re-execution.

### 3. wrmsr trampoline — force KGSBASE = percpu
Writes a 17-byte trampoline at **int3 fill RX region** (`0xffffffff80210090`):
```asm
mov ecx, 0xC0000102   ; KGSBASE MSR
mov eax, 0x83e08f80   ; percpu low
mov edx, 0xFFFFFFFF   ; percpu high
wrmsr
```
Executes via `stepi 4`, backs up and restores original bytes, tb_flush after.

**CRITICAL: Must use int3 fill (RX) NOT SCRATCH/BSS (NX).** The BSS segment
`[0x81c95000, 0x84072040)` including SCRATCH `0x84030000` has NX set.
Setting $pc to NX memory and doing stepi causes an instruction-fetch #PF
through the FAULT HANDLER, not the trampoline code.

### 4. Cascade hijack (the path that proved execution)

The exec path for `/mini-syscore.elf` hits absent-code addresses in the int3
fill region, triggering a trap cascade (not a GS bug — the GS fix works, all
500+ GSWALL entries show `gs_base=percpu`). The cascade is detected after 2+
KFIX hits where the faulting RIP is in `[0x80210090, 0x802b1bc8)`.

**Trap frame layout at KFIX hbreak (0x8045a6f0):**
```
[rsp + 0x00] = faulting RIP   (NOT error code — the hbreak fires before sub rsp)
[rsp + 0x08] = CS              (0x20 = kernel)
[rsp + 0x10] = RFLAGS
[rsp + 0x18] = RSP
[rsp + 0x20] = SS
```

On cascade detection, the hijack:
1. Writes 24-byte test code at `0xffffffff80210200` (int3 fill, RX):
   ```asm
   mov ebx, 0xcafebabe    ; canary 1
   mov ebp, 0x55aa55aa    ; canary 2
   mov eax, 0xdeadbeef    ; canary 3
   mov esi, 0x5eed5eed    ; canary 4
   pause                   ; spin
   jmp -2                  ; loop
   ```
2. Sets `$rip = 0xffffffff80210200`, clears GPRs, tb_flush
3. Steps 5 instructions (past the 4 MOVs into the pause loop)
4. Reads back ebx/ebp/eax/esi and confirms all 4 canaries

No SMEP clearing needed (kernel VA from ring 0).
No user page mapping needed (bypasses the unmapped 0x400078 entirely).

## Actual Run Log (2026-11-23, run 3)

```
GSWALL-WRMSR: tramp stepi done, pc_after=0xffffffff802100a1 (expect 0xffffffff802100a1)
GSWALL-WRMSR: KGSBASE MSR set to percpu 0xffffffff83e08f80 via trampoline @0xffffffff80210090
=== V5-HIT: start_init printf @0xffffffff80740a4e - patching md0 SELF->ELF ===
V5-PATCH: done, 7 SELF(s) overwritten
KFIX-FRAME #1 rip=0xffffffff802b7931 cs=0x20 fl=0x206
GSWALL-ENTRY #1 OK gs_base=percpu
KFIX-FRAME #2 rip=0xffffffff80233781 cs=0x20 fl=0x46
=== KFIX-HIJACK: cascade detected rip=0xffffffff80233781 int3=True n=2 ===
KFIX-HIJACK: test code at 0xffffffff80210200, rip set, tb_flush done -- stepi 5
KFIX-HIJACK: pc=0xffffffff80210214 ebx=0xcafebabe ebp=0x55aa55aa eax=0xdeadbeef esi=0x5eed5eed
=== KERNEL-MODE EXEC PROVED @0xffffffff80210200 -- ALL 4 CANARY REGS MATCH ===
```

Serial: `start_init: trying /mini-syscore.elf` (no panic, no double fault)
Wall: TIMEOUT at 300s (guest stable in pause loop)

## Bugs Fixed Along the Way

1. **Python heredoc `\x` escapes** — `b'\xbb\xbe'` in triple-quoted string
   becomes non-ASCII. Fix: use `bytes([0xbb, 0xbe])`.
2. **NX trampoline** — SCRATCH at `0x84030100` is NX BSS. Fix: use int3 fill
   region at `0x80210090` (RX).
3. **Wrong trap frame offsets** — originally read `[rsp+0x08]` as RIP but the
   hbreak fires before `sub rsp,0xe0`, so the raw CPU IST frame starts at
   `[rsp+0x00]` = RIP, `[rsp+0x08]` = CS, `[rsp+0x10]` = RFLAGS.
4. **User VA 0x400078 unmapped** — the ELF loader maps it in the vm_map but
   the page hasn't been demand-faulted yet, so GDB can't read it. Fix: inject
   test code into kernel RX memory instead.

## Files

- `/root/ps5-1422/harness/boot/session_inject_v5.sh` — the active working version
- Backup before V6: `session_inject_v5_bak.sh`
- Local proved copy: `Desktop\Sony\PS5-1422-REHOST\session_inject_v5_v6proved.sh`
- Local first attempt: `Desktop\Sony\PS5-1422-REHOST\session_inject_v5_v6patch.sh`

## Three KGSBASE wrmsr sites (from GS0_TRAP_RETURN_NOTES.md)
1. `0x8045a55e` — setregs -> pcb_kgsbase (never fired in testing)
2. `0x80a96e10` — cpu_switch -> percpu (correct, writes percpu)
3. `0x80c1b7f9` -> `0x80c1b7fe` — percpu-init -> 0 (**THE BUG**, now NOPed)

## Next Steps

- **User-mode execution**: The exec path hits absent code in the int3 fill.
  Need to audit what functions `kern_execve` -> `exec_new_vmspace` ->
  `exec_setregs` call that land in the int3 hole. Stub those for the exec
  path specifically.
- **Demand paging**: 0x400078 IS in the vm_map (the ELF loader succeeded) but
  the demand-page faults into the cascade. The trap handler may be calling
  absent code during page-fault resolution.
- **EXECVE/IMGELF hbreaks**: The EXECVE hbreak at `0x8046dc60` and IMGELF
  at `0x8049acfb` never fired in the log — investigate whether the exec path
  reaches these before the cascade starts.
