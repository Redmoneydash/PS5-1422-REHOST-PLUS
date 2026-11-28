"""
patch_inject.py — Patch session157r6.sh to inject decrypted 13.60 mini-syscore
into the 14.22 kernel boot.

Two modifications:
  1. GS FIX: NOP the KernelGSBase wrmsr at 0x80c1b7fe so it stays at percpu
     (cpu_switch already sets it correctly; the zeroing at 0x80c1b7f5 is the bug)
  2. SEGMENT INJECT: After all existing injects, arm hbreak at user entry 0x400080.
     When it fires, write the decrypted 13.60 mini-syscore PT_LOAD segments
     to guest user memory, then continue.

Usage:
  python3 patch_inject.py
  # Creates session_inject.sh from session157r6.sh in the same directory
"""

import os, sys

SRC = "/root/ps5-1422/harness/boot/session157r6.sh"
DST = "/root/ps5-1422/harness/boot/session_inject.sh"

s = open(SRC).read()

# ============================================================
# PATCH 1: Add the GS fix + user inject AFTER the existing
# A53 inject completes but BEFORE the STERILE/return True.
#
# We replace the block:
#   log('P114-STERILE: ... detaching ...')
#   # ===== end P114 + A53IO INJECT =====
#   return True
#
# With: GS fix write + user-entry inject loop + then return True
# ============================================================

STERILE_MARKER = "log('P114-STERILE:"
# Find the line
idx = s.find(STERILE_MARKER)
assert idx != -1, "STERILE marker not found"

# Find the return True after it
ret_idx = s.find("return True", idx)
assert ret_idx != -1, "return True after STERILE not found"
ret_end = s.find("\n", ret_idx)

# The indentation is 16 spaces (inside nested if/elif/for)
I = "                "

inject_code = '''log('P114-STERILE: S-31 inject + A53 inject bp + SBL inject bp + bootverbose bp removed; remaining=%d — STAYING ATTACHED for mini-syscore inject' % len(gdb.breakpoints() or ()))
{I}# ========================================================
{I}# GS FIX: NOP the KernelGSBase wrmsr at 0xffffffff80c1b7fe
{I}# (xor eax,eax; xor edx,edx; mov ecx,0xc0000102; wrmsr)
{I}# The wrmsr zeroes KernelGSBase; after swapgs on user-return
{I}# gs=0 -> NULL deref -> double fault. NOP it so cpu_switch's
{I}# percpu value persists through the user return path.
{I}# ========================================================
{I}GS_WRMSR = 0xffffffff80c1b7fe
{I}try:
{I}    gs_before = bytes(inf.read_memory(GS_WRMSR, 2))
{I}    inf.write_memory(GS_WRMSR, bytes([0x90, 0x90]))
{I}    gs_after = bytes(inf.read_memory(GS_WRMSR, 2))
{I}    log('=== GS-FIX: patched wrmsr @0x%x: before=%s after=%s ===' % (GS_WRMSR, gs_before.hex(), gs_after.hex()))
{I}except Exception as e:
{I}    log('GS-FIX-ERR: %r' % e)
{I}
{I}# ========================================================
{I}# MINI-SYSCORE INJECT: arm hbreak at user entry 0x400080.
{I}# With the GS fix, the kernel can return to user mode.
{I}# The hbreak fires before the first user instruction.
{I}# We write the decrypted 13.60 segments over the ciphertext.
{I}# ========================================================
{I}UENTRY = 0x400080
{I}DECRYPTED = '/root/kyty/kyty-ps5-sysboot/firmware/decrypted/mini-syscore.elf'
{I}usern = None
{I}try:
{I}    o = gdb.execute('hbreak *0x%x' % UENTRY, to_string=True)
{I}    import re as _re4
{I}    m = _re4.search(r'[Bb]reakpoint ([0-9]+)', o or '')
{I}    usern = int(m.group(1)) if m else None
{I}except Exception as e:
{I}    log('INJECT-ARM-ERR: %r' % e)
{I}log('=== INJECT-ARMED (HW/hbreak #%s) @user-entry 0x%x — guest free-runs toward devconf+exec ===' % (usern, UENTRY))
{I}
{I}inject_done = False
{I}for _istep in range(2000):
{I}    try:
{I}        gdb.execute('continue')
{I}    except gdb.error as e:
{I}        log('INJECT-CONT-END: %s' % e); break
{I}    ipc = int(gdb.parse_and_eval('$pc'))
{I}    if ipc == UENTRY:
{I}        log('=== INJECT-HIT: user entry 0x%x reached! ===' % UENTRY)
{I}        # Read and parse the decrypted ELF
{I}        import struct as _st
{I}        elf_data = open(DECRYPTED, 'rb').read()
{I}        phoff = _st.unpack_from('<Q', elf_data, 32)[0]
{I}        phnum = _st.unpack_from('<H', elf_data, 56)[0]
{I}        log('INJECT-ELF: %d bytes, %d phdrs at offset %d' % (len(elf_data), phnum, phoff))
{I}        seg_ok = 0
{I}        for _si in range(phnum):
{I}            ph = elf_data[phoff + _si*56 : phoff + (_si+1)*56]
{I}            p_type = _st.unpack_from('<I', ph, 0)[0]
{I}            if p_type != 1: continue  # PT_LOAD only
{I}            p_offset = _st.unpack_from('<Q', ph, 8)[0]
{I}            p_vaddr  = _st.unpack_from('<Q', ph, 16)[0]
{I}            p_filesz = _st.unpack_from('<Q', ph, 32)[0]
{I}            p_memsz  = _st.unpack_from('<Q', ph, 40)[0]
{I}            p_flags  = _st.unpack_from('<I', ph, 4)[0]
{I}            seg_data = elf_data[p_offset : p_offset + p_filesz]
{I}            log('INJECT-SEG[%d]: vaddr=0x%x filesz=0x%x memsz=0x%x flags=0x%x' % (_si, p_vaddr, p_filesz, p_memsz, p_flags))
{I}            try:
{I}                # Write in 64KB chunks to avoid GDB protocol limits
{I}                CHUNK = 65536
{I}                for _ci in range(0, len(seg_data), CHUNK):
{I}                    chunk = seg_data[_ci:_ci+CHUNK]
{I}                    inf.write_memory(p_vaddr + _ci, chunk)
{I}                log('INJECT-SEG[%d]: wrote %d bytes OK' % (_si, p_filesz))
{I}                seg_ok += 1
{I}            except Exception as e:
{I}                log('INJECT-SEG-ERR[%d] vaddr=0x%x: %r' % (_si, p_vaddr, e))
{I}        # Zero BSS (memsz > filesz for .data segment)
{I}        for _si in range(phnum):
{I}            ph = elf_data[phoff + _si*56 : phoff + (_si+1)*56]
{I}            p_type = _st.unpack_from('<I', ph, 0)[0]
{I}            if p_type != 1: continue
{I}            p_vaddr  = _st.unpack_from('<Q', ph, 16)[0]
{I}            p_filesz = _st.unpack_from('<Q', ph, 32)[0]
{I}            p_memsz  = _st.unpack_from('<Q', ph, 40)[0]
{I}            if p_memsz > p_filesz:
{I}                bss_start = p_vaddr + p_filesz
{I}                bss_size  = p_memsz - p_filesz
{I}                log('INJECT-BSS: zeroing %d bytes at 0x%x' % (bss_size, bss_start))
{I}                try:
{I}                    # Zero in chunks
{I}                    CHUNK = 65536
{I}                    for _ci in range(0, bss_size, CHUNK):
{I}                        sz = min(CHUNK, bss_size - _ci)
{I}                        inf.write_memory(bss_start + _ci, bytes(sz))
{I}                    log('INJECT-BSS: zeroed OK')
{I}                except Exception as e:
{I}                    log('INJECT-BSS-ERR: %r' % e)
{I}        # Verify: read first 16 bytes at entry to confirm it's real code
{I}        try:
{I}            verify = bytes(inf.read_memory(UENTRY, 16))
{I}            log('INJECT-VERIFY @0x%x: %s' % (UENTRY, verify.hex()))
{I}        except Exception as e:
{I}            log('INJECT-VERIFY-ERR: %r' % e)
{I}        inject_done = seg_ok >= 3
{I}        break
{I}    else:
{I}        if _istep < 10 or _istep % 100 == 0:
{I}            log('INJECT-STEP %d: stop @0x%x — continuing toward user entry' % (_istep, ipc))
{I}        continue
{I}
{I}try:
{I}    if usern: gdb.execute('delete %d' % usern)
{I}except Exception: pass
{I}
{I}if inject_done:
{I}    log('=== INJECT-OK: decrypted 13.60 mini-syscore segments written to 14.22 kernel user space ===')
{I}    log('=== DETACHING — mini-syscore should start executing ===')
{I}else:
{I}    log('=== INJECT-FAIL: user entry 0x%x never reached (GS fix may not be enough, or exec failed) ===' % UENTRY)
{I}
{I}return True'''.replace("{I}", I)

# Replace from the STERILE marker to the return True (inclusive)
# Find the start of the STERILE log line (including its indentation)
line_start = s.rfind("\n", 0, idx) + 1
s = s[:line_start] + I + inject_code + "\n" + s[ret_end+1:]

open(DST, "w").write(s)
print("Created %s (%d lines)" % (DST, s.count("\n")))
print("GS fix: NOP wrmsr at 0xffffffff80c1b7fe")
print("Inject: hbreak at user entry 0x400080, write decrypted segments from %s" %
      "/root/kyty/kyty-ps5-sysboot/firmware/decrypted/mini-syscore.elf")
