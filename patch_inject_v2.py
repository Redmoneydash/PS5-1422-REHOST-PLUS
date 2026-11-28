"""
patch_inject_v2.py — Kernel-side intercept for mini-syscore segment injection.

V1 FAILED because:
  - User VA hbreak at 0x400080 never fires (CPU faults in kernel during iret)
  - gdb.execute('continue') blocks forever on the panic-looping guest
  - WALL detector catches "panic:" and exits the GDB phase

V2 FIX:
  1. GS FIX: NOP KernelGSBase wrmsr at 0x80c1b7fe (insurance)
  2. Kernel-side hbreak at 0xffffffff80540b64 (kern_execve return site in
     start_init). This fires AFTER kern_execve sets up user page tables but
     BEFORE the iret to user mode that causes the double fault.
  3. At the hbreak: check eax == 0 (exec success), write decrypted 13.60
     mini-syscore PT_LOAD segments to user VAs, continue.

The SELF activator maps ciphertext to user addresses (SM decrypt fails in
QEMU). We overwrite with plaintext from kyty's decrypted 13.60 copy.

Timeline:
  boot ~30s → "Device configuration finished" → md0 mount → start_init →
  kern_execve → SELF activator (SBL fails, maps ciphertext) → returns 0 →
  *HBREAK FIRES HERE* → we overwrite with decrypted → continue → iret →
  user code executes real mini-syscore

Usage:
  python3 patch_inject_v2.py
  # Creates session_inject.sh from session157r6.sh
"""

import os, sys

SRC = "/root/ps5-1422/harness/boot/session157r6.sh"
DST = "/root/ps5-1422/harness/boot/session_inject.sh"

s = open(SRC).read()

STERILE_MARKER = "log('P114-STERILE:"
idx = s.find(STERILE_MARKER)
assert idx != -1, "STERILE marker not found"

ret_idx = s.find("return True", idx)
assert ret_idx != -1, "return True after STERILE not found"
ret_end = s.find("\n", ret_idx)

I = "                "

inject_code = '''log('P114-STERILE: S-31 inject + A53 inject bp + SBL inject bp + bootverbose bp removed; remaining=%d — STAYING ATTACHED for mini-syscore inject (kernel-side intercept)' % len(gdb.breakpoints() or ()))
{I}# ========================================================
{I}# GS FIX: NOP the KernelGSBase wrmsr at 0xffffffff80c1b7fe
{I}# Insurance: cpu_switch restores percpu, but this closes
{I}# the zeroing site in case exec_setregs or the SELF
{I}# activator touches it.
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
{I}# MINI-SYSCORE INJECT: kernel-side intercept.
{I}# hbreak at 0xffffffff80540b64 = cmp eax,2 after
{I}# kern_execve returns in start_init. At that point user
{I}# page tables are set up (SELF activator mapped the
{I}# ciphertext segments). We overwrite user VA with
{I}# decrypted plaintext.
{I}# ========================================================
{I}KEXEC_RET = 0xffffffff80540b68
{I}DECRYPTED = '/root/kyty/kyty-ps5-sysboot/firmware/decrypted/mini-syscore.elf'
{I}inj_n = None
{I}try:
{I}    o = gdb.execute('hbreak *0x%x' % KEXEC_RET, to_string=True)
{I}    import re as _re4
{I}    m = _re4.search(r'[Bb]reakpoint ([0-9]+)', o or '')
{I}    inj_n = int(m.group(1)) if m else None
{I}except Exception as e:
{I}    log('INJECT-ARM-ERR: %r' % e)
{I}log('=== INJECT-ARMED (HW/hbreak #%s) @kern_execve_ret 0x%x — guest free-runs through boot+devconf+exec (~30s) ===' % (inj_n, KEXEC_RET))
{I}
{I}inject_done = False
{I}for _istep in range(500):
{I}    try:
{I}        gdb.execute('continue')
{I}    except gdb.error as e:
{I}        log('INJECT-CONT-ERR (gdb.error): %s' % e); break
{I}    except Exception as e:
{I}        log('INJECT-CONT-ERR (other): %r' % e); break
{I}    try:
{I}        ipc = int(gdb.parse_and_eval('$pc'))
{I}    except Exception as e:
{I}        log('INJECT-PC-ERR: %r — target may be running/crashed' % e); break
{I}    if ipc == KEXEC_RET:
{I}        try:
{I}            eax_val = int(gdb.parse_and_eval('$eax'))
{I}        except:
{I}            eax_val = -1
{I}        log('=== INJECT-HIT: kern_execve returned at 0x%x, eax=%d ===' % (KEXEC_RET, eax_val))
{I}        if eax_val != 0:
{I}            log('INJECT-SKIP: kern_execve returned %d (not 0=success) — continuing' % eax_val)
{I}            continue
{I}        # kern_execve returned 0: user pages mapped with ciphertext.
{I}        # Read and parse the decrypted ELF, write segments to user VAs.
{I}        import struct as _st
{I}        elf_data = open(DECRYPTED, 'rb').read()
{I}        phoff = _st.unpack_from('<Q', elf_data, 32)[0]
{I}        phnum = _st.unpack_from('<H', elf_data, 56)[0]
{I}        log('INJECT-ELF: %d bytes, %d phdrs at offset %d' % (len(elf_data), phnum, phoff))
{I}        seg_ok = 0
{I}        for _si in range(phnum):
{I}            ph = elf_data[phoff + _si*56 : phoff + (_si+1)*56]
{I}            p_type = _st.unpack_from('<I', ph, 0)[0]
{I}            if p_type != 1: continue
{I}            p_offset = _st.unpack_from('<Q', ph, 8)[0]
{I}            p_vaddr  = _st.unpack_from('<Q', ph, 16)[0]
{I}            p_filesz = _st.unpack_from('<Q', ph, 32)[0]
{I}            p_memsz  = _st.unpack_from('<Q', ph, 40)[0]
{I}            p_flags  = _st.unpack_from('<I', ph, 4)[0]
{I}            seg_data = elf_data[p_offset : p_offset + p_filesz]
{I}            log('INJECT-SEG[%d]: vaddr=0x%x filesz=0x%x memsz=0x%x flags=0x%x' % (_si, p_vaddr, p_filesz, p_memsz, p_flags))
{I}            try:
{I}                CHUNK = 65536
{I}                for _ci in range(0, len(seg_data), CHUNK):
{I}                    chunk = seg_data[_ci:_ci+CHUNK]
{I}                    inf.write_memory(p_vaddr + _ci, chunk)
{I}                log('INJECT-SEG[%d]: wrote %d bytes OK' % (_si, len(seg_data)))
{I}                seg_ok += 1
{I}            except Exception as e:
{I}                log('INJECT-SEG-ERR[%d] vaddr=0x%x: %r' % (_si, p_vaddr, e))
{I}        # Zero BSS (memsz > filesz)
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
{I}                    CHUNK = 65536
{I}                    for _ci in range(0, bss_size, CHUNK):
{I}                        sz = min(CHUNK, bss_size - _ci)
{I}                        inf.write_memory(bss_start + _ci, bytes(sz))
{I}                    log('INJECT-BSS: zeroed OK')
{I}                except Exception as e:
{I}                    log('INJECT-BSS-ERR: %r' % e)
{I}        # Verify: read first 16 bytes at entry
{I}        try:
{I}            verify = bytes(inf.read_memory(0x400080, 16))
{I}            log('INJECT-VERIFY @0x400080: %s' % verify.hex())
{I}        except Exception as e:
{I}            log('INJECT-VERIFY-ERR: %r — user VA may not be readable from kernel ctx' % e)
{I}        inject_done = seg_ok >= 3
{I}        break
{I}    else:
{I}        if _istep < 10 or _istep % 50 == 0:
{I}            log('INJECT-STEP %d: stop @0x%x — continuing toward kern_execve ret' % (_istep, ipc))
{I}
{I}try:
{I}    if inj_n: gdb.execute('delete %d' % inj_n)
{I}except Exception: pass
{I}
{I}if inject_done:
{I}    log('=== INJECT-OK: decrypted 13.60 mini-syscore segments written to 14.22 user VA space ===')
{I}    log('=== DETACHING — start_init returns, kernel irets to 0x400080 with real code ===')
{I}else:
{I}    log('=== INJECT-FAIL: kern_execve return bp 0x%x never reached or write failed ===' % KEXEC_RET)
{I}
{I}return True'''.replace("{I}", I)

line_start = s.rfind("\n", 0, idx) + 1
s = s[:line_start] + I + inject_code + "\n" + s[ret_end+1:]

open(DST, "w").write(s)
print("Created %s (%d lines)" % (DST, s.count("\n")))
print("GS fix: NOP wrmsr at 0xffffffff80c1b7fe")
print("Inject: hbreak at kern_execve ret 0xffffffff80540b64")
print("        write decrypted segments from %s" % DECRYPTED.split("/")[-1])
