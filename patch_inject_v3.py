"""
patch_inject_v3.py — Kernel-side intercept for mini-syscore segment injection.

V1-V2 FAILED because: hbreak was at 0xffffffff80540b64, which is MID-INSTRUCTION
(inside lea rsi,[rbp-0x48]). x86 hw debug breakpoints only fire on instruction
boundaries. The hbreak never triggered → gdb.execute('continue') blocked forever
→ kill guard killed the GDB process → no inject output.

V3 FIX:
  Correct address: 0xffffffff80540b68 = cmp eax,2 after the call to kern_execve
  (file offset 0x540b68, verified: 83 f8 02). This is the INSTRUCTION BOUNDARY
  immediately after kern_execve returns in start_init.

  Also fixed:
  - Sign-extension: mask ipc to 64 bits (gdb.parse_and_eval may return signed)
  - Pre/post-continue logging for first 5 iterations
  - Time stamps on key events

Usage:
  python3 patch_inject_v3.py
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

inject_code = '''log('P114-STERILE: S-31 inject + A53 inject bp + SBL inject bp + bootverbose bp removed; remaining=%d — STAYING ATTACHED for mini-syscore inject (kernel-side intercept V3)' % len(gdb.breakpoints() or ()))
{I}import time as _time
{I}t0_inj = _time.monotonic()
{I}# ========================================================
{I}# GS FIX: NOP the KernelGSBase wrmsr at 0xffffffff80c1b7fe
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
{I}# MINI-SYSCORE INJECT V3: kernel-side intercept.
{I}# hbreak at 0xffffffff80540b68 = cmp eax,2 AFTER
{I}# kern_execve returns in start_init. Verified: file offset
{I}# 0x540b68 = bytes 83 f8 02. The call at 0x540b63 targets
{I}# kern_execve at 0x8026dc60.
{I}# ========================================================
{I}KEXEC_RET = 0xffffffff80540b68
{I}DECRYPTED = '/root/kyty/kyty-ps5-sysboot/firmware/decrypted/mini-syscore.elf'
{I}inj_n = None
{I}try:
{I}    o = gdb.execute('hbreak *0x%x' % KEXEC_RET, to_string=True)
{I}    import re as _re4
{I}    m = _re4.search(r'[Bb]reakpoint ([0-9]+)', o or '')
{I}    inj_n = int(m.group(1)) if m else None
{I}    log('=== INJECT-V3-ARMED hbreak #%s at 0x%x (cmp eax,2 after kern_execve) ===' % (inj_n, KEXEC_RET))
{I}except Exception as e:
{I}    log('INJECT-ARM-ERR: %r' % e)
{I}
{I}# List all active breakpoints
{I}bps = gdb.breakpoints() or ()
{I}log('INJECT-V3: %d breakpoints active: %s' % (len(bps), [(b.number, hex(int(b.location.replace('*',''),16)) if b.location and b.location.startswith('*') else b.location) for b in bps]))
{I}
{I}log('=== INJECT-V3: entering continue loop — guest free-runs ~30s to kern_execve ===')
{I}inject_done = False
{I}for _istep in range(500):
{I}    t_pre = _time.monotonic() - t0_inj
{I}    if _istep < 5:
{I}        log('INJECT-V3-LOOP step=%d t=%.1fs: calling gdb.execute(continue)...' % (_istep, t_pre))
{I}    try:
{I}        gdb.execute('continue')
{I}    except gdb.error as e:
{I}        log('INJECT-CONT-ERR (gdb.error) step=%d t=%.1fs: %s' % (_istep, _time.monotonic()-t0_inj, e)); break
{I}    except BaseException as e:
{I}        log('INJECT-CONT-ERR (BaseException) step=%d t=%.1fs: %r' % (_istep, _time.monotonic()-t0_inj, e)); break
{I}    t_post = _time.monotonic() - t0_inj
{I}    try:
{I}        raw_pc = gdb.parse_and_eval('$pc')
{I}        ipc = int(raw_pc) & 0xffffffffffffffff
{I}    except Exception as e:
{I}        log('INJECT-PC-ERR step=%d t=%.1fs: %r' % (_istep, t_post, e)); break
{I}    if _istep < 5 or _istep % 25 == 0:
{I}        log('INJECT-V3-STOP step=%d t=%.1fs: pc=0x%x (raw=%s, dt=%.1fs)' % (_istep, t_post, ipc, raw_pc, t_post-t_pre))
{I}    if ipc == KEXEC_RET:
{I}        try:
{I}            eax_val = int(gdb.parse_and_eval('$eax')) & 0xffffffff
{I}            if eax_val >= 0x80000000: eax_val -= 0x100000000
{I}        except:
{I}            eax_val = -999
{I}        log('=== INJECT-V3-HIT: kern_execve returned at 0x%x, eax=%d, t=%.1fs ===' % (KEXEC_RET, eax_val, t_post))
{I}        if eax_val != 0:
{I}            log('INJECT-V3-SKIP: kern_execve returned %d (not 0=success) — continuing' % eax_val)
{I}            continue
{I}        import struct as _st
{I}        elf_data = open(DECRYPTED, 'rb').read()
{I}        phoff = _st.unpack_from('<Q', elf_data, 32)[0]
{I}        phnum = _st.unpack_from('<H', elf_data, 56)[0]
{I}        log('INJECT-V3-ELF: %d bytes, %d phdrs at offset %d' % (len(elf_data), phnum, phoff))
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
{I}            log('INJECT-V3-SEG[%d]: vaddr=0x%x filesz=0x%x memsz=0x%x flags=0x%x' % (_si, p_vaddr, p_filesz, p_memsz, p_flags))
{I}            try:
{I}                CHUNK = 65536
{I}                for _ci in range(0, len(seg_data), CHUNK):
{I}                    chunk = seg_data[_ci:_ci+CHUNK]
{I}                    inf.write_memory(p_vaddr + _ci, chunk)
{I}                log('INJECT-V3-SEG[%d]: wrote %d bytes OK' % (_si, len(seg_data)))
{I}                seg_ok += 1
{I}            except Exception as e:
{I}                log('INJECT-V3-SEG-ERR[%d] vaddr=0x%x: %r' % (_si, p_vaddr, e))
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
{I}                log('INJECT-V3-BSS: zeroing %d bytes at 0x%x' % (bss_size, bss_start))
{I}                try:
{I}                    CHUNK = 65536
{I}                    for _ci in range(0, bss_size, CHUNK):
{I}                        sz = min(CHUNK, bss_size - _ci)
{I}                        inf.write_memory(bss_start + _ci, bytes(sz))
{I}                    log('INJECT-V3-BSS: zeroed OK')
{I}                except Exception as e:
{I}                    log('INJECT-V3-BSS-ERR: %r' % e)
{I}        try:
{I}            verify = bytes(inf.read_memory(0x400080, 16))
{I}            log('INJECT-V3-VERIFY @0x400080: %s' % verify.hex())
{I}        except Exception as e:
{I}            log('INJECT-V3-VERIFY-ERR: %r — user VA may not be readable from kernel ctx' % e)
{I}        inject_done = seg_ok >= 3
{I}        break
{I}    else:
{I}        if _istep < 10 or _istep % 25 == 0:
{I}            log('INJECT-V3-STEP %d: stop @0x%x t=%.1fs — not kern_execve_ret, continuing' % (_istep, ipc, t_post))
{I}
{I}t_end = _time.monotonic() - t0_inj
{I}try:
{I}    if inj_n: gdb.execute('delete %d' % inj_n)
{I}except Exception: pass
{I}
{I}if inject_done:
{I}    log('=== INJECT-V3-OK t=%.1fs: decrypted 13.60 mini-syscore written to 14.22 user VA ===' % t_end)
{I}    log('=== DETACHING — start_init returns, kernel irets to 0x400080 with real code ===')
{I}else:
{I}    log('=== INJECT-V3-FAIL t=%.1fs: hbreak 0x%x not reached or write failed ===' % (t_end, KEXEC_RET))
{I}
{I}return True'''.replace("{I}", I)

line_start = s.rfind("\n", 0, idx) + 1
s = s[:line_start] + I + inject_code + "\n" + s[ret_end+1:]

open(DST, "w").write(s)
print("Created %s (%d lines)" % (DST, s.count("\n")))
print("GS fix: NOP wrmsr at 0xffffffff80c1b7fe")
print("Inject: hbreak at kern_execve ret 0xffffffff80540b68 (CORRECTED)")
print("        V1-V2 bug: 0x80540b64 was mid-instruction, hbreak never fired")
