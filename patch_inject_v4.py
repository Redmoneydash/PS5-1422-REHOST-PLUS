"""
patch_inject_v4.py — Option B: inject a minimal test ELF into md0, bypassing SELF.

ROOT CAUSE (V1-V3 failure):
  kern_execve NEVER RETURNS. The SELF activator crashes DURING exec (double fault
  at 0x8045c167, inside a getblk-related call in the SELF segment mapper). The
  hbreak at kern_execve's return site (0x80540b68) can never fire.

V4 STRATEGY (revised):
  The double fault happens in intermediate PS5 security functions called
  BETWEEN printf("trying /mini-syscore.elf") and kern_execve. The CPU never
  reaches the call to kern_execve at 0x80540b63.

  1. Build a minimal test ELF binary (spin loop with register signature)
  2. Hbreak at 0x80540a3f (lea rdi for "start_init: trying %.*s" printf)
     — we KNOW this fires because the serial shows the message
  3. At the break: find md0 in DMAP, replace SELF with test ELF
  4. NOP all calls between printf (0x540a53) and kern_execve (0x540b63)
     to bypass PS5 security checks that double-fault on the SELF data
  5. Continue: printf fires → NOPed security → kern_execve processes ELF

Usage:
  python3 patch_inject_v4.py
"""

import os, sys, struct

SRC = "/root/ps5-1422/harness/boot/session157r6.sh"
DST = "/root/ps5-1422/harness/boot/session_inject.sh"

s = open(SRC).read()

# FIX: after MPERF/APERF inject loop deletes its breakpoints, the target
# enters running state. The A53 loop's first continue then fails with
# "Cannot execute this command while the target is running."
# Insert interrupt+sleep before the A53 loop to ensure the target is stopped.
# FIX: The MPERF/APERF sw breakpoint deletion leaves the target running
# in GDB batch mode. The 'continue' in the A53 loop fails fatally.
# Root cause: after deleting sw breakpoints while stopped at one, GDB
# auto-resumes the target. Fix: DON'T delete the MPERF/APERF breakpoints.
# Instead, disable them so they don't fire again but the target stays stopped.
# Also: replace the first continue in the A53 loop with 'continue &' as async.
#
# Simpler fix: replace the delete command with disable, which doesn't
# auto-resume the target.
# FIX: GDB batch mode fatally exits when 'continue' says "target is running"
# because the error is printed to GDB's output stream before Python sees it.
# The root cause: gdb.execute('continue') in the MPERF/APERF loop doesn't
# properly block — the target is left running. Fix: replace ALL continue calls
# in the A53 loop with 'continue' via to_string=True to suppress batch exit,
# plus a retry mechanism. Also add stepi before delete.
OLD_DELETE = """_nums = [str(n) for n in p110_bp.values() if n]
                if _nums:
                    try: gdb.execute('delete %s' % ' '.join(_nums))
                    except Exception as e: log('P114-DEL-ERR: %r' % e)"""
NEW_DELETE = """# FIX: skip deleting MPERF/APERF/PP breakpoints entirely.
                # Deleting sw breakpoints while the target is stopped AT one causes
                # the FIFO gdbstub to auto-resume the target, desynchronizing GDB.
                # The MPERF/APERF addresses are past — they won't fire again.
                log('P114-FIX: SKIP delete of MPERF/APERF/PP bps (prevents target-running desync)')"""
if OLD_DELETE in s:
    s = s.replace(OLD_DELETE, NEW_DELETE, 1)
    print("Applied fix: skip delete of MPERF/APERF bps")

# No more to_string patching — that swallowed breakpoint output

STERILE_MARKER = "log('P114-STERILE:"
idx = s.find(STERILE_MARKER)
assert idx != -1, "STERILE marker not found"

ret_idx = s.find("return True", idx)
assert ret_idx != -1, "return True after STERILE not found"
ret_end = s.find("\n", ret_idx)

I = "                "

# Build the test ELF binary (embedded as hex in the script)
def build_test_elf():
    """Minimal FreeBSD x86-64 ELF: load signature regs + pause loop."""
    # Code (placed at file offset 0x78 = VA 0x400078)
    code = b''
    # mov eax, 0xDEADBEEF (signature)
    code += b'\xb8\xef\xbe\xad\xde'
    # mov ebx, 0xCAFEBABE
    code += b'\xbb\xbe\xba\xfe\xca'
    # mov ecx, 0x55AA55AA
    code += b'\xb9\xaa\x55\xaa\x55'
    # .loop: pause; jmp .loop
    code += b'\xf3\x90'  # pause
    code += b'\xeb\xfc'  # jmp -4

    e_entry = 0x400078
    phoff = 64
    filesz = 64 + 56 + len(code)

    # ELF header
    e_ident = b'\x7fELF'
    e_ident += bytes([2, 1, 1, 9])  # 64-bit LE FreeBSD
    e_ident += b'\x00' * 8
    ehdr = struct.pack('<16sHHIQQQIHHHHHH',
        e_ident,
        2,   # ET_EXEC
        62,  # EM_X86_64
        1,   # EV_CURRENT
        e_entry, phoff, 0, 0,
        64, 56, 1, 0, 0, 0)

    # PT_LOAD: map entire file at VA 0x400000
    phdr = struct.pack('<IIQQQQQQ',
        1,   # PT_LOAD
        5,   # PF_R | PF_X
        0,   # p_offset
        0x400000, 0x400000,  # p_vaddr, p_paddr
        filesz, filesz,     # p_filesz, p_memsz
        0x1000)              # p_align

    return ehdr + phdr + code

test_elf = build_test_elf()
test_elf_hex = test_elf.hex()
print("Test ELF: %d bytes, entry 0x400078" % len(test_elf))
print("  First 16: %s" % test_elf[:16].hex())

inject_code = '''log('P114-STERILE: S-31 inject + A53 inject bp + SBL inject bp + bootverbose bp removed; remaining=%d — STAYING ATTACHED for md0 ELF injection V4' % len(gdb.breakpoints() or ()))
{I}import time as _time, struct as _st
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
{I}# TEST ELF (built by patch_inject_v4.py)
{I}# Minimal FreeBSD x86-64 ELF: mov eax,0xDEADBEEF; mov ebx,0xCAFEBABE; pause loop
{I}# ========================================================
{I}TEST_ELF = bytes.fromhex('{test_elf_hex}')
{I}log('INJECT-V4: test ELF %d bytes, entry 0x400078' % len(TEST_ELF))
{I}
{I}# ========================================================
{I}# PHASE 1: hbreak at lea rdi before printf in start_init
{I}# (0xffffffff80540a3f). We KNOW this fires because serial
{I}# shows "start_init: trying /mini-syscore.elf". The double
{I}# fault happens in intermediate PS5 security calls between
{I}# printf and kern_execve — CPU never reaches 0x80540b63.
{I}# ========================================================
{I}PRINTF_LEA = 0xffffffff80540a3f
{I}KEXEC_CALL = 0xffffffff80540b63
{I}KEXEC_RET  = 0xffffffff80540b68
{I}inj_n = None
{I}try:
{I}    o = gdb.execute('hbreak *0x%x' % PRINTF_LEA, to_string=True)
{I}    import re as _re4
{I}    m = _re4.search(r'[Bb]reakpoint ([0-9]+)', o or '')
{I}    inj_n = int(m.group(1)) if m else None
{I}    log('=== INJECT-V4-ARMED hbreak #%s at start_init printf lea 0x%x ===' % (inj_n, PRINTF_LEA))
{I}except Exception as e:
{I}    log('INJECT-V4-ARM-ERR: %r' % e)
{I}
{I}log('=== INJECT-V4: entering continue loop — guest free-runs ~30s to start_init ===')
{I}md0_patched = False
{I}user_reached = False
{I}phase = 'CALL'  # CALL -> RET -> USER
{I}
{I}for _istep in range(500):
{I}    t_pre = _time.monotonic() - t0_inj
{I}    if _istep < 3 or _istep % 25 == 0:
{I}        log('INJECT-V4-LOOP step=%d phase=%s t=%.1fs' % (_istep, phase, t_pre))
{I}    try:
{I}        gdb.execute('continue')
{I}    except gdb.error as e:
{I}        log('INJECT-V4-CONT-ERR (gdb.error) step=%d: %s' % (_istep, e)); break
{I}    except BaseException as e:
{I}        log('INJECT-V4-CONT-ERR (base) step=%d: %r' % (_istep, e)); break
{I}    t_post = _time.monotonic() - t0_inj
{I}    try:
{I}        ipc = int(gdb.parse_and_eval('$pc')) & 0xffffffffffffffff
{I}    except Exception as e:
{I}        log('INJECT-V4-PC-ERR step=%d: %r' % (_istep, e)); break
{I}
{I}    if _istep < 5 or _istep % 25 == 0:
{I}        log('INJECT-V4-STOP step=%d phase=%s pc=0x%x t=%.1fs dt=%.1fs' % (_istep, phase, ipc, t_post, t_post-t_pre))
{I}
{I}    # ---- PHASE 1: at printf lea in start_init ----
{I}    if phase == 'CALL' and ipc == PRINTF_LEA:
{I}        log('=== INJECT-V4-HIT: at start_init printf lea 0x%x t=%.1fs ===' % (ipc, t_post))
{I}        # Delete this hbreak
{I}        try:
{I}            if inj_n: gdb.execute('delete %d' % inj_n)
{I}        except: pass
{I}
{I}        # --- Find md0 in DMAP ---
{I}        DMAP = 0xffffff8000000000
{I}        exfat_sig = b'EXFAT   '  # at offset 3 of boot sector
{I}        md0_base = None
{I}        log('INJECT-V4: searching DMAP for exFAT signature...')
{I}        SEARCH_STEP = 0x100000  # 1 MB chunks
{I}        SEARCH_END  = 0x80000000  # 2 GB
{I}        for _soff in range(0, SEARCH_END, SEARCH_STEP):
{I}            va = DMAP + _soff
{I}            try:
{I}                chunk = bytes(inf.read_memory(va, SEARCH_STEP))
{I}            except:
{I}                continue
{I}            pos = chunk.find(exfat_sig)
{I}            if pos >= 0:
{I}                md0_base = va + pos - 3
{I}                phys = _soff + pos - 3
{I}                log('INJECT-V4: exFAT boot sector at DMAP 0x%x (phys 0x%x) t=%.1fs' % (md0_base, phys, _time.monotonic()-t0_inj))
{I}                break
{I}            if _soff % 0x10000000 == 0 and _soff > 0:
{I}                log('INJECT-V4: searched %d MB...' % (_soff >> 20))
{I}
{I}        if md0_base is None:
{I}            log('INJECT-V4-FAIL: exFAT not found in 2 GB DMAP search')
{I}            break
{I}
{I}        # --- Read exFAT boot sector to get cluster layout ---
{I}        bsec = bytes(inf.read_memory(md0_base, 512))
{I}        sec_shift = bsec[108]  # BytesPerSectorShift at offset 108
{I}        clus_shift = bsec[109]  # SectorsPerClusterShift at offset 109
{I}        sec_size = 1 << sec_shift
{I}        clus_size = sec_size << clus_shift
{I}        heap_off = _st.unpack_from('<I', bsec, 88)[0]  # ClusterHeapOffset (sectors)
{I}        root_clus = _st.unpack_from('<I', bsec, 96)[0]  # FirstClusterOfRootDir
{I}        heap_byte = heap_off * sec_size
{I}        log('INJECT-V4: exFAT sec=%d clus=%d heapOff=%d(sec)=%d(byte) rootClus=%d' % (sec_size, clus_size, heap_off, heap_byte, root_clus))
{I}
{I}        # --- Search md0 for SELF magic (brute force 7 MB) ---
{I}        SELF_MAGIC = bytes([0x54, 0x14, 0xf5, 0xee])  # 0xEEF51454 LE
{I}        self_va = None
{I}        md0_sz = 7340160
{I}        for _moff in range(0, md0_sz, 0x100000):
{I}            sz = min(0x100000, md0_sz - _moff)
{I}            try:
{I}                chunk = bytes(inf.read_memory(md0_base + _moff, sz))
{I}            except:
{I}                continue
{I}            pos = chunk.find(SELF_MAGIC)
{I}            if pos >= 0:
{I}                self_va = md0_base + _moff + pos
{I}                log('INJECT-V4: SELF magic at md0+0x%x (DMAP 0x%x) t=%.1fs' % (_moff+pos, self_va, _time.monotonic()-t0_inj))
{I}                # Verify: read 32 bytes of SELF header
{I}                hdr = bytes(inf.read_memory(self_va, 32))
{I}                log('INJECT-V4: SELF header: %s' % hdr.hex())
{I}                break
{I}
{I}        if self_va is None:
{I}            log('INJECT-V4-FAIL: SELF magic not found in md0')
{I}            break
{I}
{I}        # --- Overwrite SELF with test ELF ---
{I}        inf.write_memory(self_va, TEST_ELF)
{I}        verify = bytes(inf.read_memory(self_va, 16))
{I}        log('INJECT-V4: wrote %d-byte test ELF at 0x%x; verify: %s' % (len(TEST_ELF), self_va, verify.hex()))
{I}        md0_patched = verify[:4] == b'\\x7fELF'
{I}        if not md0_patched:
{I}            log('INJECT-V4-FAIL: ELF magic verification failed')
{I}            break
{I}        log('=== INJECT-V4: md0 patched — SELF replaced with test ELF ===')
{I}
{I}        # --- NOP the intermediate calls between printf and kern_execve ---
{I}        # PS5 start_init has ~15 extra calls (security/SELF checks) between
{I}        # printf("trying %s") and kern_execve(). These cause the double fault
{I}        # when processing the SELF file. NOP the region from printf-return
{I}        # (0x540a53) to just before kern_execve args setup.
{I}        # We NOP from 0x80540a53 to 0x80540b5b (the mov rdi,[rbp-0x80] that
{I}        # sets up kern_execve's first arg). This is 264 bytes of NOPs.
{I}        NOP_START = 0xffffffff80540a53
{I}        NOP_END   = 0xffffffff80540b5b  # mov rdi,[rbp-0x80] for kern_execve
{I}        nop_len = NOP_END - NOP_START
{I}        try:
{I}            before = bytes(inf.read_memory(NOP_START, 8))
{I}            inf.write_memory(NOP_START, bytes([0x90] * nop_len))
{I}            after = bytes(inf.read_memory(NOP_START, 8))
{I}            log('INJECT-V4: NOPed %d bytes [0x%x..0x%x): before=%s after=%s' % (nop_len, NOP_START, NOP_END, before.hex(), after.hex()))
{I}        except Exception as e:
{I}            log('INJECT-V4-NOP-ERR: %r' % e)
{I}
{I}        # --- Set hbreak at kern_execve RETURN to verify success ---
{I}        try:
{I}            o = gdb.execute('hbreak *0x%x' % KEXEC_RET, to_string=True)
{I}            m = _re4.search(r'[Bb]reakpoint ([0-9]+)', o or '')
{I}            inj_n = int(m.group(1)) if m else None
{I}            log('INJECT-V4: armed hbreak #%s at kern_execve ret 0x%x' % (inj_n, KEXEC_RET))
{I}        except Exception as e:
{I}            log('INJECT-V4: ret hbreak err: %r — will continue blind' % e)
{I}            inj_n = None
{I}        phase = 'RET'
{I}        continue
{I}
{I}    # ---- PHASE 2: at kern_execve RETURN ----
{I}    if phase == 'RET' and ipc == KEXEC_RET:
{I}        try:
{I}            eax = int(gdb.parse_and_eval('$eax')) & 0xffffffff
{I}            if eax >= 0x80000000: eax -= 0x100000000
{I}        except:
{I}            eax = -999
{I}        log('=== INJECT-V4: kern_execve RETURNED eax=%d t=%.1fs ===' % (eax, t_post))
{I}        try:
{I}            if inj_n: gdb.execute('delete %d' % inj_n)
{I}        except: pass
{I}        if eax == 0:
{I}            log('INJECT-V4: kern_execve SUCCESS — user process set up with our test ELF')
{I}            # Arm hbreak at user entry point
{I}            try:
{I}                o = gdb.execute('hbreak *0x400078', to_string=True)
{I}                m = _re4.search(r'[Bb]reakpoint ([0-9]+)', o or '')
{I}                inj_n = int(m.group(1)) if m else None
{I}                log('INJECT-V4: armed hbreak #%s at user entry 0x400078' % inj_n)
{I}            except Exception as e:
{I}                log('INJECT-V4: user hbreak err: %r' % e)
{I}                inj_n = None
{I}            phase = 'USER'
{I}            continue
{I}        else:
{I}            log('INJECT-V4: kern_execve FAILED eax=%d — ELF activator rejected our binary?' % eax)
{I}            break
{I}
{I}    # ---- PHASE 3: at user entry point ----
{I}    if phase == 'USER' and ipc == 0x400078:
{I}        try:
{I}            eax = int(gdb.parse_and_eval('$eax')) & 0xffffffff
{I}            ebx = int(gdb.parse_and_eval('$ebx')) & 0xffffffff
{I}        except:
{I}            eax = ebx = 0
{I}        log('=================================================================')
{I}        log('=== INJECT-V4: USER MODE REACHED at 0x400078 t=%.1fs ===' % t_post)
{I}        log('=== eax=0x%x ebx=0x%x (expect 0xDEADBEEF 0xCAFEBABE after 1 iter) ===' % (eax, ebx))
{I}        log('=================================================================')
{I}        try:
{I}            if inj_n: gdb.execute('delete %d' % inj_n)
{I}        except: pass
{I}        user_reached = True
{I}        # Let it run a few instructions to load the signature
{I}        try:
{I}            gdb.execute('stepi 4')
{I}            eax2 = int(gdb.parse_and_eval('$eax')) & 0xffffffff
{I}            ebx2 = int(gdb.parse_and_eval('$ebx')) & 0xffffffff
{I}            ecx2 = int(gdb.parse_and_eval('$ecx')) & 0xffffffff
{I}            pc2 = int(gdb.parse_and_eval('$pc')) & 0xffffffffffffffff
{I}            log('=== After 4 stepi: pc=0x%x eax=0x%x ebx=0x%x ecx=0x%x ===' % (pc2, eax2, ebx2, ecx2))
{I}            if eax2 == 0xDEADBEEF and ebx2 == 0xCAFEBABE:
{I}                log('=== INJECT-V4: SIGNATURE CONFIRMED — USERLAND IS ALIVE ===')
{I}        except Exception as e:
{I}            log('INJECT-V4: stepi err: %r' % e)
{I}        break
{I}
{I}    # Not at any expected address
{I}    if _istep < 10 or _istep % 25 == 0:
{I}        log('INJECT-V4-STEP %d: phase=%s pc=0x%x t=%.1fs' % (_istep, phase, ipc, t_post))
{I}
{I}t_end = _time.monotonic() - t0_inj
{I}try:
{I}    if inj_n: gdb.execute('delete %d' % inj_n)
{I}except: pass
{I}
{I}if user_reached:
{I}    log('=== INJECT-V4-DONE t=%.1fs: USERLAND EXECUTION PROVEN ===' % t_end)
{I}elif md0_patched:
{I}    log('=== INJECT-V4-PARTIAL t=%.1fs: md0 patched but kern_execve or iret failed ===' % t_end)
{I}else:
{I}    log('=== INJECT-V4-FAIL t=%.1fs ===' % t_end)
{I}
{I}return True'''.replace("{I}", I).replace("{test_elf_hex}", test_elf_hex)

line_start = s.rfind("\n", 0, idx) + 1
s = s[:line_start] + I + inject_code + "\n" + s[ret_end+1:]

open(DST, "w").write(s)
print("Created %s (%d lines)" % (DST, s.count("\n")))
print("Strategy: hbreak at CALL kern_execve -> find md0 -> replace SELF with test ELF -> verify")
