"""
patch_inject_v5.py — TWO-PHASE BOOT: SIGINT-pause after devconf, DMAP scan

Phase 1 (APERF time):
  MPERF/APERF inject + pre-write A53/SBL/BV/GS + NOP security calls
  Start serial monitor thread

Phase 2 (after "Device configuration finished"):
  Serial monitor sends SIGINT to GDB → VM pauses
  DMAP IS mapped now → scan ALL physical memory for SELF magic
  Overwrite ALL occurrences with test ELF (139B)
  Flush TCG cache
  Continue → start_init runs with ELF instead of SELF → no double fault

Why two phases: at APERF time, DMAP is not mapped and the md0 rootfs hasn't
been decompressed yet. The SELF found at KVA 0x822cc168 (APERF-time scan)
is the kernel binary's template, not the runtime md0 copy. The md0 device
reads from a decompressed copy at a different physical address.
"""

import os, sys, struct

SRC = "/root/ps5-1422/harness/boot/session157r6.sh"
DST = "/root/ps5-1422/harness/boot/session_inject.sh"

s = open(SRC).read()

# ── Build 139-byte test ELF ──
e_entry = 0x400078
e_ident = b'\x7fELF' + bytes([2, 1, 1, 9]) + b'\x00' * 8
phoff = 64
code = b'\xb8\xef\xbe\xad\xde\xbb\xbe\xba\xfe\xca\xb9\xaa\x55\xaa\x55\xf3\x90\xeb\xfc'
filesz = phoff + 56 + len(code)
ehdr = struct.pack('<16sHHIQQQIHHHHHH',
    e_ident, 2, 62, 1, e_entry, phoff, 0, 0, 64, 56, 1, 0, 0, 0)
phdr = struct.pack('<IIQQQQQQ',
    1, 5, 0, 0x400000, 0x400000, filesz, filesz, 0x1000)
test_elf = ehdr + phdr + code
assert len(test_elf) == filesz
test_elf_hex = test_elf.hex()
print("Test ELF: %d bytes, entry 0x%x" % (len(test_elf), e_entry))

# ── Find the replacement point ──
ARM_START = "p110_bp = {}"
arm_idx = s.find(ARM_START)
assert arm_idx != -1, "ARM_START not found"

RET_END = "                return True"
ret_idx = s.find(RET_END, arm_idx)
assert ret_idx != -1, "return True not found"
ret_end = ret_idx + len(RET_END)

I = "                "

unified = r'''p110_bp = {}
{I}import re as _re2, time as _time, threading as _thr, signal as _sig, os as _os
{I}def p110_cr3():
{I}    try:
{I}        mm = gdb.execute('monitor info registers', to_string=True)
{I}        g = _re2.search('CR3=(?:0x)?([0-9a-fA-F]+)', mm or '')
{I}        return g.group(1) if g else '?'
{I}    except Exception as e:
{I}        return 'err:%r' % e
{I}def inject_msr(tag, val):
{I}    pre_a = reg('rax')
{I}    try:
{I}        gdb.execute('set $rax = 0x%x' % val); gdb.execute('set $rdx = 0')
{I}    except Exception as e:
{I}        log('P114-%s INJECT-ERR %r' % (tag, e)); return
{I}    ok = (reg('rax') == val)
{I}    log('P114-%s CR3=0x%s rdmsr pre eax=0x%x -> INJECT eax=0x%x WRITE_OK=%s' % (tag, p110_cr3(), (pre_a or 0) & 0xffffffff, val, ok))
{I}
{I}MPERF_INJ = 0x200000; APERF_INJ = 0x200000
{I}I1 = 0xffffffff80b7a2de; I2 = 0xffffffff80b7a2e9
{I}NOP_START  = 0xffffffff80540a53
{I}NOP_END    = 0xffffffff80540b5b
{I}ENTRY_VA   = 0x400078
{I}DMAP       = 0xffffff8000000000
{I}GS_WRMSR   = 0xffffffff80c1b7fe
{I}DAT79B0    = 0xffffffff838e79b0
{I}DAT7998    = 0xffffffff838e7998
{I}SCRATCH    = 0xffffffff84030000
{I}IMPL       = 0xffffffff81d19a10
{I}BV_ADDR    = 0xffffffff837c8878
{I}SBL_W = [
{I}    (0xffffffff83c6e878, 0xffffffff814ec785),
{I}    (0xffffffff83c6e880, 0x0000000001030000),
{I}    (0xffffffff83c6e888, 0x0000000000000000),
{I}    (0xffffffff83c6e890, 0x0000000000000004),
{I}    (0xffffffff83c6e898, 0xffffffff814c3860),
{I}    (0xffffffff83c6e8a0, 0x0000000000000000),
{I}]
{I}for _n in range(15):
{I}    _slot = 0xffffffff83c6e628 + _n*0x28
{I}    SBL_W.append((_slot, 0xffffffff81536320))
{I}    SBL_W.append((_slot + 0x08, 0))
{I}TEST_ELF = bytes.fromhex('TEST_ELF_HEX')
{I}SELF_MAGIC = bytes([0x54, 0x14, 0xf5, 0xee])
{I}
{I}log('=== P114-ARM: I1 0x%x I2 0x%x (HW only) ===' % (I1, I2))
{I}for va in (I1, I2):
{I}    try:
{I}        o = gdb.execute('hbreak *0x%x' % va, to_string=True)
{I}        m = _re2.search(r'[Bb]reakpoint ([0-9]+)', o or ''); p110_bp[va] = int(m.group(1)) if m else None
{I}    except Exception as e: p110_bp[va] = None; log('P114-ARM-ERR 0x%x: %r' % (va, e))
{I}log('=== INJECT-V5-ARMED: MPERF #%s, APERF #%s ===' % (p110_bp.get(I1), p110_bp.get(I2)))
{I}
{I}_i1 = _i2 = False
{I}_raw = [False]
{I}t0 = _time.monotonic()
{I}
{I}def _raw_send(pkt):
{I}    o = gdb.execute('maintenance packet %s' % pkt, to_string=True)
{I}    m = _re2.search(r'received:\s*"([^"]*)"', o or '')
{I}    return m.group(1) if m else (o or '')
{I}
{I}def _do_continue():
{I}    if _raw[0]:
{I}        _raw_send('c')
{I}        return True
{I}    cout = gdb.execute('continue', to_string=True)
{I}    if cout and ('Cannot' in cout or 'running' in cout.lower()):
{I}        _raw[0] = True
{I}        _raw_send('c')
{I}    return True
{I}
{I}def _get_pc():
{I}    if _raw[0]:
{I}        try: return int(gdb.parse_and_eval('$pc')) & 0xffffffffffffffff
{I}        except: pass
{I}        resp = _raw_send('p10')
{I}        hexv = resp.strip()
{I}        if len(hexv) >= 16:
{I}            return int.from_bytes(bytes.fromhex(hexv[:16]), 'little')
{I}        return 0
{I}    return int(gdb.parse_and_eval('$pc')) & 0xffffffffffffffff
{I}
{I}def _mem_read(addr, length):
{I}    try: return bytes(inf.read_memory(addr, length))
{I}    except:
{I}        if not _raw[0]: raise
{I}    result = bytearray()
{I}    for off in range(0, length, 0x800):
{I}        sz = min(0x800, length - off)
{I}        resp = _raw_send('m%x,%x' % (addr + off, sz))
{I}        result.extend(bytes.fromhex(resp.strip()))
{I}    return bytes(result)
{I}
{I}def _mem_write(addr, data):
{I}    try:
{I}        inf.write_memory(addr, data)
{I}        return True
{I}    except:
{I}        if not _raw[0]: raise
{I}    for off in range(0, len(data), 0x400):
{I}        chunk = data[off:off+0x400]
{I}        _raw_send('M%x,%x:%s' % (addr + off, len(chunk), chunk.hex()))
{I}    return True
{I}
{I}# ════════════════════════════════════════════════════════════════
{I}# PHASE 1: MPERF/APERF inject + pre-writes + NOP
{I}# ════════════════════════════════════════════════════════════════
{I}for _step in range(10):
{I}    _do_continue()
{I}    cpc = _get_pc()
{I}    if cpc == I1 and not _i1:
{I}        _i1 = True; inject_msr('I1-MPERF', MPERF_INJ)
{I}    elif cpc == I2 and not _i2:
{I}        _i2 = True; inject_msr('I2-APERF', APERF_INJ)
{I}    if _i1 and _i2:
{I}        break
{I}
{I}if not (_i1 and _i2):
{I}    log('=== V5-FAIL: MPERF/APERF not both caught ===')
{I}    log('P114-STERILE: V5 done; remaining=%d' % len(gdb.breakpoints() or ()))
{I}    return True
{I}
{I}log('V5-PHASE1: both MSR done, pre-writing...')
{I}try:
{I}    _mem_write(GS_WRMSR, bytes([0x90, 0x90]))
{I}    log('GS-FIX: wrmsr @0x%x NOPed' % GS_WRMSR)
{I}except Exception as e:
{I}    log('GS-FIX-ERR: %r' % e)
{I}tag = bytearray(0x90)
{I}tag[0x00:0x08] = IMPL.to_bytes(8, 'little')
{I}tag[0x48:0x4c] = (1).to_bytes(4, 'little')
{I}try:
{I}    _mem_write(SCRATCH, bytes(tag))
{I}    _mem_write(DAT79B0, SCRATCH.to_bytes(8, 'little'))
{I}    _mem_write(DAT7998, SCRATCH.to_bytes(8, 'little'))
{I}    log('A53-PW: tag@0x%x' % SCRATCH)
{I}except Exception as e:
{I}    log('A53-PW-ERR: %r' % e)
{I}nok = 0
{I}for (_a, _v) in SBL_W:
{I}    try: _mem_write(_a, _v.to_bytes(8, 'little')); nok += 1
{I}    except: pass
{I}log('SBL-PW: %d/%d qwords' % (nok, len(SBL_W)))
{I}try:
{I}    _mem_write(BV_ADDR, (1).to_bytes(8, 'little'))
{I}    log('BV-PW: bootverbose=1 @0x%x' % BV_ADDR)
{I}except Exception as e:
{I}    log('BV-PW-ERR: %r' % e)
{I}_nums = [str(n) for n in p110_bp.values() if n]
{I}if _nums:
{I}    try:
{I}        gdb.execute('delete %s' % ' '.join(_nums), to_string=True)
{I}        log('V5-DEL: deleted hw bps %s' % _nums)
{I}    except Exception as e:
{I}        log('V5-DEL-ERR: %r' % e)
{I}nop_len = NOP_END - NOP_START
{I}try:
{I}    _mem_write(NOP_START, bytes([0x90] * nop_len))
{I}    log('V5-NOP: %d bytes NOPed 0x%x..0x%x' % (nop_len, NOP_START, NOP_END))
{I}except Exception as e:
{I}    log('V5-NOP-ERR: %r' % e)
{I}try:
{I}    gdb.execute('monitor tb_flush', to_string=True)
{I}    log('V5-TB-FLUSH: phase1 done')
{I}except: pass
{I}
{I}# ════════════════════════════════════════════════════════════════
{I}# PHASE 2: boot to devconf, pause via SIGINT, DMAP scan + replace
{I}# ════════════════════════════════════════════════════════════════
{I}# Serial monitor thread: sends SIGINT when "Device configuration finished"
{I}# appears. At that point DMAP is mapped and md0 is decompressed in RAM.
{I}_sigint_sent = [False]
{I}def _serial_trigger():
{I}    _ser = '/root/ps5-1422/harness/boot/serial1422s157r6.log'
{I}    _end = _time.monotonic() + 300
{I}    while _time.monotonic() < _end:
{I}        _time.sleep(0.3)
{I}        try:
{I}            with open(_ser) as _sf:
{I}                _sdata = _sf.read()
{I}            if 'Device configuration finished' in _sdata:
{I}                _time.sleep(2)
{I}                _sigint_sent[0] = True
{I}                _os.kill(_os.getpid(), _sig.SIGINT)
{I}                return
{I}        except:
{I}            pass
{I}    _sigint_sent[0] = True
{I}    _os.kill(_os.getpid(), _sig.SIGINT)
{I}
{I}_st = _thr.Thread(target=_serial_trigger, daemon=True)
{I}_st.start()
{I}log('V5-PHASE2: serial monitor started, continuing VM...')
{I}
{I}try:
{I}    _do_continue()
{I}except:
{I}    pass
{I}dtm = _time.monotonic() - t0
{I}log('V5-PAUSED: VM stopped at t=%.1fs (sigint_sent=%s)' % (dtm, _sigint_sent[0]))
{I}
{I}# VM is now paused after devconf. DMAP should be mapped.
{I}# Scan DMAP for SELF magic. PA range: 0x100000..0x10000000 (256MB)
{I}_self_found = False
{I}_all_hits = []
{I}t1 = _time.monotonic()
{I}_dmap_ranges = [
{I}    ('DMAP-0', 0xffffff8000100000, 0x4000000),
{I}    ('DMAP-1', 0xffffff8004100000, 0x4000000),
{I}    ('DMAP-2', 0xffffff8008100000, 0x4000000),
{I}    ('DMAP-3', 0xffffff800C100000, 0x4000000),
{I}]
{I}for _sname, _sstart, _slen in _dmap_ranges:
{I}    try:
{I}        log('V5-SCAN: %s 0x%x+0x%x...' % (_sname, _sstart, _slen))
{I}        _fout = gdb.execute('find /b 0x%x, +0x%x, 0x54, 0x14, 0xf5, 0xee' % (_sstart, _slen), to_string=True)
{I}        t2 = _time.monotonic()
{I}        log('V5-SCAN[%s]: %.1fs %s' % (_sname, t2-t1, (_fout or '').strip()[:200]))
{I}        for _line in (_fout or '').strip().split('\n'):
{I}            _line = _line.strip()
{I}            if 'warning' in _line.lower(): continue
{I}            if 'pattern' in _line.lower(): continue
{I}            _lm = _re2.search(r'(0x[0-9a-fA-F]+)', _line)
{I}            if _lm:
{I}                _va = int(_lm.group(1), 16)
{I}                if _va >= DMAP:
{I}                    _all_hits.append(_va)
{I}    except Exception as e:
{I}        log('V5-SCAN-ERR[%s]: %r' % (_sname, e))
{I}
{I}log('V5-SCAN: total %d SELF hits: %s' % (len(_all_hits), ['0x%x' % h for h in _all_hits[:10]]))
{I}
{I}for _hi, _hva in enumerate(_all_hits):
{I}    try:
{I}        _hdr = _mem_read(_hva, 32)
{I}        log('V5-HIT[%d]: @0x%x (PA 0x%x) hdr=%s' % (_hi, _hva, _hva - DMAP, _hdr.hex()))
{I}    except Exception as e:
{I}        log('V5-HIT[%d]: @0x%x read err: %r' % (_hi, _hva, e))
{I}
{I}# Overwrite ALL SELF occurrences with the test ELF
{I}for _hva in _all_hits:
{I}    try:
{I}        _mem_write(_hva, TEST_ELF)
{I}        _vfy = _mem_read(_hva, 4)
{I}        log('V5-OVERWRITE: %dB @0x%x verify=%s' % (len(TEST_ELF), _hva, _vfy.hex()))
{I}        _self_found = True
{I}    except Exception as e:
{I}        log('V5-OVERWRITE-ERR @0x%x: %r' % (_hva, e))
{I}
{I}try:
{I}    gdb.execute('monitor tb_flush', to_string=True)
{I}    log('V5-TB-FLUSH: phase2 done')
{I}except: pass
{I}
{I}# ════════════════════════════════════════════════════════════════
{I}# PHASE 3: resume boot — start_init should load ELF not SELF
{I}# ════════════════════════════════════════════════════════════════
{I}t3 = _time.monotonic()
{I}log('=== V5-RESUME: self_found=%s hits=%d, booting... (t=%.1fs) ===' % (_self_found, len(_all_hits), t3-t0))
{I}try:
{I}    _do_continue()
{I}except:
{I}    pass
{I}dtf = _time.monotonic() - t0
{I}log('=== V5-DONE: boot completed at t=%.1fs ===' % dtf)
{I}if _self_found:
{I}    log('CHECK SERIAL: if no "Fatal double fault" -> test ELF executed!')
{I}else:
{I}    log('NO SELF found in DMAP — double fault expected')
{I}log('P114-STERILE: V5 done; remaining=%d' % len(gdb.breakpoints() or ()))
{I}return True'''.replace("{I}", I).replace("TEST_ELF_HEX", test_elf_hex)

s = s[:arm_idx] + unified + s[ret_end:]

open(DST, "w").write(s)
print("Created %s (%d lines)" % (DST, s.count("\n")))
print("Strategy: two-phase — APERF pre-writes + SIGINT pause at devconf + DMAP scan/replace")
