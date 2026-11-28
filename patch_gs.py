f = "/root/ps5-1422/harness/boot/session157r6_gs.sh"
s = open(f).read()

old = """                log('P114-STERILE: S-31 inject + A53 inject bp + SBL inject bp + bootverbose bp removed; remaining=%d — detaching, guest free-runs toward "Device configuration finished."' % len(gdb.breakpoints() or ()))
                # ===== end P114 + A53IO INJECT =====
                return True"""
new = """                log('P114-STERILE: injects removed; remaining=%d — GS-WALL PROBE: staying attached, arming user-return bp 0x8045c9d3' % len(gdb.breakpoints() or ()))
                # ===== end P114 + A53IO INJECT =====
                gsn=None
                try:
                    o=gdb.execute('hbreak *0xffffffff8045c9d3',to_string=True)
                    import re as _re3
                    m=_re3.search(r'[Bb]reakpoint ([0-9]+)',o or '')
                    gsn=int(m.group(1)) if m else None
                except Exception as e:
                    gsn=None; log('GS-ARM-ERR %r'%e)
                log('=== GS-ARMED (HW/hbreak #%s) @user-return-swapgs-B 0x8045c9d3 ==='%gsn)
                return False"""
assert old in s, "detach block not found"
s = s.replace(old, new, 1)

import re
m = re.search(r"        elif pc in HW and hbp\.get\(pc\) and not cap_done:", s)
assert m, "HW elif not found"
gsbranch = '''        elif pc == 0xffffffff8045c9d3:
            # GS-WALL PROBE: path-B user-return swapgs point (pre-swapgs; gs=percpu, KernelGSBase=user_gs)
            rspv = reg('rsp')
            fr=[]
            if rspv:
                for i in range(0x124//8):
                    try: fr.append(u64(rspv+i*8))
                    except Exception: fr.append(None)
            def fg(off):
                ix=off//8
                return fr[ix] if (ix<len(fr) and fr[ix] is not None) else None
            log('=== GSRET-HIT: CS=0x%x RIP=0x%x RSP=0x%x RFLAGS=0x%x SS=0x%x gs@+110=0x%x trap@+78=0x%x fs@+a0=0x%x ===' % (fg(0xf0) or -1, fg(0xe8) or -1, fg(0xf8) or -1, fg(0xe0) or -1, fg(0x100) or -1, fg(0x110) or -1, fg(0x78) or -1, fg(0xa0) or -1))
            try:
                _mr=gdb.execute('monitor info registers',to_string=True) or ''
                for _ln in _mr.splitlines():
                    if any(k in _ln for k in ('GS','gs','ernel','FS','fs')):
                        log('GSRET-MSR: '+_ln)
            except Exception as e:
                log('GSRET-MSR-ERR %r'%e)
            return False
'''
s = s[:m.start()] + gsbranch + s[m.start():]
open(f, "w").write(s)
print("patched OK")
