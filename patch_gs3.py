f = "/root/ps5-1422/harness/boot/session157r6_gs.sh"
s = open(f).read()

# Replace the two-swapgs arm block with a single breakpoint at the bookkeeping fn 0x805f7080
old_arm = """                gsn=[]
                import re as _re3
                for _gva in (0xffffffff8045c9d3, 0xffffffff8045c7c1):
                    try:
                        o=gdb.execute('hbreak *0x%x'%_gva,to_string=True)
                        m=_re3.search(r'[Bb]reakpoint ([0-9]+)',o or '')
                        gsn.append(int(m.group(1)) if m else None)
                    except Exception as e:
                        gsn.append(None); log('GS-ARM-ERR 0x%x %r'%(_gva,e))
                log('=== GS-ARMED (HW/hbreaks %s) @user-return-swapgs A=0x8045c7c1 B=0x8045c9d3 ==='%gsn)
                return False"""
new_arm = """                gsn=None
                try:
                    o=gdb.execute('hbreak *0xffffffff805f7080',to_string=True)
                    import re as _re3
                    m=_re3.search(r'[Bb]reakpoint ([0-9]+)',o or '')
                    gsn=int(m.group(1)) if m else None
                except Exception as e:
                    gsn=None; log('GS-ARM-ERR %r'%e)
                log('=== GS-ARMED (HW/hbreak #%s) @bookkeeping 0x805f7080 (all returns funnel here) ==='%gsn)
                return False"""
assert old_arm in s, "arm block not found"
s = s.replace(old_arm, new_arm, 1)

# Replace the elif branch: catch pc==0x805f7080, read only 4 frame qwords, continue
import re
m = re.search(r"        elif pc in \(0xffffffff8045c9d3, 0xffffffff8045c7c1\):.*?return False\n", s, re.S)
assert m, "elif block not found"
new_el = '''        elif pc == 0xffffffff805f7080:
            # GS-WALL PROBE: bookkeeping entry (rdi=trapframe). Read CS/RIP/gs-field/trapcode only.
            frp = reg('rdi')
            def fg(off):
                if not frp: return None
                try: return u64(frp+off)
                except Exception: return None
            log('=== BK-HIT: CS=0x%x RIP=0x%x RSP=0x%x RFLAGS=0x%x SS=0x%x gs@+110=0x%x trap@+78=0x%x ===' % (fg(0xf0) or -1, fg(0xe8) or -1, fg(0xf8) or -1, fg(0xe0) or -1, fg(0x100) or -1, fg(0x110) or -1, fg(0x78) or -1))
            return False
'''
s = s[:m.start()] + new_el + s[m.end():]
open(f, "w").write(s)
print("patched OK")
