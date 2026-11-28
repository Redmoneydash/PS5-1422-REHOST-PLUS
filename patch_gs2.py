f = "/root/ps5-1422/harness/boot/session157r6_gs.sh"
s = open(f).read()

# 1) arm BOTH user-return swapgs points (path A 0x8045c7c1, path B 0x8045c9d3)
old_arm = """                gsn=None
                try:
                    o=gdb.execute('hbreak *0xffffffff8045c9d3',to_string=True)
                    import re as _re3
                    m=_re3.search(r'[Bb]reakpoint ([0-9]+)',o or '')
                    gsn=int(m.group(1)) if m else None
                except Exception as e:
                    gsn=None; log('GS-ARM-ERR %r'%e)
                log('=== GS-ARMED (HW/hbreak #%s) @user-return-swapgs-B 0x8045c9d3 ==='%gsn)
                return False"""
new_arm = """                gsn=[]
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
assert old_arm in s, "arm block not found"
s = s.replace(old_arm, new_arm, 1)

# 2) broaden the elif to catch both PCs
old_el = "        elif pc == 0xffffffff8045c9d3:"
new_el = "        elif pc in (0xffffffff8045c9d3, 0xffffffff8045c7c1):"
assert old_el in s, "elif not found"
s = s.replace(old_el, new_el, 1)

# 3) include pc in the log line
old_log = "log('=== GSRET-HIT: CS=0x%x RIP=0x%x RSP=0x%x RFLAGS=0x%x SS=0x%x gs@+110=0x%x trap@+78=0x%x fs@+a0=0x%x ===' % (fg(0xf0) or -1, fg(0xe8) or -1, fg(0xf8) or -1, fg(0xe0) or -1, fg(0x100) or -1, fg(0x110) or -1, fg(0x78) or -1, fg(0xa0) or -1))"
new_log = "log('=== GSRET-HIT @0x%x: CS=0x%x RIP=0x%x RSP=0x%x RFLAGS=0x%x SS=0x%x gs@+110=0x%x trap@+78=0x%x fs@+a0=0x%x ===' % (pc, fg(0xf0) or -1, fg(0xe8) or -1, fg(0xf8) or -1, fg(0xe0) or -1, fg(0x100) or -1, fg(0x110) or -1, fg(0x78) or -1, fg(0xa0) or -1))"
assert old_log in s, "log line not found"
s = s.replace(old_log, new_log, 1)

open(f, "w").write(s)
print("patched OK")
