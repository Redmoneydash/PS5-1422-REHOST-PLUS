s = open("/root/ps5-1422/harness/boot/session_inject_v5.sh").read()
old = """            try:
                ea=int(gdb.parse_and_eval(''))&0xffffffff
                ed=int(gdb.parse_and_eval(''))&0xffffffff
                rdv=int(gdb.parse_and_eval(''))&0xffffffffffffffff
                f50=None
                try: f50=u64(rdv+0x50)
                except Exception: pass
                log('=== V5-GSFIX: setregs KGSB wrmsr eax:edx=0x%x:0x%x [rdi+0x50]=0x%x rdi=0x%x -> FORCE percpu 0xffffffff83e08f80 ==='%(ea,ed,(f50 or 0),rdv))
                gdb.execute('set  = 0x83e08f80',to_string=True)
                gdb.execute('set  = 0xffffffff',to_string=True)
            except Exception as e:
                log('V5-GSFIX-ERR: %r'%e)
            return False"""
new = """            try:
                ea=int(gdb.parse_and_eval('$eax'))&0xffffffff
                ed=int(gdb.parse_and_eval('$edx'))&0xffffffff
                rdv=int(gdb.parse_and_eval('$rdi'))&0xffffffffffffffff
                f50=None
                try: f50=u64(rdv+0x50)
                except Exception: pass
                log('=== V5-GSFIX: setregs KGSB wrmsr eax:edx=0x%x:0x%x [rdi+0x50]=0x%x rdi=0x%x -> FORCE percpu 0xffffffff83e08f80 ==='%(ea,ed,(f50 or 0),rdv))
                gdb.execute('set $eax = 0x83e08f80',to_string=True)
                gdb.execute('set $edx = 0xffffffff',to_string=True)
            except Exception as e:
                log('V5-GSFIX-ERR: %r'%e)
            return False"""
assert old in s, "gsfix block not found"
s = s.replace(old, new, 1)
open("/root/ps5-1422/harness/boot/session_inject_v5.sh","w").write(s)
print("gsfix $ signs restored")
