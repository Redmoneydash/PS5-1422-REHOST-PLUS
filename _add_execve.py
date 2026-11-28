s = open("/root/ps5-1422/harness/boot/session_inject_v5.sh").read()

# arm execve-entry software bp alongside imgact probes
old = """                for _tag,_va in (('IMGELF',0xffffffff8049acfb),('IMGSELF',0xffffffff8049acab)):
                    try:
                        o=gdb.execute('break *0x%x'%_va,to_string=True)"""
new = """                for _tag,_va in (('IMGELF',0xffffffff8049acfb),('IMGSELF',0xffffffff8049acab),('EXECVE',0xffffffff8046dc60)):
                    try:
                        o=gdb.execute('break *0x%x'%_va,to_string=True)"""
assert old in s
s = s.replace(old, new, 1)

# add elif for execve entry right before the IMGELF elif
el = """        elif pc == 0xffffffff8049acfb:
            log('=== V5-IMGACT: ELF path (type=1) taken @0x8049acfb - file read as ELF ===')"""
elnew = """        elif pc == 0xffffffff8046dc60:
            log('=== V5-EXECVE-ENTRY: execve syscall entered @0x8046dc60 ===')
            return False
        elif pc == 0xffffffff8049acfb:
            log('=== V5-IMGACT: ELF path (type=1) taken @0x8049acfb - file read as ELF ===')"""
assert el in s
s = s.replace(el, elnew, 1)

open("/root/ps5-1422/harness/boot/session_inject_v5.sh","w").write(s)
print("execve-entry probe added")
