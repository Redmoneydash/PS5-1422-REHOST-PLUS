s = open("/root/ps5-1422/harness/boot/session_inject_v5.sh").read()
old = """                for _tag,_va in (('IMGELF',0xffffffff8049acfb),('IMGSELF',0xffffffff8049acab)):
                    try:
                        o=gdb.execute('hbreak *0x%x'%_va,to_string=True)"""
new = """                for _tag,_va in (('IMGELF',0xffffffff8049acfb),('IMGSELF',0xffffffff8049acab)):
                    try:
                        o=gdb.execute('break *0x%x'%_va,to_string=True)"""
assert old in s, "imgact arm not found"
s = s.replace(old, new, 1)
open("/root/ps5-1422/harness/boot/session_inject_v5.sh","w").write(s)
print("imgact -> software breakpoints")
