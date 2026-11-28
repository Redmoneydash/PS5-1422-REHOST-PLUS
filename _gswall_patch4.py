lines = open("session_inject_v5.sh").read().split("\n")
anchor = None
for i, l in enumerate(lines):
    if "V5-ARM-ERR" in l and "_tag" in l:
        for j in range(i, i + 8):
            if lines[j].strip() == "return False":
                anchor = j
                break
        break
assert anchor is not None, "anchor not found"
patch = """                # ===== INJECT-V5: GSWALL fix - mov rdi,gs:[0x20] -> mov rdi,[rip+percpu+0x20] =====
                try:
                    _pb=[0x48,0x8b,0x3d,0x28,0xd0,0x9a,0x03,0x90,0x90]
                    for _i,_b in enumerate(_pb):
                        gdb.execute('set {unsigned char}0x%x = 0x%x'%(0xffffffff8045bf71+_i,_b),to_string=True)
                    log('=== GSWALL-PATCH: @0x8045bf71 mov rdi,gs:[0x20] -> mov rdi,[rip+percpu+0x20] (9B) ===')
                except Exception as e:
                    log('GSWALL-PATCH-ERR: %r'%e)"""
lines[anchor:anchor] = patch.split("\n")
open("session_inject_v5.sh", "w").write("\n".join(lines))
print("inserted at line", anchor)
