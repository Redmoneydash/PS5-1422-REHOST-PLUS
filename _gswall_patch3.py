lines = open("session_inject_v5.sh").read().split("\n")
old = """                gsb=reg('gs_base')
                V5['gsw_n']=V5.get('gsw_n',0)+1
                if gsb==0xffffffff83e08f80:"""
new = """                gsb=reg('gs_base')
                V5['gsw_n']=V5.get('gsw_n',0)+1
                if gsb is None:
                    if V5['gsw_n']<=2: log('GSWALL: gs_base register NOT exposed by gdbstub')
                    return False
                if gsb==0xffffffff83e08f80:"""
for i,l in enumerate(lines):
    if l.strip()=="gsb=reg('gs_base')" and i>2028 and i<2040:
        lines[i:i+3]=new.split("\n")
        break
open("session_inject_v5.sh","w").write("\n".join(lines))
print("patched")
