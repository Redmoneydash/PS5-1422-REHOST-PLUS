lines = open("session_inject_v5.sh").read().split("\n")
idx = None
for i, l in enumerate(lines):
    if "elif pc == 0xffffffff8045bf71:" in l:
        idx = i
        break
end = None
for j in range(idx, idx + 40):
    if lines[j].strip() == "return False":
        end = j
        break
newblock = """        elif pc == 0xffffffff8045bf71:
            # GS-WALL trap-ENTRY probe (hot path - keep cheap). swapgs already ran;
            # gs_base now = former KGSBASE. Must=percpu. If 0 the mov gs:[0x20]
            # faults -> double-fault cascade. gs_base is a std gdb reg (cheap).
            try:
                gsb=reg('gs_base')
                V5['gsw_n']=V5.get('gsw_n',0)+1
                if gsb==0xffffffff83e08f80:
                    if V5['gsw_n']<=3 or V5['gsw_n']%500==0:
                        log('GSWALL-ENTRY #%d OK gs_base=percpu'%V5['gsw_n'])
                    return False
                # ANOMALY: gs_base != percpu -> this mov gs:[0x20] faults
                log('=== GSWALL-ANOMALY #%d: gs_base=%s -> mov rdi,gs:[0x20] WILL FAULT ==='%(V5['gsw_n'],(hex(gsb) if gsb is not None else '?')))
                if not V5.get('gsdump'):
                    V5['gsdump']=True
                    rspv=reg('rsp') or 0
                    try:
                        log('GSWALL-FRAME: tf_rip=0x%x tf_cs=0x%x tf_ss=0x%x tf_rsp=0x%x tf_rflags=0x%x'%(u64(rspv+0xe8),u64(rspv+0xf0)&0xffff,u64(rspv+0x108)&0xffff,u64(rspv+0x100),u64(rspv+0xf8)))
                        stk=[]
                        for i in range(24): stk.append(hex(u64(rspv+i*8)))
                        log('GSWALL-STACK: '+' '.join(stk))
                    except Exception as e4: log('GSWALL-FRAME-ERR %r'%e4)
                    try: log('GSWALL-MON: '+(gdb.execute('monitor info registers',to_string=True) or ''))
                    except Exception as e2: log('GSWALL-MON-ERR %r'%e2)
                    try: log('GSWALL-REGS: '+(gdb.execute('info registers',to_string=True) or ''))
                    except Exception as e3: log('GSWALL-REGS-ERR %r'%e3)
            except Exception as e:
                log('V5-GSWALL-ERR: %r'%e)
            return False"""
lines[idx:end+1] = newblock.split("\n")
open("session_inject_v5.sh", "w").write("\n".join(lines))
print("handler v2 idx=%d end=%d" % (idx, end))
