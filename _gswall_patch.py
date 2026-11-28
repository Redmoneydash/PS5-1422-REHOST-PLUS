lines = open("session_inject_v5.sh").read().split("\n")
idx = None
for i, l in enumerate(lines):
    if "elif pc == 0xffffffff8045bf6e:" in l:
        idx = i
        break
end = None
for j in range(idx, idx + 40):
    if lines[j].strip() == "return False":
        end = j
        break
newblock = """        elif pc == 0xffffffff8045bf6e:
            # GS-WALL trap-ENTRY probe (hot path - keep cheap). swapgs about to run
            # user->kernel; gs=user_gs, KGSBASE=kernel_gs. KGSBASE must=percpu;
            # if 0 the next mov rdi,gs:[0x20] faults -> double-fault cascade.
            try:
                kgs=reg('kernel_gs_base'); gsb=reg('gs_base')
                V5['gsw_n']=V5.get('gsw_n',0)+1
                if kgs==0xffffffff83e08f80:
                    if V5['gsw_n']<=3 or V5['gsw_n']%500==0:
                        log('GSWALL-ENTRY #%d OK kgsbase=percpu gs_base=%s'%(V5['gsw_n'],(hex(gsb) if gsb is not None else '?')))
                    return False
                # ANOMALY: KGSBASE != percpu -> this entry will fault on gs:[0x20]
                log('=== GSWALL-ANOMALY #%d: kgsbase=%s gs_base=%s -> next insn gs:[0x20] WILL FAULT ==='%(V5['gsw_n'],(hex(kgs) if kgs is not None else '?'),(hex(gsb) if gsb is not None else '?')))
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
print("handler fixed; idx=%d end=%d" % (idx, end))
