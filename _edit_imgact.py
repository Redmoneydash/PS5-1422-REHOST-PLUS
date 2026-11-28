s = open("/root/ps5-1422/harness/boot/session_inject_v5.sh").read()

# 1) ARM imgact format breakpoints alongside GSFIX (insert before "return False" that follows V5 arming)
arm_anchor = """                except Exception as e:
                    V5['gsf']=None; log('V5-ARM-ERR gsf @0x8045a568: %r'%e)
                return False"""
assert arm_anchor in s, "arm anchor missing"
arm_new = """                except Exception as e:
                    V5['gsf']=None; log('V5-ARM-ERR gsf @0x8045a568: %r'%e)
                # ===== INJECT-V5: imgact format dispatch probes (ELF vs SELF) =====
                for _tag,_va in (('IMGELF',0xffffffff8049acfb),('IMGSELF',0xffffffff8049acab)):
                    try:
                        o=gdb.execute('hbreak *0x%x'%_va,to_string=True)
                        m=_rev5.search(r'[Bb]reakpoint ([0-9]+)',o or '')
                        V5[_tag.lower()]=int(m.group(1)) if m else None
                        log('=== V5-ARMED %s hbreak #%s @0x%x ==='%(_tag,V5[_tag.lower()],_va))
                    except Exception as e:
                        V5[_tag.lower()]=None; log('V5-ARM-ERR %s @0x%x: %r'%(_tag,_va,e))
                return False"""
s = s.replace(arm_anchor, arm_new, 1)

# 2) elif handlers: log which imgact path fired. Put right after the GSFIX elif block ends (before KGSRST elif).
elif_anchor = """        elif pc == 0xffffffff8045f615:
            # GS-WALL PROBE: wrmsr KernelGSBase. eax:edx=value, r8=pcb, [r8+0x48]=pcb->gs_base"""
assert elif_anchor in s, "elif anchor missing"
elif_new = """        elif pc == 0xffffffff8049acfb:
            log('=== V5-IMGACT: ELF path (type=1) taken @0x8049acfb - file read as ELF ===')
            return False
        elif pc == 0xffffffff8049acab:
            log('=== V5-IMGACT: SELF path (type=2) taken @0x8049acab - file read as SELF ===')
            return False
        elif pc == 0xffffffff8045f615:
            # GS-WALL PROBE: wrmsr KernelGSBase. eax:edx=value, r8=pcb, [r8+0x48]=pcb->gs_base"""
s = s.replace(elif_anchor, elif_new, 1)

open("/root/ps5-1422/harness/boot/session_inject_v5.sh","w").write(s)
print("imgact probes added")
