#!/usr/bin/env python3
"""Trace the early-check function at 0x3957a0 and the first return path.
Also use capstone for real disassembly of the critical sections."""
import struct, sys
try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    HAS_CAPSTONE = True
except ImportError:
    HAS_CAPSTONE = False
    print("WARNING: capstone not installed, using raw hex")

data = open("/root/ps5-1422/kernel_raw_1422.bin", "rb").read()
BASE_VA = 0xffffffff80200000

def va(off): return off + BASE_VA
def pa(v): return v - BASE_VA

def disasm(start_off, count=40, label=""):
    if label:
        print("\n=== %s (file 0x%x, VA 0x%x) ===" % (label, start_off, va(start_off)))
    if HAS_CAPSTONE:
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        code = data[start_off:start_off+count*15]
        n = 0
        for insn in md.disasm(code, va(start_off)):
            print("  0x%x: %s %s" % (insn.address, insn.mnemonic, insn.op_str))
            n += 1
            if n >= count: break
            if insn.mnemonic == 'ret': break
    else:
        for i in range(0, min(count*8, 200), 8):
            off = start_off + i
            print("  file 0x%06x: %s" % (off, data[off:off+8].hex()))

# 1) Disassemble the early check function at 0x3957a0
disasm(0x3957a0, 60, "early_check @ 0x3957a0 (called first by _exec_self_imgact)")

# 2) Disassemble the _exec_self_imgact entry and first branch
disasm(0x397f50, 30, "_exec_self_imgact entry")

# 3) The r15d=8 default area and the branch to epilogue
disasm(0x3980c0, 20, "r15d=8 default area")

# 4) The first epilogue at 0x3980e7
disasm(0x3980e7, 15, "first epilogue (early return)")

# 5) The call 0x63c940 (pager/self helper) + its branch on failure
# This is the first call that checks eax and jumps to error path
disasm(0x398060, 20, "call 0x63c940 + error check")

# 6) Disassemble around the SUCCESS path at 0x39831b
disasm(0x398300, 20, "SUCCESS path (xor r15d,r15d)")

# 7) The second epilogue at 0x3991a0
disasm(0x3991a0, 20, "second epilogue")

# 8) The 0x398110 call (0x63d3b0) + test + je
disasm(0x398108, 25, "call 0x63d3b0 + je path")

# 9) What sets up imgp->entry_addr?  Search for writes to [rbx+offset]
# or [r13+offset] where the value is a user VA (small, like 0x400xxx)
# In FreeBSD, imgp is typically passed as the second argument (rsi)
# and kept in a saved register. Let's look at what register holds imgp.
# From ACTDSP notes: rsi=imgp at the activator call
# _exec_self_imgact(imgp) - single argument, so rdi=imgp
print("\n=== Searching for imgp register (rdi on entry) ===")
# At function entry, rdi is saved to some callee-saved register
# The push sequence + mov pattern reveals which
entry_bytes = data[0x397f50:0x397f50+40]
print("Entry bytes: %s" % entry_bytes.hex())
# Typical: push rbp; mov rbp,rsp; push r15..r12; sub rsp; mov r13,rdi (save imgp)
if HAS_CAPSTONE:
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    for insn in md.disasm(entry_bytes, va(0x397f50)):
        if 'rdi' in insn.op_str and insn.mnemonic == 'mov':
            print("  FOUND: %s %s @ VA 0x%x -- imgp saved here" % (
                insn.mnemonic, insn.op_str, insn.address))
            break

# 10) Search for string references that reveal error messages
print("\n=== String references in _exec_self_imgact range ===")
# Search for lea rdi, [rip+offset] patterns that point to string data
for off in range(0x397f50, 0x399200 - 7):
    # lea rdi, [rip+offset]: 48 8D 3D xx xx xx xx
    if data[off] == 0x48 and data[off+1] == 0x8d and data[off+2] == 0x3d:
        rel = struct.unpack_from('<i', data, off + 3)[0]
        target = off + 7 + rel
        if 0 < target < len(data):
            # Check if target points to printable ASCII
            s = data[target:target+80]
            end = s.find(0)
            if end > 0:
                s = s[:end]
                if all(32 <= b < 127 for b in s) and len(s) > 3:
                    print("  file 0x%06x: lea rdi, [0x%x] -> \"%s\"" % (
                        off, target, s.decode('ascii')))
    # Also check lea rsi (logging second arg)
    if data[off] == 0x48 and data[off+1] == 0x8d and data[off+2] == 0x35:
        rel = struct.unpack_from('<i', data, off + 3)[0]
        target = off + 7 + rel
        if 0 < target < len(data):
            s = data[target:target+80]
            end = s.find(0)
            if end > 0:
                s = s[:end]
                if all(32 <= b < 127 for b in s) and len(s) > 3:
                    print("  file 0x%06x: lea rsi, [0x%x] -> \"%s\"" % (
                        off, target, s.decode('ascii')))
