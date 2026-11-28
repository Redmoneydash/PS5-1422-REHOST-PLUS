#!/usr/bin/env python3
"""Bisect _exec_self_imgact to find which branch returns ENOEXEC (r15d=8).

The function at file 0x397f50 (VA 0xffffffff80597f50) is ~3000+ insns.
Default return is r15d=8 set at file 0x3980d3.
We need to find: (1) all CALL sites, (2) all conditional branches that lead
to the return with r15d=8, (3) the success path that clears r15d.
"""
import struct
from collections import defaultdict

data = open("/root/ps5-1422/kernel_raw_1422.bin", "rb").read()

BASE_VA = 0xffffffff80200000
FUNC_START = 0x397f50
# Scan until we find the function epilogue (ret or next function alignment)
# From notes: ~3000 insns, function string xrefs go to 0x5990fc
# Let's scan up to file 0x399200 (~5KB after start, should cover it)
FUNC_END = 0x399200

def va(off):
    return off + BASE_VA

print("=== _exec_self_imgact: file 0x%x - 0x%x (VA 0x%x - 0x%x) ===" % (
    FUNC_START, FUNC_END, va(FUNC_START), va(FUNC_END)))

# 1) Find all CALL rel32 (E8) instructions
print("\n--- CALL sites ---")
calls = []
for off in range(FUNC_START, FUNC_END):
    if data[off] == 0xe8:
        rel = struct.unpack_from('<i', data, off + 1)[0]
        target = (off + 5 + rel) & 0xffffffff
        if 0x200000 <= target <= 0x1200000:  # reasonable kernel range
            calls.append((off, target))
            print("  file 0x%06x (VA 0x%x): CALL 0x%06x (VA 0x%x)" % (
                off, va(off), target, va(target)))

print("\n%d CALL sites found" % len(calls))

# 2) Find where r15d is set (mov r15d, imm32 or xor r15d,r15d)
# mov r15d, 8 = 41 BF 08 00 00 00
# xor r15d, r15d = 45 31 FF
# mov r15d, 0 = 41 BF 00 00 00 00
print("\n--- r15d assignments ---")
for off in range(FUNC_START, FUNC_END - 6):
    # mov r15d, imm32: 41 BF xx xx xx xx
    if data[off] == 0x41 and data[off+1] == 0xbf:
        imm = struct.unpack_from('<I', data, off + 2)[0]
        print("  file 0x%06x (VA 0x%x): mov r15d, 0x%x (%d)" % (
            off, va(off), imm, imm))
    # xor r15d, r15d: 45 31 FF
    if data[off] == 0x45 and data[off+1] == 0x31 and data[off+2] == 0xff:
        print("  file 0x%06x (VA 0x%x): xor r15d, r15d (= 0, SUCCESS)" % (
            off, va(off)))
    # xor eax, eax then mov r15d, eax pattern
    # Also check: mov r15d, eax = 41 89 C7
    if data[off] == 0x41 and data[off+1] == 0x89 and data[off+2] == 0xc7:
        print("  file 0x%06x (VA 0x%x): mov r15d, eax" % (off, va(off)))

# 3) Find RET instructions (C3)
print("\n--- RET instructions ---")
for off in range(FUNC_START, FUNC_END):
    if data[off] == 0xc3:
        # Check if preceded by pop sequence (function epilogue)
        ctx = data[max(FUNC_START, off-20):off+1]
        # Simple check: is there a pop rbp (5D) nearby?
        if 0x5d in ctx[-8:]:
            print("  file 0x%06x (VA 0x%x): ret (epilogue)" % (off, va(off)))

# 4) Find the default r15d=8 set at 0x3980d3 and what branches reach it
print("\n--- Context around r15d=8 default (file 0x3980d3) ---")
for off in range(0x3980c0, 0x3980f0):
    b = data[off]
    if b == 0x41 and data[off+1] == 0xbf:
        imm = struct.unpack_from('<I', data, off + 2)[0]
        print("  0x%06x: mov r15d, 0x%x" % (off, imm))
    elif b == 0xe8:
        rel = struct.unpack_from('<i', data, off + 1)[0]
        target = (off + 5 + rel) & 0xffffffff
        print("  0x%06x: CALL 0x%06x" % (off, target))
    elif b in (0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0x7b, 0x7c, 0x7d, 0x7e, 0x7f):
        rel = struct.unpack_from('<b', data, off + 1)[0]
        target = off + 2 + rel
        jcc_names = {0x74:'je',0x75:'jne',0x76:'jbe',0x77:'ja',0x78:'js',0x79:'jns',
                     0x7c:'jl',0x7d:'jge',0x7e:'jle',0x7f:'jg'}
        print("  0x%06x: %s 0x%06x" % (off, jcc_names.get(b,'jcc'), target))
    elif b == 0x0f and data[off+1] in range(0x80, 0x90):
        rel = struct.unpack_from('<i', data, off + 2)[0]
        target = off + 6 + rel
        jcc_names = {0x84:'je',0x85:'jne',0x86:'jbe',0x87:'ja',0x88:'js',0x89:'jns',
                     0x8c:'jl',0x8d:'jge',0x8e:'jle',0x8f:'jg'}
        print("  0x%06x: %s 0x%06x (long)" % (off, jcc_names.get(data[off+1],'jcc'), target))

# 5) Find the early-exit branches - where does the function branch to the epilogue/return?
# The epilogue likely starts at the mov r15d,8 or at the pop sequence
# Let's look for all jmp/jcc that target the return area
print("\n--- Branches targeting return area (0x3980c0-0x399200) from within function ---")
ret_targets = defaultdict(list)
for off in range(FUNC_START, FUNC_END):
    b = data[off]
    target = None
    btype = None
    # Short jcc
    if b in range(0x70, 0x80):
        rel = struct.unpack_from('<b', data, off + 1)[0]
        target = off + 2 + rel
        btype = 'jcc_short'
    # Long jcc (0F 8x)
    elif b == 0x0f and off + 5 < FUNC_END and data[off+1] in range(0x80, 0x90):
        rel = struct.unpack_from('<i', data, off + 2)[0]
        target = off + 6 + rel
        btype = 'jcc_long'
    # JMP rel8
    elif b == 0xeb:
        rel = struct.unpack_from('<b', data, off + 1)[0]
        target = off + 2 + rel
        btype = 'jmp_short'
    # JMP rel32
    elif b == 0xe9:
        rel = struct.unpack_from('<i', data, off + 1)[0]
        target = off + 5 + rel
        btype = 'jmp_long'

    if target is not None and 0x3980c0 <= target <= 0x3980f0:
        ret_targets[target].append((off, btype))

for tgt in sorted(ret_targets.keys()):
    print("  Target 0x%06x (VA 0x%x):" % (tgt, va(tgt)))
    for src, bt in ret_targets[tgt]:
        print("    from 0x%06x (VA 0x%x) [%s]" % (src, va(src), bt))

# 6) Find early checks - the first few CALLs and their test/jcc patterns
print("\n--- First 10 CALLs with post-call test+branch ---")
for i, (off, target) in enumerate(calls[:10]):
    # After CALL (5 bytes), look for test eax,eax (85 C0) or cmp/test
    post = data[off+5:off+20]
    desc = "post: %s" % post[:8].hex()
    if post[0] == 0x85 and post[1] == 0xc0:
        desc = "test eax,eax -> "
        if post[2] in (0x74, 0x75, 0x0f):
            if post[2] == 0x74:
                rel = struct.unpack_from('<b', post, 3)[0]
                desc += "je 0x%x" % (off + 5 + 2 + rel + 1)
            elif post[2] == 0x75:
                rel = struct.unpack_from('<b', post, 3)[0]
                desc += "jne 0x%x" % (off + 5 + 2 + rel + 1)
            elif post[2] == 0x0f:
                rel = struct.unpack_from('<i', post, 4)[0]
                desc += "jcc_long 0x%x" % (off + 5 + 2 + 4 + rel + 2)
    print("  [%d] file 0x%06x CALL 0x%06x %s" % (i, off, target, desc))
