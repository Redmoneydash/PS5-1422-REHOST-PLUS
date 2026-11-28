import struct
data = open("/tmp/v5ram.bin", "rb").read()

# The activator node's linked list has NEXT at +0x00 = NULL
# Only 1 activator: the SELF handler at PLT 0x470500 -> 0xC124F0
# It rejects our ELF-patched binary and returns 1
# No ELF activator exists in the kernel

# CFI check on handler:
# cfi_base = VA 0xffffffff80470560 (from lea rip-relative at ACTDSP+0x73)
# Valid handler range: distance = cfi_base - handler, must be 8-aligned and <= 0x210
# So handler must be in VA [0xffffffff80470350, 0xffffffff80470560]

# The PLT at PA [0x470350, 0x470560] has 66 entries, each 8 bytes
# PLT[0] at PA 0x470350, PLT[n] at PA 0x470350 + n*8

# Our handler is at PA 0x470500 = PLT[(0x470500-0x470350)/8] = PLT[54]

# PLAN:
# 1. Write a trampoline at PA 0x210200 (int3-fill RX region)
#    that does minimal ELF loading and returns 0
# 2. Modify PLT entry at PA 0x470500 to JMP to trampoline
# 3. The CFI check passes because we're modifying the JMP target, not the PLT address

# But what does the trampoline ACTUALLY need to do?
# At minimum: set imgp->entry_addr, create vmspace, map the ELF page

# Let's figure out FreeBSD imgp structure by looking at how kern_execve uses it

# The activator call is: handler(rdi=0, rsi=imgp, rdx=&result_code)
# rdi is [node+0x18] which is 0
# rsi is imgp
# rdx is &[rbp-0x184]

# After the activator loop exits with [rbp-0x184]==0, kern_execve continues at +0xEA5
# Let me find what it accesses in imgp

# First, let's find exec_new_vmspace
# It's likely called by the SELF handler (0xC124F0)
# Let me search for CALL instructions within the SELF handler that call known functions

print("=== SELF handler at PA 0xC124F0 - first 0x200 bytes CALL targets ===")
for off in range(0xC124F0, 0xC124F0 + 0x400):
    if data[off] == 0xe8:  # CALL rel32
        rel = struct.unpack_from('<i', data, off+1)[0]
        target = (off + 5 + rel) & 0xffffffff
        # Only show targets in reasonable kernel range
        if 0x200000 < target < 0x1000000:
            print("  PA 0x%x: CALL 0x%x (VA 0x%x)" % (off, target, target + 0xffffffff80000000))

# Let's also check what function does exec_new_vmspace
# In FreeBSD, exec_new_vmspace is typically in kern/kern_exec.c
# It creates a new vm space and maps the executable
# Let's search for the string "exec_new_vmspace" or just "vmspace" in the kernel
print()
print("=== Searching for 'exec_new_vmspace' string ===")
needle = b'exec_new_vmspace'
off = 0
while True:
    off = data.find(needle, off)
    if off == -1 or off > 0x2000000:
        break
    ctx = data[off:off+40]
    end = ctx.find(0)
    if end >= 0:
        ctx = ctx[:end]
    print("  PA 0x%x: %r" % (off, ctx))
    off += 1

# Let's check what kern_execve accesses after the activator succeeds
# Post-activator success path starts at PA 0x8ef1c0 + 0xEA5 = 0x8EFC65
print()
print("=== kern_execve success path (PA 0x8EFC65+) ===")
# Just check the first few instructions
for i in range(0, 100, 1):
    pa = 0x8EFC65 + i
    if data[pa] == 0xe8:
        rel = struct.unpack_from('<i', data, pa+1)[0]
        target = (pa + 5 + rel) & 0xffffffff
        if target < 0x10000000:
            print("  PA 0x%x: CALL 0x%x" % (pa, target))
