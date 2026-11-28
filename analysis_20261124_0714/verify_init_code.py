#!/usr/bin/env python3
"""Verify the mini-init code layout and lea displacement."""
import struct

code = []
# -- write(1, msg, 11) = syscall 4 --
code += [0x48,0xC7,0xC7, 0x01,0x00,0x00,0x00]        # mov rdi, 1
code += [0x48,0x8D,0x35, 0x24,0x00,0x00,0x00]        # lea rsi, [rip+PLACEHOLDER]
code += [0x48,0xC7,0xC2, 0x0B,0x00,0x00,0x00]        # mov rdx, 11
code += [0x48,0xC7,0xC0, 0x04,0x00,0x00,0x00]        # mov rax, 4
code += [0x0F,0x05]                                    # syscall
code += [0x49,0x89,0xC6]                               # mov r14, rax
# -- getpid() = syscall 20 --
code += [0x48,0xC7,0xC0, 0x14,0x00,0x00,0x00]        # mov rax, 20
code += [0x0F,0x05]                                    # syscall
code += [0x49,0x89,0xC7]                               # mov r15, rax
# -- marker + trap --
code += [0x48,0xC7,0xC3, 0x37,0x13,0x00,0x00]        # mov rbx, 0x1337
code += [0xCC]                                         # int3
code += [0xEB,0xFE]                                    # jmp $
# -- string --
code += list(b'INIT ALIVE\n')

print("Total code length: %d bytes" % len(code))

# The lea rsi, [rip+disp] is at offset 0x07 in the code array
# lea instruction bytes: 48 8D 35 [4-byte disp]
# lea starts at offset 7
# lea is 7 bytes long
# rip after lea = base + 7 + 7 = base + 14 = base + 0x0e
lea_start = 7
lea_end = lea_start + 7  # offset 14 = 0x0e

# String starts at offset len(code) - 11
msg_offset = len(code) - 11
print("lea instruction at offset: 0x%x - 0x%x" % (lea_start, lea_end - 1))
print("rip after lea (relative to base): 0x%x" % lea_end)
print("String at offset: 0x%x" % msg_offset)

# displacement = target - rip_after_lea
disp = msg_offset - lea_end
print("Required lea displacement: 0x%x (%d)" % (disp & 0xffffffff, disp))

# Now apply the fix
code_ba = bytearray(code)
struct.pack_into('<i', code_ba, lea_start + 3, disp)

# Verify by disassembling with known offsets
base_va = 0x400078
print("\n=== Code layout at VA 0x%x ===" % base_va)
offsets = [
    (0, 7, "mov rdi, 1"),
    (7, 7, "lea rsi, [rip+0x%x]" % disp),
    (14, 7, "mov rdx, 11"),
    (21, 7, "mov rax, 4 (SYS_write)"),
    (28, 2, "syscall"),
    (30, 3, "mov r14, rax"),
    (33, 7, "mov rax, 20 (SYS_getpid)"),
    (40, 2, "syscall"),
    (42, 3, "mov r15, rax"),
    (45, 7, "mov rbx, 0x1337"),
    (52, 1, "int3"),
    (53, 2, "jmp $"),
    (55, 11, '"INIT ALIVE\\n"'),
]

for off, size, desc in offsets:
    va = base_va + off
    hexbytes = bytes(code_ba[off:off+size]).hex()
    print("  VA 0x%06x (+0x%02x): %-20s  %s" % (va, off, hexbytes, desc))

# Verify lea target
lea_rip_va = base_va + lea_end
lea_target_va = lea_rip_va + disp
print("\nlea rip = VA 0x%x" % lea_rip_va)
print("lea target = VA 0x%x" % lea_target_va)
print("String at VA 0x%x" % (base_va + msg_offset))
print("Match: %s" % (lea_target_va == base_va + msg_offset))

# Final bytes
print("\nFinal code bytes (%d): %s" % (len(code_ba), bytes(code_ba).hex()))
