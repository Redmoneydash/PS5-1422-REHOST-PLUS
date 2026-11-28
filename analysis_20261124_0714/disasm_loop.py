import struct
data = open("/tmp/v5ram.bin", "rb").read()

# kern_execve is at PA 0x8ef1c0 (VA 0x808ef1c0)
# ACTDSP is at VA 0x808ef7dc = PA 0x8ef7dc (call rbx)
# ACTSKP is at VA 0x808ef8af = PA 0x8ef8af
# ACTCHK is at VA 0x808ef79d = PA 0x8ef79d (test rax,rax)

base = 0x8ef1c0
# Dump the loop region: from ACTCHK to ACTSKP
# ACTCHK = 0x8ef79d (offset +0x5dd from base)
# ACTDSP = 0x8ef7dc (offset +0x61c)
# ACTSKP = 0x8ef8af (offset +0x6ef)

start = 0x8ef79d
end = 0x8ef8c0

print("=== kern_execve loop region PA 0x%x - 0x%x ===" % (start, end))
print("=== (offsets from kern_execve base 0x%x) ===" % base)
print()

# Dump raw hex with labels
labels = {
    0x8ef79d: "ACTCHK (test rax,rax)",
    0x8ef7dc: "ACTDSP (call rbx)",
    0x8ef8af: "ACTSKP",
}

off = start
while off < end:
    label = labels.get(off, "")
    if label:
        print("  ; --- %s ---" % label)

    b = data[off]

    # Simple x86-64 decode for readability
    chunk = data[off:off+15]
    hexs = " ".join("%02x" % x for x in chunk[:8])

    # Try to identify common instructions
    desc = ""
    if chunk[0] == 0x48 and chunk[1] == 0x85 and chunk[2] == 0xc0:
        desc = "test rax,rax"
        size = 3
    elif chunk[0] == 0x0f and chunk[1] == 0x84:
        rel = struct.unpack_from('<i', chunk, 2)[0]
        tgt = off + 6 + rel
        desc = "je 0x%x (+0x%x)" % (tgt, tgt - base)
        size = 6
    elif chunk[0] == 0x0f and chunk[1] == 0x85:
        rel = struct.unpack_from('<i', chunk, 2)[0]
        tgt = off + 6 + rel
        desc = "jne 0x%x (+0x%x)" % (tgt, tgt - base)
        size = 6
    elif chunk[0] == 0x74:
        rel = struct.unpack_from('<b', chunk, 1)[0]
        tgt = off + 2 + rel
        desc = "je short 0x%x (+0x%x)" % (tgt, tgt - base)
        size = 2
    elif chunk[0] == 0x75:
        rel = struct.unpack_from('<b', chunk, 1)[0]
        tgt = off + 2 + rel
        desc = "jne short 0x%x (+0x%x)" % (tgt, tgt - base)
        size = 2
    elif chunk[0] == 0xeb:
        rel = struct.unpack_from('<b', chunk, 1)[0]
        tgt = off + 2 + rel
        desc = "jmp short 0x%x (+0x%x)" % (tgt, tgt - base)
        size = 2
    elif chunk[0] == 0xe9:
        rel = struct.unpack_from('<i', chunk, 1)[0]
        tgt = off + 5 + rel
        desc = "jmp 0x%x (+0x%x)" % (tgt, tgt - base)
        size = 5
    elif chunk[0] == 0xe8:
        rel = struct.unpack_from('<i', chunk, 1)[0]
        tgt = off + 5 + rel
        desc = "call 0x%x" % tgt
        size = 5
    elif chunk[0:2] == bytes([0xff, 0xd3]):
        desc = "call rbx"
        size = 2
    elif chunk[0:3] == bytes([0x49, 0x8b, 0x1c]):
        desc = "mov rbx,[r12+...]"
        size = 4
    elif chunk[0:2] == bytes([0x41, 0x89]):
        desc = "mov r?d,eax"
        size = 3
    elif chunk[0:3] == bytes([0x44, 0x89, 0xf8]):
        desc = "mov eax,r15d"
        size = 3
    elif chunk[0:3] == bytes([0x4d, 0x8b, 0x64]):
        desc = "mov r12,[r12+disp8]"
        size = 4
    elif chunk[0:3] == bytes([0x49, 0x83, 0xfc]):
        desc = "cmp r12,imm8"
        size = 4
    elif chunk[0:3] == bytes([0x4d, 0x85, 0xe4]):
        desc = "test r12,r12"
        size = 3
    else:
        desc = ""
        size = 1  # advance by 1 for unknown

    if desc:
        print("  0x%06x (+0x%03x): %-24s  %s" % (off, off - base, hexs, desc))
    else:
        print("  0x%06x (+0x%03x): %-24s" % (off, off - base, hexs))

    off += size
    if off - start > 300:
        break
