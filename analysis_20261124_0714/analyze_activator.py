import struct, sys
data = open("/tmp/v5ram.bin", "rb").read()

# PA 0x470500 has JMP rel32 instructions with CC padding
pa = 0x470500
print("=== PLT entries at PA 0x%x ===" % pa)
for i in range(8):
    off = pa + i*8
    b = data[off]
    if b == 0xe9:
        rel = struct.unpack_from('<i', data, off+1)[0]
        target = off + 5 + rel
        va_tgt = target + 0xffffffff80000000
        tb = data[target:target+4]
        is_cc = all(x == 0xCC for x in tb)
        label = "(INT3!)" if is_cc else "(real code)"
        print("  PA 0x%x: JMP -> PA 0x%x (VA 0x%016x) %s first4=%s" % (off, target, va_tgt, label, tb.hex()))
    elif b == 0xcc:
        pass
    else:
        print("  PA 0x%x: byte 0x%02x" % (off, b))

print()

# Activator node structure
node_pa = 0xc910d00
node = data[node_pa:node_pa+128]
print("=== Activator node at PA 0x%x ===" % node_pa)
target_va = 0xffffffff80470500
for i in range(0, 128, 8):
    val = struct.unpack_from('<Q', node, i)[0]
    marker = " ** HANDLER **" if val == target_va else ""
    print("  +0x%02x: 0x%016x%s" % (i, val, marker))

# In FreeBSD, struct execsw has:
# +0x00: int (*ex_imgact)(struct image_params *)
# That's the image activator function
# Check if +0x00 matches
val0 = struct.unpack_from('<Q', node, 0)[0]
print("\nNode +0x00 = 0x%016x" % val0)
if val0 == target_va:
    print("  -> This IS the image activator function pointer at +0x00")

# Now trace the JMP at 0x470500
# e9 eb1f7a00 means JMP to 0x470500+5+0x007a1feb = 0xC124F0
rel0 = struct.unpack_from('<i', data, 0x470500+1)[0]
real_target = 0x470500 + 5 + rel0
print("\n=== Real target of JMP at 0x470500 ===")
print("PA 0x%x (VA 0x%x)" % (real_target, real_target + 0xffffffff80000000))
tb = data[real_target:real_target+16]
print("First 16 bytes: %s" % tb.hex())
cc = sum(1 for b in tb if b == 0xCC)
print("CC count: %d/16" % cc)
if tb[0] == 0x55:
    print("Starts with PUSH RBP - real function prologue!")

# Check all 4 PLT JMPs
print("\n=== All PLT JMP targets ===")
for i in range(4):
    off = 0x470500 + i*8
    if data[off] == 0xe9:
        rel = struct.unpack_from('<i', data, off+1)[0]
        tgt = off + 5 + rel
        va = tgt + 0xffffffff80000000
        fb = data[tgt:tgt+8]
        print("PLT[%d] PA 0x%x -> PA 0x%x (VA 0x%x) first8=%s" % (i, off, tgt, va, fb.hex()))
