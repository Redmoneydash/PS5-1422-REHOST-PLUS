import struct
data = open("/tmp/v5ram.bin", "rb").read()
base = 0x8ef1c0

for off in range(0x2000):
    b3 = data[base+off:base+off+3]
    b2 = data[base+off:base+off+2]
    if b3 == bytes([0x41, 0x89, 0xc7]):
        print("mov r15d,eax at +0x%x (PA 0x%x)" % (off, base+off))
    if b3 == bytes([0x41, 0xff, 0xd5]):
        print("call r13 at +0x%x (PA 0x%x)" % (off, base+off))
    if b3 == bytes([0x41, 0xff, 0xd4]):
        print("call r12 at +0x%x (PA 0x%x)" % (off, base+off))
    if b2 == bytes([0xff, 0xd0]):
        print("call rax at +0x%x (PA 0x%x)" % (off, base+off))
    if data[base+off:base+off+4] == bytes([0x44, 0x89, 0xf8, 0x48]):
        print("mov eax,r15d at +0x%x (PA 0x%x)" % (off, base+off))
    if data[base+off] == 0xe8:
        rel = struct.unpack_from("<i", data, base+off+1)[0]
        target = (base + off + 5 + rel) & 0xffffffff
        if 0x49a000 <= target <= 0x49b000:
            print("call to imgact area at +0x%x -> PA 0x%x" % (off, target))
