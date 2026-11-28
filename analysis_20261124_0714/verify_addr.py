import struct
data = open("/root/ps5-1422/kernel_raw_1422.bin", "rb").read()

# Verify: file offset 0x540b63 should be e8 (call opcode)
off = 0x540b63
print(f"Byte at 0x{off:x}: 0x{data[off]:02x}")
print(f"Bytes at 0x{off:x}: {data[off:off+5].hex()}")

# Find "start_init: trying" string
trying_str = data.find(b"start_init: trying %")
print(f"\nstart_init string at file offset 0x{trying_str:x}")

# Find lea rdi xref to it
for i in range(0x540900, 0x540c00):
    if data[i] == 0x48 and data[i+1] == 0x8d and data[i+2] == 0x3d:
        disp = struct.unpack_from('<i', data, i+3)[0]
        target = i + 7 + disp
        if target == trying_str:
            print(f"lea rdi at file offset 0x{i:x} (VA 0x{0xffffffff80000000+i:x})")
            print(f"\nContext (file offsets):")
            for j in range(i-16, min(i+96, len(data)), 16):
                hexb = ' '.join(f'{data[k]:02x}' for k in range(j, min(j+16, len(data))))
                print(f"  0x{j:06x}: {hexb}")
            break

# Also check: is the kernel loaded at VA 0xffffffff80000000?
# Check ELF header of kernel_raw (if it has one)
if data[:4] == b'\x7fELF':
    print("\nkernel_raw has ELF header")
    e_entry = struct.unpack_from('<Q', data, 24)[0]
    print(f"  entry: 0x{e_entry:x}")
elif data[0x10000:0x10004] == b'\x7fELF':
    print("\nkernel_raw has ELF header at 0x10000")
    e_entry = struct.unpack_from('<Q', data, 0x10000+24)[0]
    print(f"  entry: 0x{e_entry:x}")
else:
    print(f"\nkernel_raw starts with: {data[:16].hex()}")
    # Check the KASLR slide or base address
    # Look for the TEXT_BASE pattern
    text_base_str = data.find(b"kernbase")
    if text_base_str >= 0:
        print(f"kernbase string at 0x{text_base_str:x}")
