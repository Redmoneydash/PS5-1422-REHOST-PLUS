import struct

KERNEL = "/root/ps5-1422/kernel_raw_1422.bin"
STR_OFF = 0x12c0f70
BASE = 0xffffffff80000000

data = open(KERNEL, "rb").read()
str_va = BASE + STR_OFF
print(f"String VA: 0x{str_va:x}")

# Search for lea rdi, [rip+disp32] pointing to the string
# 48 8d 3d XX XX XX XX
found = []
for i in range(len(data) - 7):
    if data[i] == 0x48 and data[i+1] == 0x8d and data[i+2] == 0x3d:
        disp = struct.unpack_from("<i", data, i+3)[0]
        target_off = i + 7 + disp
        if target_off == STR_OFF:
            va = BASE + i
            found.append((i, va))
            print(f"LEA RDI xref at offset 0x{i:x} (VA 0x{va:x})")
            # Show surrounding context
            start = max(0, i - 32)
            ctx = data[start:i+32]
            print(f"  bytes[-32..+32]: {ctx.hex()}")

# Also check lea rsi (48 8d 35)
for i in range(len(data) - 7):
    if data[i] == 0x48 and data[i+1] == 0x8d and data[i+2] == 0x35:
        disp = struct.unpack_from("<i", data, i+3)[0]
        target_off = i + 7 + disp
        if target_off == STR_OFF:
            va = BASE + i
            found.append((i, va))
            print(f"LEA RSI xref at offset 0x{i:x} (VA 0x{va:x})")

if not found:
    print("No xrefs found via LEA. Try different patterns.")
    # Try lea with different register encodings
    for reg_byte in [0x05, 0x0d, 0x15, 0x1d, 0x25, 0x2d, 0x35, 0x3d]:
        for i in range(len(data) - 7):
            if data[i] == 0x48 and data[i+1] == 0x8d and data[i+2] == reg_byte:
                disp = struct.unpack_from("<i", data, i+3)[0]
                target_off = i + 7 + disp
                if target_off == STR_OFF:
                    va = BASE + i
                    reg_names = {0x05: "rax", 0x0d: "rcx", 0x15: "rdx", 0x1d: "rbx", 0x25: "rsp", 0x2d: "rbp", 0x35: "rsi", 0x3d: "rdi"}
                    rn = reg_names.get(reg_byte, f"r{reg_byte:02x}")
                    print(f"LEA {rn} xref at offset 0x{i:x} (VA 0x{va:x})")
