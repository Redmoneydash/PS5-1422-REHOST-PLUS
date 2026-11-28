import sys

data = open("/tmp/v5ram.bin", "rb").read()
start = 0x210090

# Check specific addresses
for addr in [0x2b1bc8, 0x2b8000, 0x2c0000, 0x300000, 0x350000, 0x400000, 0x450000, 0x460000, 0x4a0000]:
    chunk = data[addr:addr+16]
    ncc = sum(1 for b in chunk if b == 0xCC)
    print(f"  0x{addr:06x}: {ncc}/16 CC  {chunk[:8].hex()}")

# Find last CC in the region
last_cc = start
for off in range(start, min(0x500000, len(data))):
    if data[off] == 0xCC:
        last_cc = off

print(f"\nLast CC byte before 0x500000: 0x{last_cc:x}")

# Count total CC in [0x210090, last_cc+1)
total = sum(1 for b in data[start:last_cc+1] if b == 0xCC)
span = last_cc - start
print(f"INT3 fill span: 0x{start:x} - 0x{last_cc:x} ({span} bytes, {total} CC bytes, {total*100//span}% fill)")
