import struct
data = open("/tmp/v5ram.bin", "rb").read()

# In FreeBSD, exec_elf64_imgact checks for the ELF magic (7f454c46)
# Let's search for code that loads and compares the ELF magic

# The ELF magic bytes 7f 45 4c 46 (\x7fELF) as a 32-bit int is 0x464c457f
# In x86-64, the check is usually: cmp dword [reg], 0x464c457f
# Encoded as: 81 3? 7f 45 4c 46  (81 = cmp r/m32, imm32)

# Search for cmp [reg], 0x464c457f
magic = bytes([0x7f, 0x45, 0x4c, 0x46])
print("=== Searching for ELF magic comparisons ===")
hits = []
for off in range(len(data) - 6):
    # cmp [reg], imm32: 81 /7 reg/mem imm32 or 81 3? imm32
    if data[off] == 0x81 and data[off+2:off+6] == magic:
        modrm = data[off+1]
        reg = (modrm >> 3) & 7
        if reg == 7:  # /7 = cmp
            hits.append(off)
            fb = data[off:off+10]
            # Check if inside int3 fill
            is_int3 = off >= 0x210090 and off <= 0x4ffd3a
            print("  PA 0x%06x: %s %s" % (off, fb.hex(), "(INT3-FILL)" if is_int3 else ""))

print("\nFound %d ELF magic comparison(s)" % len(hits))

# Also search for the string "ELF64" or "elf64" which would be in the activator name
print("\n=== Searching for 'elf64' string ===")
for off in range(len(data) - 5):
    if data[off:off+5] == b'elf64':
        ctx = data[off:off+32]
        end = ctx.find(0)
        if end >= 0:
            ctx = ctx[:end]
        print("  PA 0x%06x: %r" % (off, ctx))

# Search for "ELF" in function name strings
print("\n=== Searching for 'ELF' near activator strings ===")
for off in range(len(data) - 3):
    if data[off:off+3] == b'ELF' and data[off+3:off+4] in (b'\x00', b'3', b'6', b' ', b'_'):
        ctx = data[max(0,off-20):off+40]
        # Find the start of the string (scan back for null)
        start = off
        while start > 0 and data[start-1] != 0:
            start -= 1
        s = data[start:off+40]
        end = s.find(0, off-start)
        if end >= 0:
            s = s[:end]
        if len(s) < 60:  # reasonable string length
            print("  PA 0x%06x: %r" % (start, s))

# Now let's look at the actual exec_elf64_imgact from FreeBSD source
# It typically starts by checking imgp->image_header for ELF magic
# In PS5's kernel, this function might still exist but just not be registered
# Let's find functions that reference the ELF magic 0x464c457f as an immediate

# Also check: the IMGELF breakpoint was at VA 0x8049acfb
# Let's look at what's there
print("\n=== Code at IMGELF breakpoint PA 0x49acfb ===")
fb = data[0x49acfb:0x49acfb+16]
print("  first16: %s" % fb.hex())
# And what's at the IMGELF function start (0x49ac00 based on earlier check)
print("  PA 0x49ac00 first16: %s" % data[0x49ac00:0x49ac00+16].hex())

# Let's also check 0x49ac00 more carefully - could this be the ELF handler?
# Disassemble it to see if it checks ELF magic
print("\n=== Disassembly context around IMGELF (0x49ac00) ===")
# Check if 0x49ac00 is part of a function that does ELF magic check
for off in range(0x49ac00, 0x49ad00):
    if data[off] == 0x81 and off + 6 <= len(data):
        if data[off+2:off+6] == magic:
            modrm = data[off+1]
            reg = (modrm >> 3) & 7
            if reg == 7:
                print("  ELF magic cmp at PA 0x%x (offset +0x%x from 0x49ac00)" % (off, off - 0x49ac00))

# Check broader context - the function at 0x49ac00 might call another function that checks magic
# 0x49acfb was our breakpoint - let's check around there
for off in range(0x49ac00, 0x49ae00):
    if data[off] == 0x81 and off + 6 <= len(data):
        if data[off+2:off+6] == magic:
            modrm = data[off+1]
            reg = (modrm >> 3) & 7
            if reg == 7:
                print("  ELF magic cmp at PA 0x%x" % off)
