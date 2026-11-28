data = open("/tmp/v5ram.bin", "rb").read()

print("Function at PA 0x94c060 (VA 0x8094c060):")
print("  First 32 bytes:", data[0x94c060:0x94c060+32].hex())

# String pointer: lea rdi, [rip+0xcafcb2] at PA 0x8ef772
# next_ip = 0x8ef779, target = 0x8ef779 + 0xcafcb2 = 0x159f42b
target = 0x8ef779 + 0xcafcb2
print("\nString at PA 0x%x:" % target)
s = data[target:target+64]
end = s.find(0)
if end >= 0:
    s = s[:end]
print("  %r" % s)

# Check if 0x94c060 is in int3 fill region
cc_count = sum(1 for b in data[0x94c060:0x94c060+32] if b == 0xCC)
print("\nCC count in first 32 bytes: %d/32" % cc_count)

# Disassemble first few bytes of 0x94c060
# 55 = push rbp, 48 89 e5 = mov rbp rsp
fb = data[0x94c060:0x94c060+4]
if fb[0] == 0x55:
    print("Starts with push rbp - real function")
elif fb[0] == 0xCC:
    print("STARTS WITH INT3 - FUNCTION IS IN INT3 FILL!")
else:
    print("Starts with 0x%02x" % fb[0])
