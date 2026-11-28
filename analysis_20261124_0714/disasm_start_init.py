import struct

KERNEL = "/root/ps5-1422/kernel_raw_1422.bin"
BASE = 0xffffffff80000000

data = open(KERNEL, "rb").read()

# start_init references the "trying" string at file offset 0x540a3f
# Let's read a larger region around this to find the function boundaries
# and the kern_execve call

# Read 512 bytes starting 128 bytes before the lea rdi
start = 0x5409a0
end = start + 512
chunk = data[start:end]

print(f"Disassembly region: 0x{BASE+start:x} - 0x{BASE+end:x}")
print(f"Raw hex ({end-start} bytes):")
for i in range(0, len(chunk), 16):
    addr = BASE + start + i
    hexbytes = ' '.join(f'{b:02x}' for b in chunk[i:i+16])
    print(f"  {addr:016x}: {hexbytes}")

# Find all call (e8) instructions in this region
print("\nCall instructions:")
for i in range(len(chunk) - 5):
    if chunk[i] == 0xe8:
        disp = struct.unpack_from("<i", chunk, i+1)[0]
        call_va = BASE + start + i + 5 + disp
        file_off = start + i
        # Only show if the target is in the kernel range
        if 0xffffffff80000000 <= call_va <= 0xffffffff90000000:
            print(f"  0x{BASE+file_off:x}: call 0x{call_va:x} (disp={disp:#x})")

# Look for kern_execve string
kexec_str = data.find(b"kern_execve")
if kexec_str >= 0:
    print(f"\nkern_execve string at file offset 0x{kexec_str:x} (VA 0x{BASE+kexec_str:x})")

# Also look for exec_setregs
esr_str = data.find(b"exec_setregs")
if esr_str >= 0:
    print(f"exec_setregs string at file offset 0x{esr_str:x} (VA 0x{BASE+esr_str:x})")
