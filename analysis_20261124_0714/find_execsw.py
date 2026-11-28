import struct
data = open("/tmp/v5ram.bin", "rb").read()

# In FreeBSD, the image activator list is typically a TAILQ or SET.
# The list head is a global variable. In the PS5 kernel, it might be
# at a fixed address. Let's find it.

# From the disassembly: at kern_execve +0x5ad:
#   mov rax, [r12+0x40]
# r12 = proc structure. [r12+0x40] could be p_sysent or similar.
# After calling SDT probe, rax is tested; if 0 -> skip activator loop.
# But the SDT probe preserves rax when disabled.

# However, the real activator list might be loaded differently.
# Let me re-read the code more carefully.
# At +0x5e6: mov r14, rax ; r14 = the return value
# At +0x5f7: mov r12, [r14+0x40] ; r12 = head of activator list

# Wait - r14 at that point might not be the proc struct.
# Let me trace:
# After SDT probe returns, rax could be from [r12_old+0x40]
# Then at +0x5e6: mov r14, rax -> r14 = rax
# At +0x5f7: mov r12, [r14+0x40] -> r12 = [rax+0x40]

# But what is rax? If SDT probe disabled (preserves rax):
#   rax = [r12_old+0x40] where r12_old = proc at that point
# Then r14 = [proc+0x40]
# Then r12 = [[proc+0x40]+0x40]

# This is getting complex. Let me look at the actual bytes more carefully.

# The key instruction at kern_execve +0x533 (call to 0x545580 = uma_zalloc?)
# returns rax = allocated struct. This struct IS imgp.
# Then at +0x540: mov r15, rax -> r15 = imgp
# Then at +0x596: mov [r15], r12 -> imgp->proc = r12 (proc struct)
# Then at +0x5ad: mov rax, [r12+0x40] -> rax = [proc+0x40]
# Then at +0x5c3: mov [rbp-0x2d8], rax -> save to stack
# Then call SDT probe (rax preserved if disabled)
# Then at +0x5cf: mov [rbp-0x2a8], r15 -> save imgp
# Then at +0x5dd: test rax, rax -> test [proc+0x40]
# If rax != 0:
#   At +0x5e6: mov r14, rax -> r14 = [proc+0x40]
#   At +0x5e9: mov eax, [rax+0xc] -> eax = [proc+0x40]+0xc
#   This is a refcount: lea ecx,[eax+1]; mov [r14+0xc], ecx
#   At +0x5f7: mov r12, [r14+0x40] -> r12 = [[proc+0x40]+0x40]
#   This is the activator list head!

# So the structure is:
# proc+0x40 -> some struct (let's call it exec_manager?)
# exec_manager+0x40 -> activator list head (linked list)

# The exec_manager is NOT NULL-checked; it's always expected to exist.
# But the activator list (r12 from [exec_manager+0x40]) could be NULL.

# In FreeBSD, [proc+0x40] is p_sysent (struct sysentvec *).
# sysentvec+0x40 would be a field in the sysent vector table.
# The sysentvec contains pointers to signal handlers, exec funcs, etc.
# sysentvec->sv_imgact_try or similar might be at +0x40.

# Let me search for the global sysent vector. In FreeBSD:
# static struct sysentvec elf64_freebsd_sysvec = { ... }
# This is a large static struct typically in the data section.

# The simplest approach: search the memory dump for the ELF activator
# function pointer. If we can find it in a list, we know the list exists.

# The image activator at 0x49ac00 might be the ELF handler.
# Its function pointer (for the exec_new_vmspace or similar) would be
# stored in the activator list entry at [entry+0x28].

# Search for 0x49ac00 as a pointer value in memory
target = 0x49ac00
target_va = target + 0xffffffff80000000
target_bytes = struct.pack("<Q", target_va)

print("Searching for VA 0x%x as pointer..." % target_va)
found = []
for off in range(0, min(len(data), 0x10000000), 8):
    if data[off:off+8] == target_bytes:
        found.append(off)
        if len(found) >= 20:
            break

for f in found:
    print("  Found at PA 0x%x (VA 0x%x)" % (f, f + 0xffffffff80000000))

# Also search for other exec-related addresses
print("\nSearching for VA 0x808ef1c0 (kern_execve) as pointer...")
target2 = struct.pack("<Q", 0xffffffff808ef1c0)
for off in range(0, min(len(data), 0x10000000), 8):
    if data[off:off+8] == target2:
        print("  Found at PA 0x%x" % off)

# Search for the sysentvec struct by looking for sv_size field patterns
# In FreeBSD, struct sysentvec has sv_size as first field (int)
# For a 64-bit FreeBSD with syscall table, sv_size is typically around 500-600
print("\nSearching for image_activator list entries...")
print("Looking for pointers to 0x49ac00 region (ELF handler)...")
# The handler might start at different offsets
for base in [0x49a000, 0x49ac00, 0x49aa00, 0x49ab00]:
    va = base + 0xffffffff80000000
    vb = struct.pack("<Q", va)
    for off in range(0, min(len(data), 0x10000000), 8):
        if data[off:off+8] == vb:
            print("  0x%x (VA 0x%x) -> PA 0x%x" % (base, va, off))
            # dump surrounding context
            ctx = data[off-0x20:off+0x30]
            print("    context: %s" % ctx.hex())
            break
