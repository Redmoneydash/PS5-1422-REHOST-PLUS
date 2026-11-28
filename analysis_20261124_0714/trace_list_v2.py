import struct
data = open("/tmp/v5ram.bin", "rb").read()

physmap_base = 0xffffafe100000000

def va_to_pa(va):
    if va >= 0xffffffff80000000:
        return va - 0xffffffff80000000
    if va >= physmap_base:
        return va - physmap_base
    return va

# From disassembly:
# r14 = sysentvec (from proc+0x40)
# r12 = [r14+0x40] = first node
# node+0x00 = next pointer (mov r12,[r12])
# node+0x10 = flag/priority (cmp [r12+0x10], -1)
# node+0x18 = rdi (some ptr passed to handler)
# node+0x28 = handler function pointer (mov rbx,[r12+0x28])

sv_pa = 0xc9c4d80  # sysentvec PA
first_node = struct.unpack_from('<Q', data, sv_pa + 0x40)[0]
print("sysentvec PA=0x%x, +0x40 (first node)=0x%016x" % (sv_pa, first_node))

node_va = first_node
print("\n=== Activator list (next at +0x00) ===")
visited = set()
for idx in range(20):
    if node_va == 0 or node_va in visited:
        print("END (null or cycle)")
        break
    visited.add(node_va)
    node_pa = va_to_pa(node_va)
    if node_pa >= len(data) or node_pa < 0:
        print("Node %d: VA 0x%x PA 0x%x OUT OF RANGE" % (idx, node_va, node_pa))
        break

    next_ptr = struct.unpack_from('<Q', data, node_pa + 0x00)[0]
    flag = struct.unpack_from('<i', data, node_pa + 0x10)[0]  # signed int
    rdi_val = struct.unpack_from('<Q', data, node_pa + 0x18)[0]
    handler = struct.unpack_from('<Q', data, node_pa + 0x28)[0]

    handler_pa = va_to_pa(handler) if handler else 0
    handler_info = ""
    if handler_pa and handler_pa < len(data):
        fb = data[handler_pa:handler_pa+5]
        if fb[0] == 0xe9:
            rel = struct.unpack_from('<i', fb, 1)[0]
            tgt_pa = handler_pa + 5 + rel
            tgt_fb = data[tgt_pa:tgt_pa+4]
            handler_info = "JMP->0x%x (%s)" % (tgt_pa, tgt_fb.hex())
        else:
            handler_info = "first5=%s" % fb.hex()

    # CFI check: lea rax,[rip+0xffffffffffb80d49] at PA 0x8ef810
    # rip at that point = 0x8ef817 (after the 7-byte lea)
    # cfi_base = 0x8ef817 + 0xffffffffffb80d49 = overflow -> 0x8ef817 - 0x47f2b7 = 0x470560
    # Actually let me compute: 0xffffffffffb80d49 is a negative offset
    # In 64-bit: 0xffffffffffb80d49 = -(0x47f2b7)
    # So cfi_base VA = (0x808ef817 - 0x47f2b7) = 0x80470560 (kernel VA)
    # Wait that's PA. VA = 0xffffffff80470560? No.
    # The rip is a VA: 0xffffffff808ef817 (the instruction at PA 0x8ef817, in kernel high half)
    # cfi_base = 0xffffffff808ef817 + 0xffffffffffb80d49 = wraps around
    # = 0xffffffff808ef817 - 0x47f2b7 = 0xffffffff80470560? Let me check:
    # 0x808ef817 - 0x47f2b7 = 0x80470560. VA = 0xffffffff80470560

    cfi_base_va = 0xffffffff80470560  # from the lea
    if handler:
        cfi_dist = (cfi_base_va - handler) & 0xffffffffffffffff
        cfi_rot = ((cfi_dist >> 3) | (cfi_dist << 61)) & 0xffffffffffffffff
        cfi_pass = cfi_rot <= 0x42
        handler_info += " CFI=%s (dist=0x%x rot=0x%x)" % ("PASS" if cfi_pass else "FAIL", cfi_dist, cfi_rot)

    print("Node %d: VA 0x%016x PA 0x%x" % (idx, node_va, node_pa))
    print("  next(+0x00)=0x%016x flag(+0x10)=%d handler(+0x28)=0x%016x" % (next_ptr, flag, handler))
    print("  rdi(+0x18)=0x%016x %s" % (rdi_val, handler_info))

    node_va = next_ptr

# Also check: at ACTDSP r12=0xffffafe10c910d00
# After call rbx: mov r12,[r12] = [0xc910d00+0x00]
print("\n=== After first call: r12 = [0xc910d00] ===")
next_after_first = struct.unpack_from('<Q', data, 0xc910d00)[0]
print("next = 0x%016x" % next_after_first)
if next_after_first == 0:
    print("-> NULL! Loop would exit after first handler!")
    print("This means: only ONE activator in the list!")
    print("The SELF activator at 0x80470500 (->0x80C124F0) rejects our ELF,")
    print("and there's NO ELF activator registered. kern_execve returns ENOEXEC.")
