import struct
data = open("/tmp/v5ram.bin", "rb").read()

# The activator list is a linked list starting from sysentvec+0x40
# sysentvec at PA 0xc9c4d80 (from ACTCHK: rax=0xffffafe10c9c4d80, physmap base=0xffffafe100000000)
# sysentvec+0x40 = head pointer
sv_pa = 0xc9c4d80
head_ptr = struct.unpack_from('<Q', data, sv_pa + 0x40)[0]
print("sysentvec+0x40 (list head) = 0x%016x" % head_ptr)

# But this points to the first node at 0xffffafe10c910d00
# PA = 0xc910d00
# The node structure seems to be:
# +0x00: ??? (0 for first node)
# +0x08: back-pointer?
# +0x10: priority (0x2710 = 10000)
# +0x18: ???
# +0x20: some VA
# +0x28: handler function pointer
# +0x30-0x38: ???
# +0x40: next node pointer

# FreeBSD execsw/imgact structure:
# In FreeBSD, the image activator list is TAILQ_HEAD(execlist, execsw)
# struct execsw {
#   int (*ex_imgact)(struct image_params *);  // +0x00
#   const char *ex_name;  // +0x08
#   TAILQ_ENTRY(execsw) ex_list;  // +0x10 (tqe_next, tqe_prev)
# }
# But PS5 may have modified this.

# Looking at the node data more carefully:
# +0x00: 0 (not the handler)
# +0x28: handler (confirmed from ACTDSP rbx)
# This doesn't match standard FreeBSD execsw.

# Let's trace the linked list
# The node at +0x40 has 0xffffafe10c911640 and +0x48 has 0xffffafe10c912640
# These look like forward/backward TAILQ pointers

physmap_base = 0xffffafe100000000

def va_to_pa(va):
    if va >= 0xffffffff80000000:
        return va - 0xffffffff80000000
    if va >= physmap_base:
        return va - physmap_base
    return va

# Trace nodes from head
node_va = head_ptr
print("\n=== Activator linked list ===")
visited = set()
for idx in range(20):
    if node_va == 0 or node_va in visited:
        print("END (null or cycle)")
        break
    visited.add(node_va)
    node_pa = va_to_pa(node_va)
    if node_pa >= len(data):
        print("Node %d: VA 0x%x PA 0x%x OUT OF RANGE" % (idx, node_va, node_pa))
        break
    nd = data[node_pa:node_pa+128]

    # Try to find the handler - we know first node has it at +0x28
    handler = struct.unpack_from('<Q', nd, 0x28)[0]
    next_ptr = struct.unpack_from('<Q', nd, 0x40)[0]
    priority = struct.unpack_from('<Q', nd, 0x10)[0]

    # Check if handler is a valid PLT entry
    handler_pa = va_to_pa(handler) if handler >= 0xffffffff80000000 else 0
    handler_first = data[handler_pa:handler_pa+5].hex() if handler_pa and handler_pa < len(data) else "N/A"

    # If JMP, resolve target
    target_info = ""
    if handler_pa and handler_pa < len(data) and data[handler_pa] == 0xe9:
        rel = struct.unpack_from('<i', data, handler_pa+1)[0]
        real_tgt = handler_pa + 5 + rel
        tgt_first = data[real_tgt:real_tgt+4].hex() if real_tgt < len(data) else "??"
        target_info = " -> PA 0x%x (first4=%s)" % (real_tgt, tgt_first)

    print("Node %d: VA 0x%x PA 0x%x" % (idx, node_va, node_pa))
    print("  handler(+0x28)=0x%016x (PA 0x%x first5=%s%s)" % (handler, handler_pa, handler_first, target_info))
    print("  priority(+0x10)=0x%x next(+0x40)=0x%016x" % (priority, next_ptr))

    # Also check +0x68 for second node's handler pattern
    handler2 = struct.unpack_from('<Q', nd, 0x68)[0]
    if handler2 >= 0xffffffff80000000:
        h2_pa = va_to_pa(handler2)
        h2_first = data[h2_pa:h2_pa+5].hex() if h2_pa < len(data) else "N/A"
        print("  alt_handler(+0x68)=0x%016x (PA 0x%x first5=%s)" % (handler2, h2_pa, h2_first))

    node_va = next_ptr

# Now let's understand the actual kern_execve loop better
# From ACTCHK (+0x5dd): test rax,rax
# rax = sysentvec+0x40 = head of some list
# If rax != 0, enters loop
# ACTDSP (+0x61c): call rbx where rbx = [node+0x28]
# ACTSKP (+0x6ef): loop skipped, rax=1

# The loop logic (FreeBSD):
# for each execsw in list:
#   error = (*execsw->ex_imgact)(imgp)
#   if error == 0: break (success)
#   if error == -1: break (fatal)
# return error

# rax=1 at ACTSKP means the activator returned 1, not 0 or -1
# So the loop should continue to the next activator...
# Unless there IS no next activator in the specific list being walked

print("\n=== Check kern_execve loop termination ===")
# At ACTSKP, rax=1. This means error != 0 and error != -1
# The loop should check the next node
# Let's see what register holds the next pointer
# From the disassembly: after call rbx at +0x61c:
# +0x61e: mov eax, [result] (or similar)
# Need to check if the loop advances r12 to next node
print("ACTDSP showed r12(node)=0xffffafe10c910d00")
print("If the loop advances: next node = [node+0x40] = [0xc910d00+0x40]")
next_va = struct.unpack_from('<Q', data, 0xc910d00 + 0x40)[0]
print("  next = 0x%016x" % next_va)
if next_va != 0:
    next_pa = va_to_pa(next_va)
    print("  next PA = 0x%x" % next_pa)
    next_handler = struct.unpack_from('<Q', data, next_pa + 0x28)[0]
    print("  next handler(+0x28) = 0x%016x" % next_handler)
    nh_pa = va_to_pa(next_handler)
    print("  next handler PA = 0x%x, first8 = %s" % (nh_pa, data[nh_pa:nh_pa+8].hex()))
