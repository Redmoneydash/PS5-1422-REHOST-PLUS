# console.S — userland console + syscall helpers for ACTDSP-loaded binaries.
# Runs at CPL=3 with IOPL=3 (granted by ACTDSP iretq RFLAGS). Console output goes
# to isa-debugcon port 0x408 -> serial log. SYNTHETIC mechanism (real PS5 userspace
# is IOPL=0); this is OUR distro's console.
#
# Usage: assemble+link with your .S  (ld -o prog.elf prog.o console.o ...)
#   kprint rdi=NUL-terminated string
#   kputs   rdi=ptr rsi=len
#   kexit   edi=status  (exit syscall 1)
#   ksysN   -- syscall numbers documented below
#
# PS5 syscall numbers (FreeBSD-amd64, from kernel syscallnames[]):
#   exit=1 read=3 write=4 open=5 close=6 getpid=20 execve=59 mmap=477 openat=499

.intel_syntax noprefix

# ---- kprint: rdi = NUL-terminated string -> port 0x408 ----
.global kprint
kprint:
    push rbx
    push rcx
    push rdx
    mov  rbx, rdi
    mov  dx, 0x408
1:  mov  al, [rbx]
    test al, al
    jz   2f
    out  dx, al
    inc  rbx
    jmp  1b
2:  pop  rdx
    pop  rcx
    pop  rbx
    ret

# ---- kputs: rdi=ptr rsi=len -> port 0x408 ----
.global kputs
kputs:
    push rbx
    push rcx
    push rdx
    push rsi
    mov  rbx, rdi
    mov  rcx, rsi
    mov  dx, 0x408
1:  test rcx, rcx
    jz   2f
    mov  al, [rbx]
    out  dx, al
    inc  rbx
    dec  rcx
    jmp  1b
2:  pop  rsi
    pop  rdx
    pop  rcx
    pop  rbx
    ret

# ---- knewline: print "\n" ----
.global knewline
knewline:
    push rax
    push rdx
    mov  al, 10
    mov  dx, 0x408
    out  dx, al
    pop  rdx
    pop  rax
    ret

# ---- kexit: edi=status -> exit(1) ----
.global kexit
kexit:
    mov  eax, 1
    mov  edi, edi
    syscall
    # if exit returns (shouldn't), spin
1:  jmp  1b
