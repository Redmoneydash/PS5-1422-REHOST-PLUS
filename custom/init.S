.intel_syntax noprefix
.global _start
.extern kprint,kputs,knewline,kexit
.section .text
_start:
    lea rdi,[rip+b1]
    call kprint
    # getpid
    mov eax,20
    syscall
    # print "PID=" then hex of rax (low 32)
    lea rdi,[rip+b2]
    call kprint
    mov ecx,eax
    shr ecx,28
    and ecx,15
    lea rdx,[rip+hexd]
    movzx eax,byte ptr [rdx+rcx]
    mov dx,0x408
    out dx,al
    mov ecx,eax
    shr ecx,24
    and ecx,15
    lea rdx,[rip+hexd]
    movzx eax,byte ptr [rdx+rcx]
    mov dx,0x408
    out dx,al
    mov ecx,eax
    shr ecx,20
    and ecx,15
    lea rdx,[rip+hexd]
    movzx eax,byte ptr [rdx+rcx]
    mov dx,0x408
    out dx,al
    mov ecx,eax
    shr ecx,16
    and ecx,15
    lea rdx,[rip+hexd]
    movzx eax,byte ptr [rdx+rcx]
    mov dx,0x408
    out dx,al
    mov ecx,eax
    shr ecx,12
    and ecx,15
    lea rdx,[rip+hexd]
    movzx eax,byte ptr [rdx+rcx]
    mov dx,0x408
    out dx,al
    mov ecx,eax
    shr ecx,8
    and ecx,15
    lea rdx,[rip+hexd]
    movzx eax,byte ptr [rdx+rcx]
    mov dx,0x408
    out dx,al
    mov ecx,eax
    shr ecx,4
    and ecx,15
    lea rdx,[rip+hexd]
    movzx eax,byte ptr [rdx+rcx]
    mov dx,0x408
    out dx,al
    and eax,15
    lea rdx,[rip+hexd]
    movzx eax,byte ptr [rdx+rax]
    mov dx,0x408
    out dx,al
    # newline
    call knewline
    # open + read /mini-syscore.elf
    mov eax,5
    lea rdi,[rip+fpath]
    xor esi,esi
    xor edx,edx
    syscall
    test rax,rax
    js nofile
    mov r12,rax
    mov eax,3
    mov rdi,r12
    lea rsi,[rip+fbuf]
    mov edx,4
    syscall
    cmp rax,4
    jne nofile
    mov eax,[rip+fbuf]
    cmp eax,0x464c457f
    jne nofile
    lea rdi,[rip+b3]
    call kprint
    jmp done
nofile:
    lea rdi,[rip+b4]
    call kprint
done:
    call knewline
    mov edi,0
    call kexit
.section .rodata
b1: .asciz "=== PS5 DISTRO INIT ===\n"
b2: .asciz "PID=0x"
b3: .asciz "FILE-READ: ELF-MAGIC-OK\n"
b4: .asciz "FILE-READ: FAIL\n"
fpath: .asciz "/mini-syscore.elf"
hexd: .ascii "0123456789abcdef"
.align 8
.section .bss
.lcomm fbuf,8
