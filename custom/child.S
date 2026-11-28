.intel_syntax noprefix
.global _start
.section .text
_start:
    mov eax, 4
    mov edi, 1
    lea rsi, [rip+msg]
    mov edx, 40
    syscall
idle: jmp idle
.section .rodata
msg: .ascii "PS5-CHILD: spawned via execve\n"
