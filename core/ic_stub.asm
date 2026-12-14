.data
PUBLIC g_ntdllStart
PUBLIC g_ntdllEnd
PUBLIC g_win32uStart
PUBLIC g_win32uEnd
PUBLIC g_icTotalSyscalls
PUBLIC g_icRogueReturns
PUBLIC g_icLastRogueRip

g_ntdllStart      dq 0
g_ntdllEnd        dq 0
g_win32uStart     dq 0
g_win32uEnd       dq 0
g_icTotalSyscalls dq 0
g_icRogueReturns  dq 0
g_icLastRogueRip  dq 0

.code

; Kernel jumps here on syscall return with:
;   R10 = user-mode return RIP (next instruction after syscall)
;   RAX = NTSTATUS return value
;   RSP = original caller stack pointer
KryInstrumentationCallback PROC
    lock inc qword ptr [g_icTotalSyscalls]
    pushfq

    cmp r10, qword ptr [g_ntdllStart]
    jb check_win32u
    cmp r10, qword ptr [g_ntdllEnd]
    jb clean_return

check_win32u:
    cmp r10, qword ptr [g_win32uStart]
    jb rogue_return
    cmp r10, qword ptr [g_win32uEnd]
    jb clean_return

rogue_return:
    lock inc qword ptr [g_icRogueReturns]
    mov qword ptr [g_icLastRogueRip], r10

clean_return:
    popfq
    jmp r10
KryInstrumentationCallback ENDP

; uint32_t KryInvokeRawSyscall0(uint32_t ssn)
KryInvokeRawSyscall0 PROC
    mov eax, ecx
    syscall
    ret
KryInvokeRawSyscall0 ENDP

; int32_t KrySyscall4(uint32_t ssn, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4)
; Direct 4-argument x64 syscall bypassing usermode ntdll.dll hooks.
KrySyscall4 PROC
    mov eax, ecx
    mov r10, rdx
    mov rdx, r8
    mov r8, r9
    mov r9, qword ptr [rsp + 28h]
    syscall
    ret
KrySyscall4 ENDP

; int32_t KrySyscall5(uint32_t ssn, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4, uint64_t a5)
; Direct 5-argument x64 syscall bypassing usermode ntdll.dll hooks.
KrySyscall5 PROC
    mov eax, ecx
    mov r10, rdx
    mov rdx, r8
    mov r8, r9
    mov r9, qword ptr [rsp + 28h]
    mov r11, qword ptr [rsp + 30h]
    mov qword ptr [rsp + 28h], r11
    syscall
    ret
KrySyscall5 ENDP

END
