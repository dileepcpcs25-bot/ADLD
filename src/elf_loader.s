.intel_syntax noprefix

/*
 * elf_loader.s - RISC-V (RV32IM) ELF32 Binary Loader, Sandbox Memory Manager, & Syscall Firewall
 * VmCtx layout (320 bytes):
 *   0..127   : regs[32] (uint32_t)
 *   128      : pc (uint32_t)
 *   132      : fault_addr (uint32_t)
 *   136      : status (0=RUN, 1=HALT, 2=TRAP_OOB, 3=TRAP_WX, 4=TRAP_SYSCALL, 5=TRAP_ILLEGAL, 6=TRAP_LIMIT)
 *   140      : fault_insn (uint32_t)
 *   144      : ram (uint8_t*, 1 MiB VirtualAlloc)
 *   152      : ram_size (0x100000)
 *   156      : text_start (uint32_t)
 *   160      : text_end (uint32_t)
 *   164      : entry_pc (uint32_t)
 *   168      : insn_count (uint64_t)
 *   176      : alu_count (uint64_t)
 *   184      : mem_count (uint64_t)
 *   192      : branch_count (uint64_t)
 *   200      : mul_count (uint64_t)
 *   208      : syscall_count (uint64_t)
 *   216      : jit_blocks_cnt (uint64_t)
 *   224      : jit_cache_hits (uint64_t)
 *   232      : jit_bytes_emitted (uint64_t)
 *   240      : max_steps (uint64_t)
 *   248      : blocked_syscall (uint32_t)
 *   252      : elf_crc32 (uint32_t)
 *   256      : stdout_buf (char*, 65536B)
 *   264      : stdout_len (uint32_t)
 *   268      : stdout_cap (65535)
 *   272      : page_heatmap (uint32_t[256], 1024B)
 */

.extern VirtualAlloc
.extern VirtualFree
.extern malloc
.extern free
.extern memset
.extern memcpy
.extern snprintf
.extern mq_crc32_hw

.section .rodata
fmt_int_out:    .asciz "%d"

.text
.globl mq_vm_init
.globl mq_vm_reset
.globl mq_vm_destroy
.globl mq_vm_load_elf
.globl mq_vm_syscall

/* int mq_vm_init(VmCtx* ctx) */
mq_vm_init:
    push    rbx
    sub     rsp, 48                 # [0..31]=shadow, [32]=align; 1*8+8+48=64
    mov     rbx, rcx

    mov     rcx, rbx
    xor     edx, edx
    mov     r8d, 320
    call    memset

    # VirtualAlloc(NULL, 0x100000, MEM_COMMIT|MEM_RESERVE (0x3000), PAGE_READWRITE (0x04))
    xor     ecx, ecx
    mov     edx, 0x100000
    mov     r8d, 0x3000
    mov     r9d, 4
    call    VirtualAlloc
    test    rax, rax
    jz      .Lvmi_err
    mov     QWORD PTR [rbx + 144], rax
    mov     DWORD PTR [rbx + 152], 0x100000

    mov     ecx, 65536
    call    malloc
    test    rax, rax
    jz      .Lvmi_err
    mov     QWORD PTR [rbx + 256], rax
    mov     DWORD PTR [rbx + 268], 65535

    mov     ecx, 1024
    call    malloc
    test    rax, rax
    jz      .Lvmi_err
    mov     QWORD PTR [rbx + 272], rax
    mov     rcx, rax
    xor     edx, edx
    mov     r8d, 1024
    call    memset

    mov     QWORD PTR [rbx + 240], 50000000
    xor     eax, eax
    add     rsp, 48
    pop     rbx
    ret
.Lvmi_err:
    mov     eax, -1
    add     rsp, 48
    pop     rbx
    ret

/* void mq_vm_reset(VmCtx* ctx) */
mq_vm_reset:
    push    rbx
    sub     rsp, 48
    mov     rbx, rcx

    # Zero regs[32], pc..fault_insn
    mov     rcx, rbx
    xor     edx, edx
    mov     r8d, 144
    call    memset

    # Zero counters [168..239], blocked_syscall, stdout_len
    lea     rcx, [rbx + 168]
    xor     edx, edx
    mov     r8d, 72
    call    memset
    mov     DWORD PTR [rbx + 248], 0
    mov     DWORD PTR [rbx + 264], 0

    mov     rcx, QWORD PTR [rbx + 144]
    xor     edx, edx
    mov     r8d, 0x100000
    call    memset

    mov     rcx, QWORD PTR [rbx + 272]
    xor     edx, edx
    mov     r8d, 1024
    call    memset

    mov     DWORD PTR [rbx + 8], 0x0FF000   # sp = x2
    add     rsp, 48
    pop     rbx
    ret

/* void mq_vm_destroy(VmCtx* ctx) */
mq_vm_destroy:
    push    rbx
    sub     rsp, 48
    mov     rbx, rcx
    mov     rcx, QWORD PTR [rbx + 144]
    test    rcx, rcx
    jz      1f
    xor     edx, edx
    mov     r8d, 0x8000             # MEM_RELEASE
    call    VirtualFree
    mov     QWORD PTR [rbx + 144], 0
1:  mov     rcx, QWORD PTR [rbx + 256]
    test    rcx, rcx
    jz      2f
    call    free
    mov     QWORD PTR [rbx + 256], 0
2:  mov     rcx, QWORD PTR [rbx + 272]
    test    rcx, rcx
    jz      3f
    call    free
    mov     QWORD PTR [rbx + 272], 0
3:  add     rsp, 48
    pop     rbx
    ret

/*
 * int mq_vm_load_elf(VmCtx* ctx, const uint8_t* elf, uint64_t len)
 * Returns 0 on success, -1 on invalid ELF32 EM_RISCV.
 */
mq_vm_load_elf:
    push    rbx
    push    rbp
    push    rsi
    push    rdi
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 56                 # 8*8+8+56 = 128 (16B aligned)

    mov     rbx, rcx                # ctx
    mov     rsi, rdx                # elf
    mov     r12, r8                 # len

    mov     rcx, rbx
    call    mq_vm_reset

    cmp     r12, 52
    jb      .Lelf_err
    cmp     DWORD PTR [rsi + 0], 0x464C457F     # "\x7fELF"
    jne     .Lelf_err
    cmp     BYTE PTR [rsi + 4], 1               # EI_CLASS = ELFCLASS32
    jne     .Lelf_err
    cmp     BYTE PTR [rsi + 5], 1               # EI_DATA = little-endian
    jne     .Lelf_err
    cmp     WORD PTR [rsi + 18], 0x00F3         # e_machine = EM_RISCV (243)
    jne     .Lelf_err

    # Hardware SSE4.2 CRC32C of ELF binary
    mov     rcx, rsi
    mov     rdx, r12
    call    mq_crc32_hw
    mov     DWORD PTR [rbx + 252], eax

    mov     eax, DWORD PTR [rsi + 24]           # e_entry
    cmp     eax, 0x100000
    jae     .Lelf_err
    mov     DWORD PTR [rbx + 128], eax
    mov     DWORD PTR [rbx + 164], eax

    mov     r13d, DWORD PTR [rsi + 28]          # e_phoff
    movzx   r14d, WORD PTR  [rsi + 42]          # e_phentsize
    movzx   r15d, WORD PTR  [rsi + 44]          # e_phnum
    cmp     r14d, 32
    jb      .Lelf_err

    # Initialize text_start = 0xFFFFFFFF, text_end = 0
    mov     DWORD PTR [rbx + 156], 0xFFFFFFFF
    mov     DWORD PTR [rbx + 160], 0

    xor     ebp, ebp                # phdr idx
.Lelf_ph:
    cmp     ebp, r15d
    jae     .Lelf_done
    mov     eax, ebp
    imul    eax, r14d
    add     eax, r13d               # ph_off
    lea     rcx, [rax + 32]
    cmp     rcx, r12
    ja      .Lelf_err

    lea     rdi, [rsi + rax]
    cmp     DWORD PTR [rdi + 0], 1              # PT_LOAD
    jne     .Lelf_next_ph

    mov     r8d,  DWORD PTR [rdi + 4]           # p_offset
    mov     r9d,  DWORD PTR [rdi + 8]           # p_vaddr
    mov     r10d, DWORD PTR [rdi + 16]          # p_filesz
    mov     r11d, DWORD PTR [rdi + 20]          # p_memsz
    mov     eax,  DWORD PTR [rdi + 24]          # p_flags

    # Bounds checks
    lea     rcx, [r8 + r10]
    cmp     rcx, r12
    ja      .Lelf_err
    lea     rcx, [r9 + r11]
    cmp     rcx, 0x100000
    ja      .Lelf_err

    # Track PF_X executable range for W^X guard
    test    eax, 1
    jz      .Lelf_copy
    cmp     r9d, DWORD PTR [rbx + 156]
    jae     1f
    mov     DWORD PTR [rbx + 156], r9d
1:  lea     eax, [r9d + r11d]
    cmp     eax, DWORD PTR [rbx + 160]
    jbe     .Lelf_copy
    mov     DWORD PTR [rbx + 160], eax

.Lelf_copy:
    test    r10d, r10d
    jz      .Lelf_next_ph
    mov     rcx, QWORD PTR [rbx + 144]
    add     rcx, r9
    lea     rdx, [rsi + r8]
    mov     r8d, r10d
    call    memcpy

.Lelf_next_ph:
    inc     ebp
    jmp     .Lelf_ph

.Lelf_done:
    cmp     DWORD PTR [rbx + 156], 0xFFFFFFFF
    jne     .Lelf_ok
    mov     DWORD PTR [rbx + 156], 0
.Lelf_ok:
    xor     eax, eax
    jmp     .Lelf_ret
.Lelf_err:
    mov     eax, -1
.Lelf_ret:
    add     rsp, 56
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbp
    pop     rbx
    ret

/* Helper: append 1 char in dl to ctx->stdout_buf */
.Lappend_char:
    mov     r8d, DWORD PTR [rcx + 264]
    cmp     r8d, DWORD PTR [rcx + 268]
    jae     1f
    mov     r9, QWORD PTR [rcx + 256]
    mov     BYTE PTR [r9 + r8], dl
    inc     r8d
    mov     BYTE PTR [r9 + r8], 0
    mov     DWORD PTR [rcx + 264], r8d
1:  ret

/*
 * int mq_vm_syscall(VmCtx* ctx)
 * Enforces Sandbox Syscall Firewall. Returns 0 to continue, !=0 to halt/trap.
 */
mq_vm_syscall:
    push    rbx
    push    rsi
    push    rdi
    push    r12
    sub     rsp, 56                 # 4*8+8+56=96 (16B aligned)

    mov     rbx, rcx
    inc     QWORD PTR [rbx + 208]   # syscall_count++

    mov     eax, DWORD PTR [rbx + 17*4]         # a7 = syscall num
    mov     r10d, DWORD PTR [rbx + 10*4]        # a0
    mov     r11d, DWORD PTR [rbx + 11*4]        # a1
    mov     r12d, DWORD PTR [rbx + 12*4]        # a2

    # SYS_EXIT (93 or 10)
    cmp     eax, 93
    je      .Lsc_exit
    cmp     eax, 10
    je      .Lsc_exit

    # SYS_PRINT_CHAR (11)
    cmp     eax, 11
    jne     .Lsc_chk_int
    mov     rcx, rbx
    mov     edx, r10d
    call    .Lappend_char
    xor     eax, eax
    jmp     .Lsc_ret

.Lsc_chk_int:
    # SYS_PRINT_INT (1)
    cmp     eax, 1
    jne     .Lsc_chk_str
    mov     r8d, DWORD PTR [rbx + 268]
    sub     r8d, DWORD PTR [rbx + 264]
    cmp     r8d, 2
    jb      .Lsc_ok
    mov     rcx, QWORD PTR [rbx + 256]
    mov     edx, DWORD PTR [rbx + 264]
    add     rcx, rdx
    mov     edx, r8d
    lea     r8,  fmt_int_out[rip]
    mov     r9d, r10d
    call    snprintf
    test    eax, eax
    jle     .Lsc_ok
    add     DWORD PTR [rbx + 264], eax
    jmp     .Lsc_ok

.Lsc_chk_str:
    # SYS_PRINT_STR (4): a0 = guest char*
    cmp     eax, 4
    jne     .Lsc_chk_write
    mov     rsi, QWORD PTR [rbx + 144]
    mov     edi, r10d
.Lsc_str_loop:
    cmp     edi, DWORD PTR [rbx + 152]
    jae     .Lsc_oob
    movzx   edx, BYTE PTR [rsi + rdi]
    test    dl, dl
    jz      .Lsc_ok
    mov     rcx, rbx
    call    .Lappend_char
    inc     edi
    jmp     .Lsc_str_loop

.Lsc_chk_write:
    # SYS_WRITE (64): a0=fd(1|2), a1=buf, a2=len
    cmp     eax, 64
    jne     .Lsc_block
    cmp     r10d, 1
    je      .Lsc_w_okfd
    cmp     r10d, 2
    jne     .Lsc_block
.Lsc_w_okfd:
    # Validate [a1 .. a1+a2) inside sandbox RAM
    mov     rax, r11
    add     rax, r12
    mov     ecx, DWORD PTR [rbx + 152]
    cmp     rax, rcx
    ja      .Lsc_oob
    mov     rsi, QWORD PTR [rbx + 144]
    xor     edi, edi
.Lsc_w_loop:
    cmp     edi, r12d
    jae     .Lsc_w_done
    lea     ecx, [r11d + edi]
    movzx   edx, BYTE PTR [rsi + rcx]
    mov     rcx, rbx
    call    .Lappend_char
    inc     edi
    jmp     .Lsc_w_loop
.Lsc_w_done:
    mov     DWORD PTR [rbx + 10*4], r12d        # return bytes written in a0
    jmp     .Lsc_ok

.Lsc_exit:
    mov     DWORD PTR [rbx + 136], 1            # STATUS_HALT
    mov     eax, 1
    jmp     .Lsc_ret

.Lsc_oob:
    mov     DWORD PTR [rbx + 132], r10d
    mov     DWORD PTR [rbx + 136], 2            # TRAP_OOB
    mov     eax, 2
    jmp     .Lsc_ret

.Lsc_block:
    # Syscall Firewall: Block unauthorized OPENAT (56), SOCKET (198), EXECVE (221), etc.!
    mov     DWORD PTR [rbx + 248], eax
    mov     DWORD PTR [rbx + 132], r10d
    mov     DWORD PTR [rbx + 136], 4            # TRAP_SYSCALL_BLOCKED
    mov     eax, 4
    jmp     .Lsc_ret

.Lsc_ok:
    xor     eax, eax
.Lsc_ret:
    add     rsp, 56
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
