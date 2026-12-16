.intel_syntax noprefix

/*
 * miniqemu.s - Native x86-64 CLI Driver, Dual-Engine Equivalence Verifier, & JIT X-Ray Dumper
 * Usage: miniqemu.exe <elf_path> [--mode interp|jit|compare] [--dump-jit] [--max-steps N]
 */

.extern mq_cpuid_probe
.extern mq_rdtsc
.extern mq_vm_init
.extern mq_vm_destroy
.extern mq_vm_load_elf
.extern mq_interp_run
.extern mq_jit_reset
.extern mq_jit_run
.extern g_jit_cache
.extern g_jit_order_cnt
.extern g_jit_order_idx

.extern printf
.extern snprintf
.extern fflush
.extern strcmp
.extern atoi
.extern malloc
.extern free
.extern fopen
.extern fread
.extern fclose
.extern fseek
.extern ftell
.extern memcpy
.extern memcmp

.section .rodata
str_interp:     .asciz "interp"
str_jit:        .asciz "jit"
str_compare:    .asciz "compare"
arg_mode:       .asciz "--mode"
arg_dump:       .asciz "--dump-jit"
arg_steps:      .asciz "--max-steps"
mode_rb:        .asciz "rb"

fmt_usage:
    .asciz "Usage: miniqemu.exe <elf_path> [--mode interp|jit|compare] [--dump-jit] [--max-steps N]\n"
fmt_ferr:
    .asciz "[ERR] Cannot open ELF file: %s\n"
fmt_elferr:
    .asciz "[ERR] Invalid RV32IM ELF32 binary: %s\n"
fmt_arch:
    .asciz "[ARCH] VENDOR=%s | BRAND=%s | FAM=%u | MOD=%u | FLAGS=0x%X\n"
fmt_elf:
    .asciz "[ELF] file=%s | bytes=%llu | crc32=0x%08X | entry=0x%08X | text=0x%08X..0x%08X\n"
fmt_run:
    .asciz "[RUN_%s] status=%s | code=%u | cycles=%llu | insns=%llu | alu=%llu | mem=%llu | br=%llu | mul=%llu | sys=%llu | fault_addr=0x%08X | fault_insn=0x%08X | blocked_sys=%u\n"
fmt_compare:
    .asciz "[COMPARE] equivalent=%d | regs_match=%d | stdout_match=%d | status_match=%d | interp_cyc=%llu | jit_cyc=%llu | speedup=%.2fx | jit_blocks=%llu | jit_hits=%llu | jit_bytes=%llu\n"
fmt_regs_hdr:   .asciz "[REGS] "
fmt_reg_item:   .asciz "x%d=0x%08X "
fmt_heat_hdr:   .asciz "[HEATMAP] "
fmt_heat_item:  .asciz "%d:%u,"
fmt_jblk:
    .asciz "[JIT_BLOCK] idx=%d | guest=0x%08X..0x%08X | guest_insns=%u | native_bytes=%u | exec_count=%u | hex=%s\n"
fmt_stdout_b:   .asciz "[STDOUT_BEGIN]\n%s\n[STDOUT_END]\n"
fmt_nl:         .asciz "\n"
fmt_byte2:      .asciz "%02x"
str_INTERP_U:   .asciz "INTERP"
str_JIT_U:      .asciz "JIT"

st_run:         .asciz "RUNNING"
st_halt:        .asciz "CLEAN_HALT"
st_oob:         .asciz "OOB_MEMORY_VIOLATION"
st_wx:          .asciz "WX_CODE_OVERWRITE"
st_sys:         .asciz "SYSCALL_FIREWALL_BLOCK"
st_ill:         .asciz "ILLEGAL_INSTRUCTION"
st_lim:         .asciz "WATCHDOG_STEP_LIMIT"

.data
.balign 8
g_mode:         .long 2             # 0=interp, 1=jit, 2=compare
g_dump_jit:     .long 1
g_max_steps:    .quad 50000000

.bss
.balign 16
g_cpu:          .space 96
g_ctx_a:        .space 320
g_ctx_b:        .space 320
g_elf_buf:      .quad 0
g_elf_len:      .quad 0
g_elf_path:     .quad 0

.text
.globl main

.Lstatus_str:
    cmp ecx, 0; jne 1f; lea rax, st_run[rip]; ret
1:  cmp ecx, 1; jne 2f; lea rax, st_halt[rip]; ret
2:  cmp ecx, 2; jne 3f; lea rax, st_oob[rip]; ret
3:  cmp ecx, 3; jne 4f; lea rax, st_wx[rip]; ret
4:  cmp ecx, 4; jne 5f; lea rax, st_sys[rip]; ret
5:  cmp ecx, 5; jne 6f; lea rax, st_ill[rip]; ret
6:  lea rax, st_lim[rip]; ret

.Lprint_run:
    # rcx = label ("INTERP" or "JIT"), rdx = ctx, r8 = cycles
    push    rbx
    push    rsi
    sub     rsp, 120                # 2*8+8+120=144 (16B aligned)
    mov     rsi, rcx
    mov     rbx, rdx
    mov     r9,  r8                 # cycles -> wait: save cycles in [rsp+112]
    mov     QWORD PTR [rsp + 112], r8

    mov     ecx, DWORD PTR [rbx + 136]
    call    .Lstatus_str            # rax = status_str

    lea     rcx, fmt_run[rip]
    mov     rdx, rsi
    mov     r8,  rax
    mov     r9d, DWORD PTR [rbx + 136]
    mov     rax, QWORD PTR [rsp + 112]; mov QWORD PTR [rsp + 32], rax
    mov     rax, QWORD PTR [rbx + 168]; mov QWORD PTR [rsp + 40], rax
    mov     rax, QWORD PTR [rbx + 176]; mov QWORD PTR [rsp + 48], rax
    mov     rax, QWORD PTR [rbx + 184]; mov QWORD PTR [rsp + 56], rax
    mov     rax, QWORD PTR [rbx + 192]; mov QWORD PTR [rsp + 64], rax
    mov     rax, QWORD PTR [rbx + 200]; mov QWORD PTR [rsp + 72], rax
    mov     rax, QWORD PTR [rbx + 208]; mov QWORD PTR [rsp + 80], rax
    mov     eax, DWORD PTR [rbx + 132]; mov QWORD PTR [rsp + 88], rax
    mov     eax, DWORD PTR [rbx + 140]; mov QWORD PTR [rsp + 96], rax
    mov     eax, DWORD PTR [rbx + 248]; mov QWORD PTR [rsp + 104], rax
    call    printf

    add     rsp, 120
    pop     rsi
    pop     rbx
    ret

.Lprint_state_details:
    # rcx = ctx
    push    rbx
    push    rsi
    sub     rsp, 40                 # 2*8+8+40=64
    mov     rsi, rcx

    # Registers x0..x31 + pc at index 32
    lea     rcx, fmt_regs_hdr[rip]
    call    printf
    xor     ebx, ebx
.Lpr_r:
    cmp     ebx, 32
    jae     .Lpr_rd
    lea     rcx, fmt_reg_item[rip]
    mov     edx, ebx
    mov     r8d, DWORD PTR [rsi + rbx*4]
    call    printf
    inc     ebx
    jmp     .Lpr_r
.Lpr_rd:
    lea     rcx, fmt_nl[rip]
    call    printf

    # Page heatmap (only non-zero 4KB pages in [0..255])
    lea     rcx, fmt_heat_hdr[rip]
    call    printf
    mov     rax, QWORD PTR [rsi + 272]
    xor     ebx, ebx
.Lpr_h:
    cmp     ebx, 256
    jae     .Lpr_hd
    mov     r8d, DWORD PTR [rax + rbx*4]
    test    r8d, r8d
    jz      .Lpr_hn
    push    rax
    sub     rsp, 40
    lea     rcx, fmt_heat_item[rip]
    mov     edx, ebx
    call    printf
    add     rsp, 40
    pop     rax
.Lpr_hn:
    inc     ebx
    jmp     .Lpr_h
.Lpr_hd:
    lea     rcx, fmt_nl[rip]
    call    printf

    # Stdout
    lea     rcx, fmt_stdout_b[rip]
    mov     rdx, QWORD PTR [rsi + 256]
    call    printf

    add     rsp, 40
    pop     rsi
    pop     rbx
    ret

.Ldump_jit_blocks:
    push    rbx
    push    rbp
    push    rsi
    push    rdi
    push    r12
    push    r13
    push    r14
    sub     rsp, 600                # shadow(32)+args(32..63)+hexbuf(64..580)
    # 7*8+8+600=664 (%16=8 -> 608!)
    add     rsp, 600
    sub     rsp, 608

    mov     r12d, DWORD PTR g_jit_order_cnt[rip]
    lea     r13, g_jit_order_idx[rip]
    lea     r14, g_jit_cache[rip]
    xor     ebx, ebx                # block ord idx

.Ldjb_loop:
    cmp     ebx, r12d
    jae     .Ldjb_done
    mov     eax, DWORD PTR [r13 + rbx*4]
    shl     rax, 5
    lea     rsi, [r14 + rax]        # JitBlock*

    # Hex-encode native_bytes (up to 200 bytes for clean display)
    mov     ecx, DWORD PTR [rsi + 16]   # native_len
    cmp     ecx, 200
    jbe     1f
    mov     ecx, 200
1:  mov     rbp, QWORD PTR [rsi + 8]    # native_ptr
    lea     rdi, [rsp + 64]
    mov     BYTE PTR [rdi], 0
    xor     r10d, r10d
.Ldjb_hex:
    cmp     r10d, ecx
    jae     .Ldjb_pr
    push    rcx
    sub     rsp, 40
    lea     rcx, [rdi + r10*2]
    mov     edx, 3
    lea     r8,  fmt_byte2[rip]
    movzx   r9d, BYTE PTR [rbp + r10]
    push    r10
    sub     rsp, 40
    call    snprintf
    add     rsp, 40
    pop     r10
    add     rsp, 40
    pop     rcx
    inc     r10d
    jmp     .Ldjb_hex

.Ldjb_pr:
    lea     rcx, fmt_jblk[rip]
    mov     edx, ebx
    mov     r8d, DWORD PTR [rsi + 0]    # guest_pc
    mov     r9d, DWORD PTR [rsi + 20]   # guest_end
    mov     eax, DWORD PTR [rsi + 24]; mov QWORD PTR [rsp + 32], rax    # guest_insns
    mov     eax, DWORD PTR [rsi + 16]; mov QWORD PTR [rsp + 40], rax    # native_bytes
    mov     eax, DWORD PTR [rsi + 28]; mov QWORD PTR [rsp + 48], rax    # exec_count
    mov     QWORD PTR [rsp + 56], rdi
    call    printf

    inc     ebx
    jmp     .Ldjb_loop
.Ldjb_done:
    add     rsp, 608
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbp
    pop     rbx
    ret

main:
    push    rbx
    push    rbp
    push    rsi
    push    rdi
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 136                # 8*8+8+136 = 208 (16B aligned)

    mov     r12d, ecx               # argc
    mov     r13,  rdx               # argv

    cmp     r12d, 2
    jge     .Lm_args
    lea     rcx, fmt_usage[rip]
    call    printf
    mov     eax, 1
    jmp     .Lm_exit

.Lm_args:
    mov     rax, QWORD PTR [r13 + 8]
    mov     QWORD PTR g_elf_path[rip], rax

    mov     ebx, 2
.Lma_loop:
    cmp     ebx, r12d
    jae     .Lma_done
    mov     rsi, QWORD PTR [r13 + rbx*8]

    mov     rcx, rsi; lea rdx, arg_mode[rip]; call strcmp
    test    eax, eax; jnz 1f
    inc     ebx; cmp ebx, r12d; jae .Lma_done
    mov     rdi, QWORD PTR [r13 + rbx*8]
    mov     rcx, rdi; lea rdx, str_interp[rip]; call strcmp
    test    eax, eax; jnz 11f
    mov     DWORD PTR g_mode[rip], 0; jmp .Lma_next
11: mov     rcx, rdi; lea rdx, str_jit[rip]; call strcmp
    test    eax, eax; jnz 12f
    mov     DWORD PTR g_mode[rip], 1; jmp .Lma_next
12: mov     DWORD PTR g_mode[rip], 2; jmp .Lma_next

1:  mov     rcx, rsi; lea rdx, arg_dump[rip]; call strcmp
    test    eax, eax; jnz 2f
    mov     DWORD PTR g_dump_jit[rip], 1; jmp .Lma_next
2:  mov     rcx, rsi; lea rdx, arg_steps[rip]; call strcmp
    test    eax, eax; jnz .Lma_next
    inc     ebx; cmp ebx, r12d; jae .Lma_done
    mov     rcx, QWORD PTR [r13 + rbx*8]; call atoi
    test    eax, eax; jle .Lma_next
    mov     QWORD PTR g_max_steps[rip], rax
.Lma_next:
    inc     ebx
    jmp     .Lma_loop
.Lma_done:

    # Probe CPU architecture
    lea     rcx, g_cpu[rip]
    call    mq_cpuid_probe
    lea     rcx, fmt_arch[rip]
    lea     rdx, g_cpu[rip]
    lea     r8,  g_cpu[rip + 16]
    mov     r9d, DWORD PTR g_cpu[rip + 68]
    mov     eax, DWORD PTR g_cpu[rip + 72]; mov DWORD PTR [rsp + 32], eax
    mov     eax, DWORD PTR g_cpu[rip + 80]; mov DWORD PTR [rsp + 40], eax
    call    printf

    # Open and read ELF file
    mov     rcx, QWORD PTR g_elf_path[rip]
    lea     rdx, mode_rb[rip]
    call    fopen
    test    rax, rax
    jnz     .Lm_read
    lea     rcx, fmt_ferr[rip]
    mov     rdx, QWORD PTR g_elf_path[rip]
    call    printf
    mov     eax, 1
    jmp     .Lm_exit

.Lm_read:
    mov     rbx, rax
    mov     rcx, rbx; xor edx, edx; mov r8d, 2; call fseek
    mov     rcx, rbx; call ftell; mov QWORD PTR g_elf_len[rip], rax
    mov     rcx, rbx; xor edx, edx; xor r8d, r8d; call fseek

    mov     rcx, QWORD PTR g_elf_len[rip]
    add     rcx, 16
    call    malloc
    mov     QWORD PTR g_elf_buf[rip], rax

    mov     rcx, rax; mov edx, 1; mov r8, QWORD PTR g_elf_len[rip]; mov r9, rbx; call fread
    mov     rcx, rbx; call fclose

    lea     rcx, g_ctx_a[rip]; call mq_vm_init
    lea     rcx, g_ctx_b[rip]; call mq_vm_init
    call    mq_jit_reset

    lea     rcx, g_ctx_a[rip]
    mov     rdx, QWORD PTR g_elf_buf[rip]
    mov     r8,  QWORD PTR g_elf_len[rip]
    call    mq_vm_load_elf
    test    eax, eax
    jz      .Lm_elf_ok
    lea     rcx, fmt_elferr[rip]
    mov     rdx, QWORD PTR g_elf_path[rip]
    call    printf
    mov     eax, 1
    jmp     .Lm_exit

.Lm_elf_ok:
    mov     rax, QWORD PTR g_max_steps[rip]
    mov     QWORD PTR g_ctx_a[rip + 240], rax
    mov     QWORD PTR g_ctx_b[rip + 240], rax

    lea     rcx, fmt_elf[rip]
    mov     rdx, QWORD PTR g_elf_path[rip]
    mov     r8,  QWORD PTR g_elf_len[rip]
    mov     r9d, DWORD PTR g_ctx_a[rip + 252]
    mov     eax, DWORD PTR g_ctx_a[rip + 164]; mov QWORD PTR [rsp + 32], rax
    mov     eax, DWORD PTR g_ctx_a[rip + 156]; mov QWORD PTR [rsp + 40], rax
    mov     eax, DWORD PTR g_ctx_a[rip + 160]; mov QWORD PTR [rsp + 48], rax
    call    printf

    mov     eax, DWORD PTR g_mode[rip]
    cmp     eax, 0
    je      .Lm_only_interp
    cmp     eax, 1
    je      .Lm_only_jit

    # --- MODE 2: COMPARE BOTH ENGINES ---
    call    mq_rdtsc; mov r14, rax
    lea     rcx, g_ctx_a[rip]; call mq_interp_run
    call    mq_rdtsc; sub rax, r14; mov r14, rax    # interp_cyc

    lea     rcx, str_INTERP_U[rip]
    lea     rdx, g_ctx_a[rip]
    mov     r8,  r14
    call    .Lprint_run

    # Load ELF into ctx_b for JIT run
    lea     rcx, g_ctx_b[rip]
    mov     rdx, QWORD PTR g_elf_buf[rip]
    mov     r8,  QWORD PTR g_elf_len[rip]
    call    mq_vm_load_elf

    call    mq_rdtsc; mov r15, rax
    lea     rcx, g_ctx_b[rip]; call mq_jit_run
    call    mq_rdtsc; sub rax, r15; mov r15, rax    # jit_cyc

    lea     rcx, str_JIT_U[rip]
    lea     rdx, g_ctx_b[rip]
    mov     r8,  r15
    call    .Lprint_run

    # Verify equivalence: regs[32], status, stdout
    lea     rcx, g_ctx_a[rip]
    lea     rdx, g_ctx_b[rip]
    mov     r8,  128
    call    memcmp
    test    eax, eax; sete bl; movzx ebx, bl        # regs_match

    mov     eax, DWORD PTR g_ctx_a[rip + 136]
    cmp     eax, DWORD PTR g_ctx_b[rip + 136]
    sete    bpl; movzx ebp, bpl                     # status_match

    mov     eax, DWORD PTR g_ctx_a[rip + 264]
    cmp     eax, DWORD PTR g_ctx_b[rip + 264]
    jne     .Lm_so_ne
    mov     rcx, QWORD PTR g_ctx_a[rip + 256]
    mov     rdx, QWORD PTR g_ctx_b[rip + 256]
    mov     r8d, eax
    call    memcmp
    test    eax, eax; sete sil; movzx esi, sil
    jmp     .Lm_cmp_pr
.Lm_so_ne:
    xor     esi, esi
.Lm_cmp_pr:
    mov     edi, ebx
    and     edi, ebp
    and     edi, esi                                # equivalent

    cvtsi2sd xmm0, r14
    cvtsi2sd xmm1, r15
    test    r15, r15
    jnz     1f
    mov     eax, 1; cvtsi2sd xmm1, rax
1:  divsd   xmm0, xmm1                              # speedup
    movsd   QWORD PTR [rsp + 112], xmm0

    lea     rcx, fmt_compare[rip]
    mov     edx, edi
    mov     r8d, ebx
    mov     r9d, esi
    mov     DWORD PTR [rsp + 32], ebp
    mov     QWORD PTR [rsp + 40], r14
    mov     QWORD PTR [rsp + 48], r15
    mov     rax, QWORD PTR [rsp + 112]; mov QWORD PTR [rsp + 56], rax
    mov     rax, QWORD PTR g_ctx_b[rip + 216]; mov QWORD PTR [rsp + 64], rax
    mov     rax, QWORD PTR g_ctx_b[rip + 224]; mov QWORD PTR [rsp + 72], rax
    mov     rax, QWORD PTR g_ctx_b[rip + 232]; mov QWORD PTR [rsp + 80], rax
    call    printf

    lea     rcx, g_ctx_b[rip]
    call    .Lprint_state_details
    cmp     DWORD PTR g_dump_jit[rip], 0
    je      .Lm_cleanup
    call    .Ldump_jit_blocks
    jmp     .Lm_cleanup

.Lm_only_interp:
    call    mq_rdtsc; mov r14, rax
    lea     rcx, g_ctx_a[rip]; call mq_interp_run
    call    mq_rdtsc; sub rax, r14; mov r14, rax
    lea     rcx, str_INTERP_U[rip]; lea rdx, g_ctx_a[rip]; mov r8, r14; call .Lprint_run
    lea     rcx, g_ctx_a[rip]; call .Lprint_state_details
    jmp     .Lm_cleanup

.Lm_only_jit:
    call    mq_rdtsc; mov r15, rax
    lea     rcx, g_ctx_a[rip]; call mq_jit_run
    call    mq_rdtsc; sub rax, r15; mov r15, rax
    lea     rcx, str_JIT_U[rip]; lea rdx, g_ctx_a[rip]; mov r8, r15; call .Lprint_run
    lea     rcx, g_ctx_a[rip]; call .Lprint_state_details
    cmp     DWORD PTR g_dump_jit[rip], 0
    je      .Lm_cleanup
    call    .Ldump_jit_blocks

.Lm_cleanup:
    xor     ecx, ecx
    call    fflush
    call    mq_jit_reset
    lea     rcx, g_ctx_a[rip]; call mq_vm_destroy
    lea     rcx, g_ctx_b[rip]; call mq_vm_destroy
    mov     rcx, QWORD PTR g_elf_buf[rip]
    test    rcx, rcx
    jz      .Lm_exit_ok
    call    free
.Lm_exit_ok:
    xor     eax, eax
.Lm_exit:
    add     rsp, 136
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbp
    pop     rbx
    ret
