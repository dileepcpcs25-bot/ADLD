.intel_syntax noprefix

/*
 * vm_jit.s - Native Intel x86-64 Dynamic Binary Translator (JIT Compiler) for RV32IM
 * Translates guest RV32IM basic blocks directly into raw Intel x86-64 machine code bytes
 * using VirtualAlloc(PAGE_READWRITE) -> emit -> VirtualProtect(PAGE_EXECUTE_READ) (W^X).
 * Emits inline bounds guards, W^X text-write guards, and 4KB page heatmap counters.
 *
 * Pinned host registers inside JIT blocks:
 *   rbx  = VmCtx* ctx
 *   rbp  = uint8_t* guest_ram
 *   r12d = text_start
 *   r13d = text_end
 *   r14  = uint32_t* page_heatmap
 */

.extern VirtualAlloc
.extern VirtualProtect
.extern VirtualFree
.extern FlushInstructionCache
.extern GetCurrentProcess
.extern memcpy
.extern memset
.extern mq_vm_syscall
.extern mq_interp_step

.bss
.balign 16
# 4096 cache slots * 32 bytes = 128 KB:
#   0  (8B) : guest_pc (-1 = empty)
#   8  (8B) : native_ptr
#  16  (4B) : native_len
#  20  (4B) : guest_end_pc
#  24  (4B) : guest_insns
#  28  (4B) : exec_count
.globl g_jit_cache
.globl g_jit_order_cnt
.globl g_jit_order_idx
g_jit_cache:      .space 131072
g_jit_order_cnt:  .long 0
g_jit_order_idx:  .space 1024       # up to 256 slot indices in compile order
g_jit_scratch:    .space 8192       # RW scratch emit buffer

.text
.globl mq_jit_reset
.globl mq_jit_run
.globl mq_jit_trampoline

/* void mq_jit_reset(void) */
mq_jit_reset:
    push    rbx
    push    rsi
    sub     rsp, 40                 # 2*8+8+40 = 64
    lea     rsi, g_jit_cache[rip]
    xor     ebx, ebx
.Ljr_loop:
    cmp     ebx, 4096
    jae     .Ljr_done
    mov     rax, QWORD PTR [rsi + 8]
    test    rax, rax
    jz      .Ljr_clr
    mov     rcx, rax
    xor     edx, edx
    mov     r8d, 0x8000             # MEM_RELEASE
    call    VirtualFree
.Ljr_clr:
    mov     QWORD PTR [rsi + 0], -1
    mov     QWORD PTR [rsi + 8], 0
    mov     QWORD PTR [rsi + 16], 0
    mov     QWORD PTR [rsi + 24], 0
    add     rsi, 32
    inc     ebx
    jmp     .Ljr_loop
.Ljr_done:
    mov     DWORD PTR g_jit_order_cnt[rip], 0
    add     rsp, 40
    pop     rsi
    pop     rbx
    ret

/* int mq_jit_trampoline(void* code_ptr, VmCtx* ctx) */
mq_jit_trampoline:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 40                 # 6*8+8+40 = 96

    mov     rax, rcx                # native code ptr
    mov     rbx, rdx                # VmCtx*
    mov     rbp, QWORD PTR [rbx + 144]
    mov     r12d, DWORD PTR [rbx + 156]
    mov     r13d, DWORD PTR [rbx + 160]
    mov     r14, QWORD PTR [rbx + 272]
    call    rax

    add     rsp, 40
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

/* --- Micro-emitters: rdi = write cursor in g_jit_scratch --- */
.macro EMIT8 val
    mov     BYTE PTR [rdi], \val
    inc     rdi
.endm

.macro EMIT32 val
    mov     DWORD PTR [rdi], \val
    add     rdi, 4
.endm

/* Emit load guest reg (reg_idx in eax, host dst = 0->eax, 1->ecx, 2->edx) */
.Lemit_load_eax:
    test    eax, eax
    jnz     1f
    mov     WORD PTR [rdi], 0xC031  # xor eax, eax (31 C0)
    add     rdi, 2
    ret
1:  mov     BYTE PTR [rdi], 0x8B
    mov     BYTE PTR [rdi + 1], 0x43
    shl     al, 2
    mov     BYTE PTR [rdi + 2], al
    add     rdi, 3
    ret

.Lemit_load_ecx:
    test    eax, eax
    jnz     1f
    mov     WORD PTR [rdi], 0xC931  # xor ecx, ecx (31 C9)
    add     rdi, 2
    ret
1:  mov     BYTE PTR [rdi], 0x8B
    mov     BYTE PTR [rdi + 1], 0x4B
    shl     al, 2
    mov     BYTE PTR [rdi + 2], al
    add     rdi, 3
    ret

.Lemit_load_edx:
    test    eax, eax
    jnz     1f
    mov     WORD PTR [rdi], 0xD231  # xor edx, edx (31 D2)
    add     rdi, 2
    ret
1:  mov     BYTE PTR [rdi], 0x8B
    mov     BYTE PTR [rdi + 1], 0x53
    shl     al, 2
    mov     BYTE PTR [rdi + 2], al
    add     rdi, 3
    ret

/* Emit store eax into guest reg rd (al = rd) */
.Lemit_store_eax:
    test    eax, eax
    jz      1f
    mov     BYTE PTR [rdi], 0x89
    mov     BYTE PTR [rdi + 1], 0x43
    shl     al, 2
    mov     BYTE PTR [rdi + 2], al
    add     rdi, 3
1:  ret

/* Emit store imm32 (edx) into guest reg rd (al) */
.Lemit_store_imm_rd:
    test    eax, eax
    jz      1f
    mov     BYTE PTR [rdi], 0xC7
    mov     BYTE PTR [rdi + 1], 0x43
    shl     al, 2
    mov     BYTE PTR [rdi + 2], al
    mov     DWORD PTR [rdi + 3], edx
    add     rdi, 7
1:  ret

/* Emit: mov DWORD PTR [rbx + 128], edx (next_pc) */
.Lemit_set_pc:
    mov     BYTE PTR [rdi], 0xC7
    mov     BYTE PTR [rdi + 1], 0x83
    mov     DWORD PTR [rdi + 2], 128
    mov     DWORD PTR [rdi + 6], edx
    add     rdi, 10
    ret

/* Emit: add QWORD PTR [rbx + 168], imm8 (al = count) */
.Lemit_add_insns:
    test    eax, eax
    jz      1f
    mov     BYTE PTR [rdi], 0x48
    mov     BYTE PTR [rdi + 1], 0x83
    mov     BYTE PTR [rdi + 2], 0x83
    mov     DWORD PTR [rdi + 3], 168
    mov     BYTE PTR [rdi + 7], al
    add     rdi, 8
1:  ret

/*
 * JitBlock* mq_jit_compile_block(VmCtx* ctx, uint32_t start_pc)
 * Compiles up to 24 sequential RV32IM instructions into native x86-64 bytes.
 */
.Lcompile_block:
    push    rbx
    push    rbp
    push    rsi
    push    rdi
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 88                 # 8*8+8+88 = 160 (16B aligned)
    # Locals: [rsp+32]=cache_slot, [rsp+40]=start_pc, [rsp+48]=emitted_insns, [rsp+56]=slot_idx, [rsp+64]=old_prot

    mov     rbx, rcx                # ctx
    mov     DWORD PTR [rsp + 40], edx   # start_pc

    # Find cache slot (linear probe from (pc >> 2) & 0xFFF)
    mov     eax, edx
    shr     eax, 2
    and     eax, 0xFFF
    lea     rsi, g_jit_cache[rip]
    xor     ecx, ecx
.Lcb_probe:
    mov     r8d, eax
    shl     r8, 5                   # * 32
    lea     r9, [rsi + r8]
    cmp     QWORD PTR [r9 + 0], -1
    je      .Lcb_slot_found
    inc     eax
    and     eax, 0xFFF
    inc     ecx
    cmp     ecx, 16
    jb      .Lcb_probe
    # Evict slot
.Lcb_slot_found:
    mov     QWORD PTR [rsp + 32], r9
    mov     DWORD PTR [rsp + 56], eax

    lea     rdi, g_jit_scratch[rip]
    mov     ebp, DWORD PTR [rsp + 40]   # cur_pc
    mov     r15, QWORD PTR [rbx + 144]  # guest_ram
    xor     r12d, r12d                  # emitted guest insn count

.Lcb_insn_loop:
    cmp     r12d, 24
    jae     .Lcb_close_fallthrough
    lea     eax, [ebp + 4]
    cmp     eax, DWORD PTR [rbx + 152]
    jae     .Lcb_close_fallthrough

    mov     r14d, DWORD PTR [r15 + rbp] # insn
    mov     eax, r14d
    and     eax, 0x7F                   # opcode

    # Decode fields on stack/regs:
    # rd=(insn>>7)&31, f3=(insn>>12)&7, rs1=(insn>>15)&31, rs2=(insn>>20)&31
    mov     r8d, r14d;  shr r8d, 7;  and r8d, 0x1F    # rd
    mov     r9d, r14d;  shr r9d, 12; and r9d, 0x07    # f3
    mov     r10d, r14d; shr r10d, 15; and r10d, 0x1F  # rs1
    mov     r11d, r14d; shr r11d, 20; and r11d, 0x1F  # rs2

    # --- LUI (0x37) ---
    cmp     eax, 0x37
    jne     .Lj_auipc
    mov     eax, r8d
    mov     edx, r14d
    and     edx, 0xFFFFF000
    call    .Lemit_store_imm_rd
    jmp     .Lj_next_insn

.Lj_auipc:
    cmp     eax, 0x17
    jne     .Lj_opimm
    mov     eax, r8d
    mov     edx, r14d
    and     edx, 0xFFFFF000
    add     edx, ebp
    call    .Lemit_store_imm_rd
    jmp     .Lj_next_insn

.Lj_opimm:
    cmp     eax, 0x13
    jne     .Lj_op
    mov     r13d, r14d
    sar     r13d, 20                # imm12

    mov     eax, r10d
    call    .Lemit_load_eax
    cmp     r9d, 0; jne 1f          # ADDI
    EMIT8   0x05; EMIT32 r13d
    jmp     .Lj_store_rd_next
1:  cmp     r9d, 2; jne 2f          # SLTI
    EMIT8   0x3D; EMIT32 r13d
    EMIT8   0x0F; EMIT8 0x9C; EMIT8 0xC0
    EMIT8   0x0F; EMIT8 0xB6; EMIT8 0xC0
    jmp     .Lj_store_rd_next
2:  cmp     r9d, 3; jne 3f          # SLTIU
    EMIT8   0x3D; EMIT32 r13d
    EMIT8   0x0F; EMIT8 0x92; EMIT8 0xC0
    EMIT8   0x0F; EMIT8 0xB6; EMIT8 0xC0
    jmp     .Lj_store_rd_next
3:  cmp     r9d, 4; jne 4f          # XORI
    EMIT8   0x35; EMIT32 r13d; jmp .Lj_store_rd_next
4:  cmp     r9d, 6; jne 5f          # ORI
    EMIT8   0x0D; EMIT32 r13d; jmp .Lj_store_rd_next
5:  cmp     r9d, 7; jne 6f          # ANDI
    EMIT8   0x25; EMIT32 r13d; jmp .Lj_store_rd_next
6:  cmp     r9d, 1; jne 7f          # SLLI
    EMIT8   0xC1; EMIT8 0xE0; EMIT8 r11b; jmp .Lj_store_rd_next
7:  cmp     r9d, 5; jne .Lj_fallback
    bt      r14d, 30; jc 8f         # SRLI vs SRAI
    EMIT8   0xC1; EMIT8 0xE8; EMIT8 r11b; jmp .Lj_store_rd_next
8:  EMIT8   0xC1; EMIT8 0xF8; EMIT8 r11b
.Lj_store_rd_next:
    mov     eax, r8d
    call    .Lemit_store_eax
    jmp     .Lj_next_insn

.Lj_op:
    cmp     eax, 0x33
    jne     .Lj_load
    mov     ecx, r14d
    shr     ecx, 25                 # funct7
    cmp     ecx, 1
    jne     .Lj_op_alu
    test    r9d, r9d                # MUL (f3==0) compiled natively; DIV/REM fall back cleanly
    jnz     .Lj_fallback
    mov     eax, r10d; call .Lemit_load_eax
    mov     eax, r11d; call .Lemit_load_ecx
    EMIT8   0x0F; EMIT8 0xAF; EMIT8 0xC1    # imul eax, ecx
    jmp     .Lj_store_rd_next

.Lj_op_alu:
    mov     eax, r10d; call .Lemit_load_eax
    mov     eax, r11d; call .Lemit_load_ecx
    cmp     r9d, 0; jne 1f
    bt      r14d, 30; jc .Lj_sub
    EMIT8   0x01; EMIT8 0xC8; jmp .Lj_store_rd_next   # add eax, ecx
.Lj_sub:
    EMIT8   0x29; EMIT8 0xC8; jmp .Lj_store_rd_next   # sub eax, ecx
1:  cmp     r9d, 1; jne 2f
    EMIT8   0xD3; EMIT8 0xE0; jmp .Lj_store_rd_next   # shl eax, cl
2:  cmp     r9d, 2; jne 3f
    EMIT8   0x39; EMIT8 0xC8; EMIT8 0x0F; EMIT8 0x9C; EMIT8 0xC0; EMIT8 0x0F; EMIT8 0xB6; EMIT8 0xC0
    jmp     .Lj_store_rd_next
3:  cmp     r9d, 3; jne 4f
    EMIT8   0x39; EMIT8 0xC8; EMIT8 0x0F; EMIT8 0x92; EMIT8 0xC0; EMIT8 0x0F; EMIT8 0xB6; EMIT8 0xC0
    jmp     .Lj_store_rd_next
4:  cmp     r9d, 4; jne 5f
    EMIT8   0x31; EMIT8 0xC8; jmp .Lj_store_rd_next   # xor eax, ecx
5:  cmp     r9d, 5; jne 6f
    bt      r14d, 30; jc .Lj_sra
    EMIT8   0xD3; EMIT8 0xE8; jmp .Lj_store_rd_next
.Lj_sra:
    EMIT8   0xD3; EMIT8 0xF8; jmp .Lj_store_rd_next
6:  cmp     r9d, 6; jne 7f
    EMIT8   0x09; EMIT8 0xC8; jmp .Lj_store_rd_next   # or eax, ecx
7:  cmp     r9d, 7; jne .Lj_fallback
    EMIT8   0x21; EMIT8 0xC8; jmp .Lj_store_rd_next   # and eax, ecx

.Lj_load:
    cmp     eax, 0x03
    jne     .Lj_store
    mov     r13d, r14d; sar r13d, 20    # imm12
    # Width limit: 0/4 -> 0xFFFFF, 1/5 -> 0xFFFFE, 2 -> 0xFFFFC
    mov     ecx, 0xFFFFF
    cmp     r9d, 1; je 1f; cmp r9d, 5; je 1f
    cmp     r9d, 2; je 2f
    jmp     .Lj_ld_emit
1:  mov     ecx, 0xFFFFE; jmp .Lj_ld_emit
2:  mov     ecx, 0xFFFFC
.Lj_ld_emit:
    push    rcx                         # limit
    mov     eax, r10d; call .Lemit_load_ecx
    EMIT8   0x81; EMIT8 0xC1; EMIT32 r13d   # add ecx, imm12
    pop     rcx
    EMIT8   0xBA; EMIT32 ecx                # mov edx, limit
    EMIT8   0x39; EMIT8 0xD1                # cmp ecx, edx
    EMIT8   0x76; mov rsi, rdi; EMIT8 0     # jbe ok (patch rel8 in rsi)
    # Bounds trap OOB:
    EMIT8   0x89; EMIT8 0x8B; EMIT32 132    # mov [rbx+132], ecx (fault_addr)
    EMIT8   0xC7; EMIT8 0x83; EMIT32 140; EMIT32 r14d   # fault_insn
    mov     edx, ebp; call .Lemit_set_pc
    lea     eax, [r12d + 1]; call .Lemit_add_insns
    EMIT8   0xB8; EMIT32 2; EMIT8 0xC3      # mov eax, 2 (TRAP_OOB); ret
    # Patch jbe rel8
    mov     rax, rdi; sub rax, rsi; dec rax; mov BYTE PTR [rsi], al
    # Page heatmap: mov edi, ecx (89 CF); shr edi, 12 (C1 EF 0C); inc DWORD PTR [r14 + rdi*4] (41 FF 04 BE)
    EMIT8   0x89; EMIT8 0xCF
    EMIT8   0xC1; EMIT8 0xEF; EMIT8 0x0C
    EMIT8   0x41; EMIT8 0xFF; EMIT8 0x04; EMIT8 0xBE
    # Load [rbp + rcx + 0]
    cmp     r9d, 0; jne 1f; EMIT8 0x0F; EMIT8 0xBE; EMIT8 0x44; EMIT8 0x0D; EMIT8 0x00; jmp .Lj_store_rd_next
1:  cmp     r9d, 1; jne 2f; EMIT8 0x0F; EMIT8 0xBF; EMIT8 0x44; EMIT8 0x0D; EMIT8 0x00; jmp .Lj_store_rd_next
2:  cmp     r9d, 2; jne 3f; EMIT8 0x8B; EMIT8 0x44; EMIT8 0x0D; EMIT8 0x00; jmp .Lj_store_rd_next
3:  cmp     r9d, 4; jne 4f; EMIT8 0x0F; EMIT8 0xB6; EMIT8 0x44; EMIT8 0x0D; EMIT8 0x00; jmp .Lj_store_rd_next
4:  cmp     r9d, 5; jne .Lj_fallback; EMIT8 0x0F; EMIT8 0xB7; EMIT8 0x44; EMIT8 0x0D; EMIT8 0x00; jmp .Lj_store_rd_next

.Lj_store:
    cmp     eax, 0x23
    jne     .Lj_branch
    mov     r13d, r14d; sar r13d, 20; and r13d, 0xFFFFFFE0; or r13d, r8d    # S-imm12
    mov     ecx, 0xFFFFF; mov edx, 1
    cmp     r9d, 1; jne 1f; mov ecx, 0xFFFFE; mov edx, 2
1:  cmp     r9d, 2; jne 2f; mov ecx, 0xFFFFC; mov edx, 4
2:  push    rdx                         # width
    push    rcx                         # limit
    mov     eax, r10d; call .Lemit_load_ecx
    EMIT8   0x81; EMIT8 0xC1; EMIT32 r13d   # add ecx, imm12
    pop     rcx
    # Bounds check
    EMIT8   0xBA; EMIT32 ecx
    EMIT8   0x39; EMIT8 0xD1                # cmp ecx, edx
    EMIT8   0x76; mov rsi, rdi; EMIT8 0     # jbe bounds_ok
    EMIT8   0x89; EMIT8 0x8B; EMIT32 132
    EMIT8   0xC7; EMIT8 0x83; EMIT32 140; EMIT32 r14d
    mov     edx, ebp; call .Lemit_set_pc
    lea     eax, [r12d + 1]; call .Lemit_add_insns
    EMIT8   0xB8; EMIT32 2; EMIT8 0xC3
    mov     rax, rdi; sub rax, rsi; dec rax; mov BYTE PTR [rsi], al

    # W^X Guard: if (ecx < r13d /*text_end*/ && ecx + width > r12d /*text_start*/) -> TRAP_WX (3)!
    pop     rdx                         # width (1, 2, or 4)
    EMIT8   0x44; EMIT8 0x39; EMIT8 0xE9    # cmp ecx, r13d
    EMIT8   0x73; mov rsi, rdi; EMIT8 0     # jae wx_ok1
    EMIT8   0x8D; EMIT8 0x41; EMIT8 dl      # lea eax, [rcx + width]
    EMIT8   0x44; EMIT8 0x39; EMIT8 0xE0    # cmp eax, r12d
    EMIT8   0x76; mov r8,  rdi; EMIT8 0     # jbe wx_ok2
    # Trap WX:
    EMIT8   0x89; EMIT8 0x8B; EMIT32 132
    EMIT8   0xC7; EMIT8 0x83; EMIT32 140; EMIT32 r14d
    mov     edx, ebp; call .Lemit_set_pc
    lea     eax, [r12d + 1]; call .Lemit_add_insns
    EMIT8   0xB8; EMIT32 3; EMIT8 0xC3      # mov eax, 3 (TRAP_WX); ret
    mov     rax, rdi; sub rax, rsi; dec rax; mov BYTE PTR [rsi], al
    mov     rax, rdi; sub rax, r8;  dec rax; mov BYTE PTR [r8], al

    # Heatmap hit
    EMIT8   0x89; EMIT8 0xCF
    EMIT8   0xC1; EMIT8 0xEF; EMIT8 0x0C
    EMIT8   0x41; EMIT8 0xFF; EMIT8 0x04; EMIT8 0xBE

    # Emit store [rbp + rcx + 0], edx
    mov     eax, r11d; call .Lemit_load_edx
    cmp     r9d, 0; jne 1f; EMIT8 0x88; EMIT8 0x54; EMIT8 0x0D; EMIT8 0x00; jmp .Lj_next_insn
1:  cmp     r9d, 1; jne 2f; EMIT8 0x66; EMIT8 0x89; EMIT8 0x54; EMIT8 0x0D; EMIT8 0x00; jmp .Lj_next_insn
2:  cmp     r9d, 2; jne .Lj_fallback; EMIT8 0x89; EMIT8 0x54; EMIT8 0x0D; EMIT8 0x00; jmp .Lj_next_insn

.Lj_branch:
    # --- Block Terminators: BRANCH(0x63), JAL(0x6F), JALR(0x67), SYSTEM(0x73), FENCE(0x0F) ---
    cmp     eax, 0x63
    jne     .Lj_jal
    # B-imm
    mov     eax, r14d; sar eax, 31; shl eax, 12
    mov     ecx, r14d; shl ecx, 4;  and ecx, 0x800; or eax, ecx
    mov     ecx, r14d; shr ecx, 20; and ecx, 0x7E0; or eax, ecx
    mov     ecx, r14d; shr ecx, 7;  and ecx, 0x1E;  or eax, ecx
    lea     r13d, [ebp + eax]       # taken_target

    mov     eax, r10d; call .Lemit_load_eax
    mov     eax, r11d; call .Lemit_load_ecx
    EMIT8   0x39; EMIT8 0xC8        # cmp eax, ecx

    # Select jcc opcode (0F 8x rel32)
    mov     dl, 0x84                # BEQ -> je
    cmp     r9d, 0; je .Lj_br_j
    mov     dl, 0x85; cmp r9d, 1; je .Lj_br_j
    mov     dl, 0x8C; cmp r9d, 4; je .Lj_br_j
    mov     dl, 0x8D; cmp r9d, 5; je .Lj_br_j
    mov     dl, 0x82; cmp r9d, 6; je .Lj_br_j
    mov     dl, 0x83; cmp r9d, 7; je .Lj_br_j
    jmp     .Lj_fallback
.Lj_br_j:
    EMIT8   0x0F; EMIT8 dl
    mov     rsi, rdi
    EMIT32  0                       # rel32 patch
    # Not taken:
    lea     edx, [ebp + 4]
    call    .Lemit_set_pc
    inc     r12d
    mov     eax, r12d; call .Lemit_add_insns
    EMIT8   0x31; EMIT8 0xC0; EMIT8 0xC3
    # Taken:
    mov     rax, rdi; sub rax, rsi; sub rax, 4; mov DWORD PTR [rsi], eax
    mov     edx, r13d
    call    .Lemit_set_pc
    mov     eax, r12d; call .Lemit_add_insns
    EMIT8   0x31; EMIT8 0xC0; EMIT8 0xC3
    add     ebp, 4
    jmp     .Lcb_finalize

.Lj_jal:
    cmp     eax, 0x6F
    jne     .Lj_jalr
    mov     eax, r14d; sar eax, 31; shl eax, 20
    mov     ecx, r14d; and ecx, 0x000FF000; or eax, ecx
    mov     ecx, r14d; shr ecx, 9;  and ecx, 0x00000800; or eax, ecx
    mov     ecx, r14d; shr ecx, 20; and ecx, 0x000007FE; or eax, ecx
    lea     r13d, [ebp + eax]       # target
    mov     eax, r8d
    lea     edx, [ebp + 4]
    call    .Lemit_store_imm_rd

    # Native Self-Loop Chaining: if rd == 0 (j loop) and target == block start_pc,
    # emit direct x86-64 jb back to native byte 0 (with watchdog guard)!
    test    r8d, r8d
    jnz     .Lj_jal_exit
    cmp     r13d, DWORD PTR [rsp + 40]
    jne     .Lj_jal_exit
    inc     r12d
    mov     eax, r12d; call .Lemit_add_insns
    # mov rax, [rbx+168]; cmp rax, [rbx+240]; jb native_0
    EMIT8   0x48; EMIT8 0x8B; EMIT8 0x83; EMIT32 168
    EMIT8   0x48; EMIT8 0x3B; EMIT8 0x83; EMIT32 240
    EMIT8   0x0F; EMIT8 0x82
    lea     rax, g_jit_scratch[rip]
    sub     rax, rdi
    sub     rax, 4                  # rel32 = -(cur_offset + 4)
    EMIT32  eax
    mov     edx, r13d
    call    .Lemit_set_pc
    EMIT8   0xB8; EMIT32 6; EMIT8 0xC3  # watchdog limit
    add     ebp, 4
    jmp     .Lcb_finalize

.Lj_jal_exit:
    mov     edx, r13d
    call    .Lemit_set_pc
    inc     r12d
    mov     eax, r12d; call .Lemit_add_insns
    EMIT8   0x31; EMIT8 0xC0; EMIT8 0xC3
    add     ebp, 4
    jmp     .Lcb_finalize

.Lj_jalr:
    cmp     eax, 0x67
    jne     .Lj_sys
    mov     r13d, r14d; sar r13d, 20    # imm12
    mov     eax, r10d; call .Lemit_load_eax
    EMIT8   0x05; EMIT32 r13d           # add eax, imm12
    EMIT8   0x83; EMIT8 0xE0; EMIT8 0xFE    # and eax, -2
    EMIT8   0x89; EMIT8 0x83; EMIT32 128    # mov [rbx+128], eax (set pc BEFORE rd overwrite!)
    mov     eax, r8d
    lea     edx, [ebp + 4]
    call    .Lemit_store_imm_rd
    inc     r12d
    mov     eax, r12d; call .Lemit_add_insns
    EMIT8   0x31; EMIT8 0xC0; EMIT8 0xC3
    add     ebp, 4
    jmp     .Lcb_finalize

.Lj_sys:
    cmp     eax, 0x0F               # FENCE -> nop
    je      .Lj_next_insn
    cmp     eax, 0x73               # ECALL
    jne     .Lj_fallback
    lea     edx, [ebp + 4]
    call    .Lemit_set_pc
    inc     r12d
    mov     eax, r12d; call .Lemit_add_insns
    EMIT8   0xB8; EMIT32 1; EMIT8 0xC3  # mov eax, 1 (ECALL); ret
    add     ebp, 4
    jmp     .Lcb_finalize

.Lj_fallback:
    # Either unsupported insn or DIV/REM inside block -> commit preceding insns & return 4 (interp step)
    mov     edx, ebp
    call    .Lemit_set_pc
    mov     eax, r12d; call .Lemit_add_insns
    EMIT8   0xB8; EMIT32 4; EMIT8 0xC3
    jmp     .Lcb_finalize

.Lj_next_insn:
    add     ebp, 4
    inc     r12d
    jmp     .Lcb_insn_loop

.Lcb_close_fallthrough:
    mov     edx, ebp
    call    .Lemit_set_pc
    mov     eax, r12d; call .Lemit_add_insns
    EMIT8   0x31; EMIT8 0xC0; EMIT8 0xC3

.Lcb_finalize:
    # Compute native byte length = rdi - &g_jit_scratch
    lea     rax, g_jit_scratch[rip]
    sub     rdi, rax
    mov     r14, rdi                # native_len
    add     QWORD PTR [rbx + 232], r14

    # Allocate W^X page via VirtualAlloc(RW) -> memcpy -> VirtualProtect(RX) -> FlushInstructionCache
    mov     r9, QWORD PTR [rsp + 32]
    mov     rax, QWORD PTR [r9 + 8]
    test    rax, rax
    jz      1f
    mov     rcx, rax
    xor     edx, edx
    mov     r8d, 0x8000
    call    VirtualFree
1:  xor     ecx, ecx
    mov     edx, 4096
    mov     r8d, 0x3000
    mov     r9d, 4                  # PAGE_READWRITE
    call    VirtualAlloc
    mov     rsi, rax                # native_ptr

    mov     rcx, rsi
    lea     rdx, g_jit_scratch[rip]
    mov     r8, r14
    call    memcpy

    mov     rcx, rsi
    mov     rdx, r14
    mov     r8d, 0x20               # PAGE_EXECUTE_READ (strict W^X!)
    lea     r9, [rsp + 64]
    call    VirtualProtect

    call    GetCurrentProcess
    mov     rcx, rax
    mov     rdx, rsi
    mov     r8, r14
    call    FlushInstructionCache

    # Populate cache entry
    mov     r9, QWORD PTR [rsp + 32]
    mov     eax, DWORD PTR [rsp + 40]
    mov     QWORD PTR [r9 + 0], rax     # guest_pc
    mov     QWORD PTR [r9 + 8], rsi     # native_ptr
    mov     DWORD PTR [r9 + 16], r14d   # native_len
    mov     DWORD PTR [r9 + 20], ebp    # guest_end_pc
    mov     DWORD PTR [r9 + 24], r12d   # guest_insns
    mov     DWORD PTR [r9 + 28], 0      # exec_count

    inc     QWORD PTR [rbx + 216]       # jit_blocks_cnt++

    # Record slot index in compile order table (max 256)
    mov     ecx, DWORD PTR g_jit_order_cnt[rip]
    cmp     ecx, 256
    jae     2f
    lea     rax, g_jit_order_idx[rip]
    mov     edx, DWORD PTR [rsp + 56]
    mov     DWORD PTR [rax + rcx*4], edx
    inc     ecx
    mov     DWORD PTR g_jit_order_cnt[rip], ecx
2:
    mov     rax, r9
    add     rsp, 88
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbp
    pop     rbx
    ret

/*
 * int mq_jit_run(VmCtx* ctx)
 * Direct-dispatch Dynamic Binary Translation runner: pins host registers ONCE across
 * all cached native block executions to eliminate trampoline overhead.
 */
mq_jit_run:
    push    rbx
    push    rbp
    push    rsi
    push    rdi
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 40                 # 8*8+8+40 = 112 (16B aligned)

    mov     rbx, rcx
    mov     rbp, QWORD PTR [rbx + 144]
    mov     r12d, DWORD PTR [rbx + 156]
    mov     r13d, DWORD PTR [rbx + 160]
    mov     r14, QWORD PTR [rbx + 272]
    lea     r15, g_jit_cache[rip]

.Ljr_disp:
    cmp     DWORD PTR [rbx + 136], 0
    jne     .Ljr_exit
    mov     rax, QWORD PTR [rbx + 168]
    cmp     rax, QWORD PTR [rbx + 240]
    jae     .Ljr_limit

    mov     edx, DWORD PTR [rbx + 128]  # pc
    lea     eax, [edx + 4]
    cmp     eax, DWORD PTR [rbx + 152]
    ja      .Ljr_pc_oob
    test    edx, 3
    jnz     .Ljr_pc_oob

    mov     eax, edx
    shr     eax, 2
    and     eax, 0xFFF
    xor     ecx, ecx
.Ljr_find:
    mov     r8d, eax
    shl     r8, 5
    lea     rdi, [r15 + r8]
    mov     r9, QWORD PTR [rdi + 0]
    cmp     r9, rdx
    je      .Ljr_hit
    cmp     r9, -1
    je      .Ljr_miss
    inc     eax
    and     eax, 0xFFF
    inc     ecx
    cmp     ecx, 16
    jb      .Ljr_find

.Ljr_miss:
    mov     rcx, rbx
    call    .Lcompile_block
    mov     rdi, rax
    jmp     .Ljr_exec

.Ljr_hit:
    inc     QWORD PTR [rbx + 224]       # jit_cache_hits++
.Ljr_exec:
    inc     DWORD PTR [rdi + 28]        # block->exec_count++
    call    QWORD PTR [rdi + 8]         # Direct jump into W^X native x86-64 block!

    # exit_code in eax: 0=continue, 1=ecall, 2=oob, 3=wx, 4=interp_fallback
    cmp     eax, 0
    je      .Ljr_disp
    cmp     eax, 1
    je      .Ljr_ecall
    cmp     eax, 2
    je      .Ljr_oob
    cmp     eax, 3
    je      .Ljr_wx
    mov     rcx, rbx
    call    mq_interp_step
    jmp     .Ljr_disp

.Ljr_ecall:
    mov     rcx, rbx
    call    mq_vm_syscall
    jmp     .Ljr_disp

.Ljr_pc_oob:
    mov     DWORD PTR [rbx + 132], edx
.Ljr_oob:
    mov     DWORD PTR [rbx + 136], 2
    jmp     .Ljr_exit
.Ljr_wx:
    mov     DWORD PTR [rbx + 136], 3
    jmp     .Ljr_exit
.Ljr_limit:
    mov     DWORD PTR [rbx + 136], 6
.Ljr_exit:
    mov     eax, DWORD PTR [rbx + 136]
    add     rsp, 40
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbp
    pop     rbx
    ret
