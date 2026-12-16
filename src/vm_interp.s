.intel_syntax noprefix

/*
 * vm_interp.s - Native x86-64 RV32IM Fetch-Decode-Execute Interpreter
 * Exercises bit-field decoding, addressing modes, hardware W^X & bounds checks,
 * memory heatmap profiling, and safe RV32M divide-by-zero handling.
 */

.extern mq_vm_syscall

.text
.globl mq_interp_step
.globl mq_interp_run

/*
 * int mq_interp_step(VmCtx* ctx)
 * Executes 1 RV32IM instruction at ctx->pc.
 * Returns ctx->status (0 = continue, !=0 = halted or trapped).
 */
mq_interp_step:
    push    rbx
    push    rbp
    push    rsi
    push    rdi
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 40                 # 8*8 + 8 + 40 = 112 (16B aligned)

    mov     rbx, rcx                # ctx
    mov     DWORD PTR [rbx + 0], 0  # x0 always 0
    mov     r12d, DWORD PTR [rbx + 128]   # pc
    mov     r13, QWORD PTR [rbx + 144]    # ram

    # PC bounds + alignment check
    lea     eax, [r12 + 4]
    cmp     eax, DWORD PTR [rbx + 152]
    ja      .Ltrap_pc_oob
    test    r12d, 3
    jnz     .Ltrap_pc_oob

    # Fetch 32-bit instruction & update heatmap for instruction page
    mov     r14d, DWORD PTR [r13 + r12]   # insn
    mov     rax, QWORD PTR [rbx + 272]
    mov     ecx, r12d
    shr     ecx, 12
    inc     DWORD PTR [rax + rcx*4]

    inc     QWORD PTR [rbx + 168]   # insn_count++
    lea     r15d, [r12d + 4]        # default next_pc = pc + 4

    # Extract fields:
    #   opcode = insn & 0x7F
    #   rd     = (insn >> 7) & 0x1F  -> r8d
    #   funct3 = (insn >> 12) & 0x07 -> r9d
    #   rs1    = (insn >> 15) & 0x1F -> r10d
    #   rs2    = (insn >> 20) & 0x1F -> r11d
    mov     r8d, r14d;  shr r8d, 7;   and r8d, 0x1F
    mov     r9d, r14d;  shr r9d, 12;  and r9d, 0x07
    mov     r10d, r14d; shr r10d, 15; and r10d, 0x1F
    mov     r11d, r14d; shr r11d, 20; and r11d, 0x1F

    mov     eax, r14d
    and     eax, 0x7F               # opcode

    # --- LUI (0x37) ---
    cmp     eax, 0x37
    jne     .Lchk_auipc
    inc     QWORD PTR [rbx + 176]
    mov     edx, r14d
    and     edx, 0xFFFFF000
    jmp     .Lwrite_rd

.Lchk_auipc:
    # --- AUIPC (0x17) ---
    cmp     eax, 0x17
    jne     .Lchk_jal
    inc     QWORD PTR [rbx + 176]
    mov     edx, r14d
    and     edx, 0xFFFFF000
    add     edx, r12d
    jmp     .Lwrite_rd

.Lchk_jal:
    # --- JAL (0x6F) ---
    cmp     eax, 0x6F
    jne     .Lchk_jalr
    inc     QWORD PTR [rbx + 192]
    # J-type imm: bit20(31) | bits10:1(30:21) | bit11(20) | bits19:12(19:12)
    mov     eax, r14d
    sar     eax, 31
    shl     eax, 20
    mov     ecx, r14d; and ecx, 0x000FF000; or eax, ecx
    mov     ecx, r14d; shr ecx, 9;  and ecx, 0x00000800; or eax, ecx
    mov     ecx, r14d; shr ecx, 20; and ecx, 0x000007FE; or eax, ecx
    mov     edx, r15d               # return addr = pc + 4
    lea     r15d, [r12d + eax]      # target
    jmp     .Lwrite_rd

.Lchk_jalr:
    # --- JALR (0x67) ---
    cmp     eax, 0x67
    jne     .Lchk_branch
    inc     QWORD PTR [rbx + 192]
    mov     eax, r14d
    sar     eax, 20                 # sign-ext imm12
    add     eax, DWORD PTR [rbx + r10*4]
    and     eax, -2
    mov     edx, r15d               # rd = pc + 4
    mov     r15d, eax               # next_pc
    jmp     .Lwrite_rd

.Lchk_branch:
    # --- BRANCH (0x63) ---
    cmp     eax, 0x63
    jne     .Lchk_load
    inc     QWORD PTR [rbx + 192]
    mov     esi, DWORD PTR [rbx + r10*4]    # val1
    mov     edi, DWORD PTR [rbx + r11*4]    # val2
    xor     ecx, ecx                        # taken flag
    cmp     r9d, 0; jne 1f; cmp esi, edi; sete cl;  jmp .Lbr_eval
1:  cmp     r9d, 1; jne 2f; cmp esi, edi; setne cl; jmp .Lbr_eval
2:  cmp     r9d, 4; jne 3f; cmp esi, edi; setl cl;  jmp .Lbr_eval
3:  cmp     r9d, 5; jne 4f; cmp esi, edi; setge cl; jmp .Lbr_eval
4:  cmp     r9d, 6; jne 5f; cmp esi, edi; setb cl;  jmp .Lbr_eval
5:  cmp     r9d, 7; jne .Ltrap_illegal; cmp esi, edi; setae cl
.Lbr_eval:
    test    cl, cl
    jz      .Lcommit_pc
    # B-type imm
    mov     eax, r14d; sar eax, 31; shl eax, 12
    mov     ecx, r14d; shl ecx, 4;  and ecx, 0x800;  or eax, ecx
    mov     ecx, r14d; shr ecx, 20; and ecx, 0x7E0;  or eax, ecx
    mov     ecx, r14d; shr ecx, 7;  and ecx, 0x1E;   or eax, ecx
    lea     r15d, [r12d + eax]
    jmp     .Lcommit_pc

.Lchk_load:
    # --- LOAD (0x03) ---
    cmp     eax, 0x03
    jne     .Lchk_store
    inc     QWORD PTR [rbx + 184]
    mov     esi, r14d
    sar     esi, 20                 # imm12
    add     esi, DWORD PTR [rbx + r10*4]    # effective addr
    # Width check: f3=0/4 -> 1B, f3=1/5 -> 2B, f3=2 -> 4B
    mov     ecx, 1
    cmp     r9d, 1; je .Lld_w2; cmp r9d, 5; je .Lld_w2
    cmp     r9d, 2; je .Lld_w4
    jmp     .Lld_chk
.Lld_w2: mov ecx, 2; jmp .Lld_chk
.Lld_w4: mov ecx, 4
.Lld_chk:
    mov     rax, rsi
    add     rax, rcx
    mov     edi, DWORD PTR [rbx + 152]
    cmp     rax, rdi
    ja      .Ltrap_mem_oob

    # Heatmap hit
    mov     rax, QWORD PTR [rbx + 272]
    mov     ecx, esi
    shr     ecx, 12
    inc     DWORD PTR [rax + rcx*4]

    cmp     r9d, 0; jne 1f; movsx edx, BYTE  PTR [r13 + rsi]; jmp .Lwrite_rd
1:  cmp     r9d, 1; jne 2f; movsx edx, WORD  PTR [r13 + rsi]; jmp .Lwrite_rd
2:  cmp     r9d, 2; jne 3f; mov   edx, DWORD PTR [r13 + rsi]; jmp .Lwrite_rd
3:  cmp     r9d, 4; jne 4f; movzx edx, BYTE  PTR [r13 + rsi]; jmp .Lwrite_rd
4:  cmp     r9d, 5; jne .Ltrap_illegal; movzx edx, WORD PTR [r13 + rsi]; jmp .Lwrite_rd

.Lchk_store:
    # --- STORE (0x23) ---
    cmp     eax, 0x23
    jne     .Lchk_opimm
    inc     QWORD PTR [rbx + 184]
    # S-type imm: (insn[31:25] << 5) | insn[11:7]
    mov     esi, r14d
    sar     esi, 20
    and     esi, 0xFFFFFFE0
    or      esi, r8d                # imm12 in esi
    add     esi, DWORD PTR [rbx + r10*4]    # addr

    mov     ecx, 1
    cmp     r9d, 1; jne 1f; mov ecx, 2
1:  cmp     r9d, 2; jne 2f; mov ecx, 4
2:  mov     rax, rsi
    add     rax, rcx
    mov     edi, DWORD PTR [rbx + 152]
    cmp     rax, rdi
    ja      .Ltrap_mem_oob

    # W^X Check: block stores into [text_start, text_end)
    cmp     esi, DWORD PTR [rbx + 160]      # addr >= text_end -> ok
    jae     .Lst_wx_ok
    cmp     eax, DWORD PTR [rbx + 156]      # end <= text_start -> ok
    jbe     .Lst_wx_ok
    jmp     .Ltrap_wx

.Lst_wx_ok:
    mov     rax, QWORD PTR [rbx + 272]
    mov     ecx, esi
    shr     ecx, 12
    inc     DWORD PTR [rax + rcx*4]

    mov     edx, DWORD PTR [rbx + r11*4]    # rs2 value
    cmp     r9d, 0; jne 1f; mov BYTE  PTR [r13 + rsi], dl;  jmp .Lcommit_pc
1:  cmp     r9d, 1; jne 2f; mov WORD  PTR [r13 + rsi], dx;  jmp .Lcommit_pc
2:  cmp     r9d, 2; jne .Ltrap_illegal; mov DWORD PTR [r13 + rsi], edx; jmp .Lcommit_pc

.Lchk_opimm:
    # --- OP-IMM (0x13) ---
    cmp     eax, 0x13
    jne     .Lchk_op
    inc     QWORD PTR [rbx + 176]
    mov     esi, DWORD PTR [rbx + r10*4]    # rs1
    mov     edi, r14d
    sar     edi, 20                         # imm12
    cmp     r9d, 0; jne 1f; lea edx, [esi + edi]; jmp .Lwrite_rd
1:  cmp     r9d, 2; jne 2f; cmp esi, edi; setl dl; movzx edx, dl; jmp .Lwrite_rd
2:  cmp     r9d, 3; jne 3f; cmp esi, edi; setb dl; movzx edx, dl; jmp .Lwrite_rd
3:  cmp     r9d, 4; jne 4f; mov edx, esi; xor edx, edi; jmp .Lwrite_rd
4:  cmp     r9d, 6; jne 5f; mov edx, esi; or  edx, edi; jmp .Lwrite_rd
5:  cmp     r9d, 7; jne 6f; mov edx, esi; and edx, edi; jmp .Lwrite_rd
6:  mov     ecx, r11d                       # shamt = bits 24:20
    cmp     r9d, 1; jne 7f; mov edx, esi; shl edx, cl; jmp .Lwrite_rd
7:  cmp     r9d, 5; jne .Ltrap_illegal
    bt      r14d, 30
    jc      8f
    mov     edx, esi; shr edx, cl; jmp .Lwrite_rd
8:  mov     edx, esi; sar edx, cl; jmp .Lwrite_rd

.Lchk_op:
    # --- OP (0x33) & RV32M ---
    cmp     eax, 0x33
    jne     .Lchk_sys
    mov     esi, DWORD PTR [rbx + r10*4]    # rs1
    mov     edi, DWORD PTR [rbx + r11*4]    # rs2
    mov     eax, r14d
    shr     eax, 25                         # funct7

    cmp     eax, 1
    je      .Ldo_rvm

    inc     QWORD PTR [rbx + 176]
    mov     ecx, edi
    and     ecx, 0x1F
    cmp     r9d, 0; jne 1f
    bt      r14d, 30; jc .Lsub
    lea     edx, [esi + edi]; jmp .Lwrite_rd
.Lsub:
    mov     edx, esi; sub edx, edi; jmp .Lwrite_rd
1:  cmp     r9d, 1; jne 2f; mov edx, esi; shl edx, cl; jmp .Lwrite_rd
2:  cmp     r9d, 2; jne 3f; cmp esi, edi; setl dl; movzx edx, dl; jmp .Lwrite_rd
3:  cmp     r9d, 3; jne 4f; cmp esi, edi; setb dl; movzx edx, dl; jmp .Lwrite_rd
4:  cmp     r9d, 4; jne 5f; mov edx, esi; xor edx, edi; jmp .Lwrite_rd
5:  cmp     r9d, 5; jne 6f
    bt      r14d, 30; jc .Lsra
    mov     edx, esi; shr edx, cl; jmp .Lwrite_rd
.Lsra:
    mov     edx, esi; sar edx, cl; jmp .Lwrite_rd
6:  cmp     r9d, 6; jne 7f; mov edx, esi; or edx, edi; jmp .Lwrite_rd
7:  cmp     r9d, 7; jne .Ltrap_illegal; mov edx, esi; and edx, edi; jmp .Lwrite_rd

.Ldo_rvm:
    inc     QWORD PTR [rbx + 200]           # mul_count++
    cmp     r9d, 0; jne 1f                  # MUL
    mov     edx, esi; imul edx, edi; jmp .Lwrite_rd
1:  cmp     r9d, 1; jne 2f                  # MULH
    movsxd  rax, esi; movsxd rcx, edi; imul rcx; shr rax, 32; mov edx, eax; jmp .Lwrite_rd
2:  cmp     r9d, 2; jne 3f                  # MULHSU
    movsxd  rax, esi; mov ecx, edi; imul rcx; shr rax, 32; mov edx, eax; jmp .Lwrite_rd
3:  cmp     r9d, 3; jne 4f                  # MULHU
    mov     eax, esi; mov ecx, edi; mul rcx; shr rax, 32; mov edx, eax; jmp .Lwrite_rd
4:  cmp     r9d, 4; jne 5f                  # DIV
    test    edi, edi; jnz .Ldiv_nz; mov edx, -1; jmp .Lwrite_rd
.Ldiv_nz:
    cmp     esi, 0x80000000; jne .Ldiv_ok; cmp edi, -1; jne .Ldiv_ok; mov edx, esi; jmp .Lwrite_rd
.Ldiv_ok:
    mov     eax, esi; cdq; idiv edi; mov edx, eax; jmp .Lwrite_rd
5:  cmp     r9d, 5; jne 6f                  # DIVU
    test    edi, edi; jnz .Ldivu_ok; mov edx, -1; jmp .Lwrite_rd
.Ldivu_ok:
    mov     eax, esi; xor edx, edx; div edi; mov edx, eax; jmp .Lwrite_rd
6:  cmp     r9d, 6; jne 7f                  # REM
    test    edi, edi; jnz .Lrem_nz; mov edx, esi; jmp .Lwrite_rd
.Lrem_nz:
    cmp     esi, 0x80000000; jne .Lrem_ok; cmp edi, -1; jne .Lrem_ok; xor edx, edx; jmp .Lwrite_rd
.Lrem_ok:
    mov     eax, esi; cdq; idiv edi; jmp .Lwrite_rd
7:  cmp     r9d, 7; jne .Ltrap_illegal      # REMU
    test    edi, edi; jnz .Lremu_ok; mov edx, esi; jmp .Lwrite_rd
.Lremu_ok:
    mov     eax, esi; xor edx, edx; div edi; jmp .Lwrite_rd

.Lchk_sys:
    # --- SYSTEM (0x73) / FENCE (0x0F) ---
    cmp     eax, 0x0F
    je      .Lcommit_pc
    cmp     eax, 0x73
    jne     .Ltrap_illegal
    mov     DWORD PTR [rbx + 128], r15d     # pc = pc + 4 before syscall
    mov     rcx, rbx
    call    mq_vm_syscall
    jmp     .Lret_status

.Lwrite_rd:
    test    r8d, r8d
    jz      .Lcommit_pc
    mov     DWORD PTR [rbx + r8*4], edx

.Lcommit_pc:
    mov     DWORD PTR [rbx + 128], r15d
    mov     DWORD PTR [rbx + 0], 0
    jmp     .Lret_status

.Ltrap_pc_oob:
    mov     DWORD PTR [rbx + 132], r12d
    mov     DWORD PTR [rbx + 136], 2
    jmp     .Lret_status
.Ltrap_mem_oob:
    mov     DWORD PTR [rbx + 132], esi
    mov     DWORD PTR [rbx + 140], r14d
    mov     DWORD PTR [rbx + 136], 2
    jmp     .Lret_status
.Ltrap_wx:
    mov     DWORD PTR [rbx + 132], esi
    mov     DWORD PTR [rbx + 140], r14d
    mov     DWORD PTR [rbx + 136], 3
    jmp     .Lret_status
.Ltrap_illegal:
    mov     DWORD PTR [rbx + 132], r12d
    mov     DWORD PTR [rbx + 140], r14d
    mov     DWORD PTR [rbx + 136], 5

.Lret_status:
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

/* int mq_interp_run(VmCtx* ctx) */
mq_interp_run:
    push    rbx
    sub     rsp, 48
    mov     rbx, rcx
.Lir_loop:
    cmp     DWORD PTR [rbx + 136], 0
    jne     .Lir_done
    mov     rax, QWORD PTR [rbx + 168]
    cmp     rax, QWORD PTR [rbx + 240]
    jae     .Lir_limit
    mov     rcx, rbx
    call    mq_interp_step
    test    eax, eax
    jz      .Lir_loop
.Lir_done:
    mov     eax, DWORD PTR [rbx + 136]
    add     rsp, 48
    pop     rbx
    ret
.Lir_limit:
    mov     DWORD PTR [rbx + 136], 6
    jmp     .Lir_done
