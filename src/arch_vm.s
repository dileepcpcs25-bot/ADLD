.intel_syntax noprefix

/*
 * arch_vm.s - Host x86-64 Architecture Probe, Serialized RDTSC, & Hardware CRC32C
 * Win64 ABI
 */

.text
.globl mq_cpuid_probe
.globl mq_rdtsc
.globl mq_crc32_hw

/*
 * void mq_cpuid_probe(CpuInfo* info) [rcx = 96-byte struct]
 *   0..15  : vendor[16]
 *  16..67  : brand[52]
 *  68      : family
 *  72      : model
 *  76      : stepping
 *  80      : flags (b0=SSE2, b1=AVX2, b2=FMA, b3=SHA, b4=AES, b5=RDRAND, b6=CRC32/SSE4.2, b7=NX)
 *  84      : raw_eax1
 *  88      : raw_ebx7
 */
mq_cpuid_probe:
    push    rbx
    push    rsi
    push    rdi
    mov     rdi, rcx

    xor     eax, eax
    mov     ecx, 12
    mov     rsi, rdi
.Lz:
    mov     QWORD PTR [rsi], rax
    add     rsi, 8
    dec     ecx
    jnz     .Lz

    xor     eax, eax
    cpuid
    mov     DWORD PTR [rdi + 0], ebx
    mov     DWORD PTR [rdi + 4], edx
    mov     DWORD PTR [rdi + 8], ecx
    mov     r8d, eax

    cmp     r8d, 1
    jb      .Lext
    mov     eax, 1
    xor     ecx, ecx
    cpuid
    mov     DWORD PTR [rdi + 84], eax
    mov     r9d, ecx
    mov     r10d, edx

    mov     ecx, eax
    and     ecx, 0x0F
    mov     DWORD PTR [rdi + 76], ecx

    mov     ecx, eax
    shr     ecx, 8
    and     ecx, 0x0F
    cmp     ecx, 0x0F
    jne     .Lsfam
    mov     edx, eax
    shr     edx, 20
    and     edx, 0xFF
    add     ecx, edx
.Lsfam:
    mov     DWORD PTR [rdi + 68], ecx

    mov     ecx, eax
    shr     ecx, 4
    and     ecx, 0x0F
    mov     edx, eax
    shr     edx, 8
    and     edx, 0x0F
    cmp     edx, 6
    je      .Lemod
    cmp     edx, 15
    jne     .Lsmod
.Lemod:
    mov     edx, eax
    shr     edx, 12
    and     edx, 0xF0
    or      ecx, edx
.Lsmod:
    mov     DWORD PTR [rdi + 72], ecx

    xor     r11d, r11d
    bt      r10d, 26                # SSE2
    jnc     1f
    or      r11d, 1
1:  bt      r9d, 12                 # FMA
    jnc     2f
    or      r11d, 4
2:  bt      r9d, 25                 # AES
    jnc     3f
    or      r11d, 16
3:  bt      r9d, 30                 # RDRAND
    jnc     4f
    or      r11d, 32
4:  bt      r9d, 20                 # SSE4.2 (CRC32)
    jnc     5f
    or      r11d, 64
5:
    cmp     r8d, 7
    jb      .Lsf
    mov     eax, 7
    xor     ecx, ecx
    cpuid
    mov     DWORD PTR [rdi + 88], ebx
    bt      ebx, 5                  # AVX2
    jnc     6f
    or      r11d, 2
6:  bt      ebx, 29                 # SHA
    jnc     .Lsf
    or      r11d, 8
.Lsf:
    mov     DWORD PTR [rdi + 80], r11d

.Lext:
    mov     eax, 0x80000000
    cpuid
    cmp     eax, 0x80000001
    jb      .Ldone
    mov     eax, 0x80000001
    cpuid
    bt      edx, 20                 # NX / XD bit for W^X hardware protection
    jnc     .Lbrand
    or      DWORD PTR [rdi + 80], 128
.Lbrand:
    mov     eax, 0x80000000
    cpuid
    cmp     eax, 0x80000004
    jb      .Ldone
    lea     rsi, [rdi + 16]
    mov     eax, 0x80000002; cpuid
    mov     DWORD PTR [rsi+0],eax; mov DWORD PTR [rsi+4],ebx; mov DWORD PTR [rsi+8],ecx; mov DWORD PTR [rsi+12],edx
    mov     eax, 0x80000003; cpuid
    mov     DWORD PTR [rsi+16],eax; mov DWORD PTR [rsi+20],ebx; mov DWORD PTR [rsi+24],ecx; mov DWORD PTR [rsi+28],edx
    mov     eax, 0x80000004; cpuid
    mov     DWORD PTR [rsi+32],eax; mov DWORD PTR [rsi+36],ebx; mov DWORD PTR [rsi+40],ecx; mov DWORD PTR [rsi+44],edx
.Ldone:
    pop     rdi
    pop     rsi
    pop     rbx
    ret

/* uint64_t mq_rdtsc(void) */
mq_rdtsc:
    lfence
    rdtsc
    shl     rdx, 32
    or      rax, rdx
    ret

/* uint32_t mq_crc32_hw(const uint8_t* data, uint64_t len) */
mq_crc32_hw:
    mov     eax, 0xFFFFFFFF
    xor     r8, r8
.Lcq:
    lea     r9, [r8 + 8]
    cmp     r9, rdx
    ja      .Lcb
    crc32   rax, QWORD PTR [rcx + r8]
    add     r8, 8
    jmp     .Lcq
.Lcb:
    cmp     r8, rdx
    jae     .Lcd
    crc32   eax, BYTE PTR [rcx + r8]
    inc     r8
    jmp     .Lcb
.Lcd:
    not     eax
    ret
