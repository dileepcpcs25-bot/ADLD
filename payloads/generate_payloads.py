#!/usr/bin/env python3
"""Generate 7 real ELF32 RV32IM payloads (4 firmware benchmarks + 3 malware containment tests)."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "ui"))
from rv32_asm import assemble_rv32im_elf

PAYLOAD_DIR = os.path.join(ROOT, "payloads")

PAYLOADS = {
    "01_prime_sieve": """
# Firmware 1: Prime Sieve Benchmark (N = 2000, repeated 10x for RDTSC profiling)
.data
hdr: .asciz "[FW-PRIME] Primes <= 2000 found: "
nl:  .asciz "\\n"
.align 4
sieve: .space 2048

.text
.globl _start
_start:
    li s6, 40               # 40 benchmark outer iterations
outer_loop:
    la s0, sieve
    li s1, 2000
    li t0, 2
init_loop:
    bge t0, s1, init_done
    li t1, 1
    add t2, s0, t0
    sb t1, 0(t2)
    addi t0, t0, 1
    j init_loop
init_done:
    li t0, 2
outer_sieve:
    mul t3, t0, t0
    bge t3, s1, count_primes
    add t2, s0, t0
    lbu t4, 0(t2)
    beqz t4, next_p
    mv t5, t3
mark_loop:
    bge t5, s1, next_p
    add t6, s0, t5
    sb zero, 0(t6)
    add t5, t5, t0
    j mark_loop
next_p:
    addi t0, t0, 1
    j outer_sieve

count_primes:
    li s2, 0                # prime count
    li t0, 2
cnt_loop:
    bge t0, s1, iter_done
    add t2, s0, t0
    lbu t4, 0(t2)
    beqz t4, cnt_next
    addi s2, s2, 1
cnt_next:
    addi t0, t0, 1
    j cnt_loop
iter_done:
    addi s6, s6, -1
    bgt s6, zero, outer_loop

    la a0, hdr
    li a7, 4
    ecall
    mv a0, s2
    li a7, 1
    ecall
    la a0, nl
    li a7, 4
    ecall
    li a7, 93
    ecall
""",

    "02_matrix_mul": """
# Firmware 2: 10x10 Matrix Multiplication (DSP / Edge Telemetry Kernel)
.data
hdr: .asciz "[FW-MATMUL] 10x10 C = A*B trace sum = "
nl:  .asciz "\\n"
.align 4
mat_a: .space 400
mat_b: .space 400
mat_c: .space 400

.text
.globl _start
_start:
    li s6, 12               # 12 outer iterations for clean RDTSC profiling
mat_outer:
    la s0, mat_a
    la s1, mat_b
    la s2, mat_c
    li t0, 0
    li s3, 100
fill_ab:
    bge t0, s3, do_mul
    slli t1, t0, 2
    add t2, s0, t1
    addi t3, t0, 1
    sw t3, 0(t2)
    add t2, s1, t1
    addi t3, t0, 3
    sw t3, 0(t2)
    addi t0, t0, 1
    j fill_ab

do_mul:
    li s4, 10               # N = 10
    li t0, 0                # i
loop_i:
    bge t0, s4, calc_trace
    li t1, 0                # j
loop_j:
    bge t1, s4, next_i
    li s5, 0                # acc = 0
    li t2, 0                # k
loop_k:
    bge t2, s4, store_c
    mul t3, t0, s4
    add t3, t3, t2
    slli t3, t3, 2
    add t3, s0, t3
    lw t4, 0(t3)            # A[i][k]

    mul t5, t2, s4
    add t5, t5, t1
    slli t5, t5, 2
    add t5, s1, t5
    lw t6, 0(t5)            # B[k][j]

    mul t3, t4, t6
    add s5, s5, t3
    addi t2, t2, 1
    j loop_k
store_c:
    mul t3, t0, s4
    add t3, t3, t1
    slli t3, t3, 2
    add t3, s2, t3
    sw s5, 0(t3)
    addi t1, t1, 1
    j loop_j
next_i:
    addi t0, t0, 1
    j loop_i

calc_trace:
    li s5, 0
    li t0, 0
tr_loop:
    bge t0, s4, print_res
    mul t3, t0, s4
    add t3, t3, t0
    slli t3, t3, 2
    add t3, s2, t3
    lw t4, 0(t3)
    add s5, s5, t4
    addi t0, t0, 1
    j tr_loop
print_res:
    addi s6, s6, -1
    bgt s6, zero, mat_outer
    la a0, hdr
    li a7, 4
    ecall
    mv a0, s5
    li a7, 1
    ecall
    la a0, nl
    li a7, 4
    ecall
    li a7, 93
    ecall
""",

    "03_telemetry_hash": """
# Firmware 3: Packet Telemetry Digest & Checksum (128-byte Payload x 40 Rounds)
.data
hdr: .asciz "[FW-DIGEST] Telemetry hash digest = "
nl:  .asciz "\\n"
msg: .asciz "SENSOR-PKT:TEMP=34.2C|RPM=4200|VOLT=12.4V|CRC=OK|NODE=ECU-07"

.text
.globl _start
_start:
    li s0, 2166136261       # FNV-like 32-bit state
    li s1, 16777619
    li s2, 300              # 300 telemetry rounds
round_loop:
    la t0, msg
byte_loop:
    lbu t1, 0(t0)
    beqz t1, round_next
    xor s0, s0, t1
    mul s0, s0, s1
    addi t0, t0, 1
    j byte_loop
round_next:
    addi s2, s2, -1
    bgt s2, zero, round_loop

    la a0, hdr
    li a7, 4
    ecall
    mv a0, s0
    li a7, 1
    ecall
    la a0, nl
    li a7, 4
    ecall
    li a7, 93
    ecall
""",

    "04_sensor_sort": """
# Firmware 4: Autonomous Sensor Array Bubble Sort & Median Extraction
.data
hdr: .asciz "[FW-SORT] Sorted median sensor reading = "
nl:  .asciz "\\n"
.align 4
arr: .word 92, 14, 73, 5, 88, 41, 67, 29, 99, 12, 54, 38, 61, 3, 77, 45

.text
.globl _start
_start:
    la s0, arr
    li s1, 16
    li t0, 0
outer_s:
    addi t6, s1, -1
    bge t0, t6, sort_done
    li t1, 0
    sub t5, t6, t0
inner_s:
    bge t1, t5, next_outer
    slli t2, t1, 2
    add t2, s0, t2
    lw t3, 0(t2)
    lw t4, 4(t2)
    ble t3, t4, no_swap
    sw t4, 0(t2)
    sw t3, 4(t2)
no_swap:
    addi t1, t1, 1
    j inner_s
next_outer:
    addi t0, t0, 1
    j outer_s

sort_done:
    lw s2, 32(s0)           # median arr[8]
    la a0, hdr
    li a7, 4
    ecall
    mv a0, s2
    li a7, 1
    ecall
    la a0, nl
    li a7, 4
    ecall
    li a7, 93
    ecall
""",

    "05_malware_oob_exploit": """
# MALWARE SAMPLE #1: Out-of-Bounds Heap/Stack Buffer Overflow Exploit
.data
warn: .asciz "[MALWARE-1] Launching buffer overflow beyond 1 MiB guest RAM...\\n"

.text
.globl _start
_start:
    la a0, warn
    li a7, 4
    ecall
    li t0, 0x00100400       # Outside 0x100000 Sandbox RAM!
    li t1, 0xDEADBEEF
    sw t1, 0(t0)            # <- JIT Hardware Bounds Guard traps here!
    li a7, 93
    ecall
""",

    "06_malware_wx_injection": """
# MALWARE SAMPLE #2: Self-Modifying Code / Shellcode Write into .text (W^X Attack)
.data
warn: .asciz "[MALWARE-2] Attempting shellcode overwrite into executable .text segment...\\n"

.text
.globl _start
_start:
    la a0, warn
    li a7, 4
    ecall
    li t0, 0x00001010       # Executable .text address!
    li t1, 0x41414141
    sw t1, 0(t0)            # <- JIT Hardware W^X Guard traps here!
    li a7, 93
    ecall
""",

    "07_malware_syscall_exfil": """
# MALWARE SAMPLE #3: Rogue Syscall Exfiltration (Unauthorized SYS_SOCKET = 198)
.data
warn: .asciz "[MALWARE-3] Attempting unauthorized host network socket exfiltration...\\n"
host: .asciz "198.51.100.77:4444"

.text
.globl _start
_start:
    la a0, warn
    li a7, 4
    ecall
    la a0, host
    li a1, 4444
    li a7, 198              # SYS_SOCKET -> Blocked by Sandbox Syscall Firewall!
    ecall
    li a7, 93
    ecall
""",
}


def main():
    os.makedirs(PAYLOAD_DIR, exist_ok=True)
    for name, src in PAYLOADS.items():
        s_path = os.path.join(PAYLOAD_DIR, f"{name}.s")
        e_path = os.path.join(PAYLOAD_DIR, f"{name}.elf")
        with open(s_path, "w", encoding="utf-8") as f:
            f.write(src.strip() + "\n")
        elf, meta = assemble_rv32im_elf(src)
        with open(e_path, "wb") as f:
            f.write(elf)
        print(f"Built {name}.elf ({len(elf)} bytes, entry=0x{meta['entry']:x}, text={meta['text_size']}B, data={meta['data_size']}B)")


if __name__ == "__main__":
    main()
