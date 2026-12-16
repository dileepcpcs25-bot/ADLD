# Firmware 1: Prime Sieve Benchmark (N = 2000, repeated 10x for RDTSC profiling)
.data
hdr: .asciz "[FW-PRIME] Primes <= 2000 found: "
nl:  .asciz "\n"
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
