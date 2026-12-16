# Firmware 2: 10x10 Matrix Multiplication (DSP / Edge Telemetry Kernel)
.data
hdr: .asciz "[FW-MATMUL] 10x10 C = A*B trace sum = "
nl:  .asciz "\n"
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
