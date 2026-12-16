# Firmware 4: Autonomous Sensor Array Bubble Sort & Median Extraction
.data
hdr: .asciz "[FW-SORT] Sorted median sensor reading = "
nl:  .asciz "\n"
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
