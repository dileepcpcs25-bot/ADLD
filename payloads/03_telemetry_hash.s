# Firmware 3: Packet Telemetry Digest & Checksum (128-byte Payload x 40 Rounds)
.data
hdr: .asciz "[FW-DIGEST] Telemetry hash digest = "
nl:  .asciz "\n"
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
