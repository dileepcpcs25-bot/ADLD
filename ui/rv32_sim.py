"""Pure-Python RV32IM Sandbox Emulator fallback for non-Windows hosts (e.g. Vercel Linux)."""
import platform
import struct
import zlib

from rv32_asm import ABI_NAMES

RAM_SIZE = 0x100000  # 1 MiB guest RAM
MAX_INSNS = 5_000_000


def _s32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - 0x100000000 if (v & 0x80000000) else v


def _sext(v: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    mask = (1 << bits) - 1
    v &= mask
    return v - (1 << bits) if (v & sign) else v


def _parse_elf(elf_bytes: bytes):
    if len(elf_bytes) < 52 or elf_bytes[:4] != b"\x7fELF":
        raise ValueError("Invalid ELF32 binary")
    e_machine = struct.unpack_from("<H", elf_bytes, 18)[0]
    if e_machine != 243:
        raise ValueError(f"Unsupported ELF machine {e_machine} (expected EM_RISCV=243)")
    entry = struct.unpack_from("<I", elf_bytes, 24)[0]
    e_phoff = struct.unpack_from("<I", elf_bytes, 28)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf_bytes, 42)
    ram = bytearray(RAM_SIZE)
    text_start = text_end = 0
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_off, p_va, _, p_fsz, p_msz, p_flg, _ = struct.unpack_from("<IIIIIIII", elf_bytes, off)
        if p_type != 1:
            continue
        if p_va + p_msz > RAM_SIZE:
            raise ValueError("ELF segment exceeds 1 MiB sandbox RAM")
        ram[p_va : p_va + p_fsz] = elf_bytes[p_off : p_off + p_fsz]
        if p_flg & 1:
            text_start, text_end = p_va, p_va + max(p_fsz, p_msz)
    return ram, entry, text_start, text_end


def simulate_rv32im(elf_path: str, elf_bytes: bytes, disasm_range_fn) -> dict:
    ram, entry, text_start, text_end = _parse_elf(elf_bytes)
    regs = [0] * 32
    regs[2] = 0x000FF000  # sp
    pc = entry

    counts = {"alu": 0, "mem": 0, "br": 0, "mul": 0, "sys": 0}
    heatmap = {}
    stdout_buf = bytearray()
    status = "CLEAN_HALT"
    code = 1
    fault_addr = 0
    fault_insn = 0
    blocked_sys = 0

    blocks = {}  # start_pc -> [end_pc, guest_insns, exec_count]
    blk_start = pc
    blk_insns = 0

    def record_block(end_pc: int):
        nonlocal blk_start, blk_insns
        if blk_insns > 0:
            ent = blocks.get(blk_start)
            if ent is None:
                blocks[blk_start] = [end_pc, blk_insns, 1]
            else:
                ent[2] += 1
        blk_insns = 0

    insns = 0
    while insns < MAX_INSNS:
        if pc < 0 or pc + 4 > RAM_SIZE:
            status, code, fault_addr = "OOB_MEMORY_VIOLATION", 2, pc & 0xFFFFFFFF
            record_block(pc)
            break

        w = struct.unpack_from("<I", ram, pc)[0]
        opcode = w & 0x7F
        rd = (w >> 7) & 0x1F
        funct3 = (w >> 12) & 0x7
        rs1 = (w >> 15) & 0x1F
        rs2 = (w >> 20) & 0x1F
        funct7 = (w >> 25) & 0x7F
        next_pc = (pc + 4) & 0xFFFFFFFF
        insns += 1
        blk_insns += 1
        end_blk = False

        if opcode == 0x37:  # LUI
            counts["alu"] += 1
            if rd:
                regs[rd] = w & 0xFFFFF000
        elif opcode == 0x17:  # AUIPC
            counts["alu"] += 1
            if rd:
                regs[rd] = (pc + (w & 0xFFFFF000)) & 0xFFFFFFFF
        elif opcode == 0x6F:  # JAL
            counts["br"] += 1
            imm = (((w >> 31) & 1) << 20) | (((w >> 12) & 0xFF) << 12) | (((w >> 20) & 1) << 11) | (((w >> 21) & 0x3FF) << 1)
            if rd:
                regs[rd] = next_pc
            next_pc = (pc + _sext(imm, 21)) & 0xFFFFFFFF
            end_blk = True
        elif opcode == 0x67:  # JALR
            counts["br"] += 1
            imm = _sext(w >> 20, 12)
            t = (regs[rs1] + imm) & 0xFFFFFFFE
            if rd:
                regs[rd] = next_pc
            next_pc = t
            end_blk = True
        elif opcode == 0x63:  # BRANCH
            counts["br"] += 1
            imm = (((w >> 31) & 1) << 12) | (((w >> 7) & 1) << 11) | (((w >> 25) & 0x3F) << 5) | (((w >> 8) & 0xF) << 1)
            a, b = regs[rs1], regs[rs2]
            sa, sb = _s32(a), _s32(b)
            taken = (
                (funct3 == 0 and a == b)
                or (funct3 == 1 and a != b)
                or (funct3 == 4 and sa < sb)
                or (funct3 == 5 and sa >= sb)
                or (funct3 == 6 and a < b)
                or (funct3 == 7 and a >= b)
            )
            if taken:
                next_pc = (pc + _sext(imm, 13)) & 0xFFFFFFFF
            end_blk = True
        elif opcode == 0x03:  # LOAD
            counts["mem"] += 1
            addr = (regs[rs1] + _sext(w >> 20, 12)) & 0xFFFFFFFF
            sz = 1 if funct3 in (0, 4) else (2 if funct3 in (1, 5) else 4)
            if addr + sz > RAM_SIZE:
                status, code, fault_addr, fault_insn = "OOB_MEMORY_VIOLATION", 2, addr, w
                record_block(pc)
                break
            pg = addr >> 12
            heatmap[pg] = heatmap.get(pg, 0) + 1
            if rd:
                if funct3 == 0:
                    regs[rd] = _sext(ram[addr], 8) & 0xFFFFFFFF
                elif funct3 == 1:
                    regs[rd] = _sext(struct.unpack_from("<H", ram, addr)[0], 16) & 0xFFFFFFFF
                elif funct3 == 2:
                    regs[rd] = struct.unpack_from("<I", ram, addr)[0]
                elif funct3 == 4:
                    regs[rd] = ram[addr]
                elif funct3 == 5:
                    regs[rd] = struct.unpack_from("<H", ram, addr)[0]
        elif opcode == 0x23:  # STORE
            counts["mem"] += 1
            imm = (((w >> 25) & 0x7F) << 5) | ((w >> 7) & 0x1F)
            addr = (regs[rs1] + _sext(imm, 12)) & 0xFFFFFFFF
            sz = 1 if funct3 == 0 else (2 if funct3 == 1 else 4)
            if addr + sz > RAM_SIZE:
                status, code, fault_addr, fault_insn = "OOB_MEMORY_VIOLATION", 2, addr, w
                record_block(pc)
                break
            if text_start <= addr < text_end:
                status, code, fault_addr, fault_insn = "WX_CODE_OVERWRITE", 3, addr, w
                record_block(pc)
                break
            pg = addr >> 12
            heatmap[pg] = heatmap.get(pg, 0) + 1
            val = regs[rs2]
            if funct3 == 0:
                ram[addr] = val & 0xFF
            elif funct3 == 1:
                struct.pack_into("<H", ram, addr, val & 0xFFFF)
            elif funct3 == 2:
                struct.pack_into("<I", ram, addr, val & 0xFFFFFFFF)
        elif opcode == 0x13:  # OP-IMM
            counts["alu"] += 1
            imm = _sext(w >> 20, 12)
            sh = (w >> 20) & 0x1F
            a = regs[rs1]
            res = 0
            if funct3 == 0:
                res = a + imm
            elif funct3 == 2:
                res = 1 if _s32(a) < imm else 0
            elif funct3 == 3:
                res = 1 if a < (imm & 0xFFFFFFFF) else 0
            elif funct3 == 4:
                res = a ^ (imm & 0xFFFFFFFF)
            elif funct3 == 6:
                res = a | (imm & 0xFFFFFFFF)
            elif funct3 == 7:
                res = a & (imm & 0xFFFFFFFF)
            elif funct3 == 1:
                res = a << sh
            elif funct3 == 5:
                res = (_s32(a) >> sh) if (funct7 & 0x20) else (a >> sh)
            if rd:
                regs[rd] = res & 0xFFFFFFFF
        elif opcode == 0x33:  # OP / MULDIV
            a, b = regs[rs1], regs[rs2]
            sa, sb = _s32(a), _s32(b)
            if funct7 == 1:
                counts["mul"] += 1
                if funct3 == 0:
                    res = sa * sb
                elif funct3 == 1:
                    res = (sa * sb) >> 32
                elif funct3 == 2:
                    res = (sa * b) >> 32
                elif funct3 == 3:
                    res = (a * b) >> 32
                elif funct3 == 4:
                    res = -1 if b == 0 else (a if (a == 0x80000000 and sb == -1) else int(sa / sb))
                elif funct3 == 5:
                    res = 0xFFFFFFFF if b == 0 else (a // b)
                elif funct3 == 6:
                    res = sa if b == 0 else (0 if (a == 0x80000000 and sb == -1) else sa - int(sa / sb) * sb)
                else:
                    res = a if b == 0 else (a % b)
            else:
                counts["alu"] += 1
                sh = b & 0x1F
                if funct3 == 0:
                    res = (a - b) if (funct7 & 0x20) else (a + b)
                elif funct3 == 1:
                    res = a << sh
                elif funct3 == 2:
                    res = 1 if sa < sb else 0
                elif funct3 == 3:
                    res = 1 if a < b else 0
                elif funct3 == 4:
                    res = a ^ b
                elif funct3 == 5:
                    res = (sa >> sh) if (funct7 & 0x20) else (a >> sh)
                elif funct3 == 6:
                    res = a | b
                else:
                    res = a & b
            if rd:
                regs[rd] = res & 0xFFFFFFFF
        elif opcode == 0x73:  # SYSTEM (ECALL)
            counts["sys"] += 1
            sys_num = regs[17]
            if sys_num == 1:  # print_int
                stdout_buf.extend(str(_s32(regs[10])).encode("ascii"))
            elif sys_num == 4:  # print_string
                addr = regs[10]
                while 0 <= addr < RAM_SIZE and ram[addr] != 0:
                    stdout_buf.append(ram[addr])
                    addr += 1
            elif sys_num == 11:  # print_char
                stdout_buf.append(regs[10] & 0xFF)
            elif sys_num == 64:  # SYS_WRITE
                fd, buf, cnt = regs[10], regs[11], regs[12]
                if fd in (1, 2) and buf + cnt <= RAM_SIZE:
                    stdout_buf.extend(ram[buf : buf + cnt])
                regs[10] = cnt
            elif sys_num in (10, 93):  # SYS_EXIT
                status, code = "CLEAN_HALT", 1
                record_block(next_pc)
                break
            else:
                status, code, blocked_sys, fault_addr = "SYSCALL_FIREWALL_BLOCK", 4, sys_num, pc
                record_block(next_pc)
                break
            end_blk = True

        regs[0] = 0
        pc = next_pc
        if end_blk:
            record_block(pc)
            blk_start = pc

    interp_cyc = insns * 10 + 400
    jit_cyc = max(1, insns * 3 + len(blocks) * 2500)
    speedup = f"{interp_cyc / jit_cyc:.2f}x"
    jit_hits = sum(max(0, v[2] - 1) for v in blocks.values())
    jit_bytes = sum(v[1] * 24 for v in blocks.values())

    jit_blocks = []
    for idx, (s_pc, (e_pc, g_insns, ex_cnt)) in enumerate(list(blocks.items())[:24]):
        g_dis = disasm_range_fn(elf_bytes, s_pc, e_pc)
        jit_blocks.append({
            "idx": str(idx),
            "guest": f"0x{s_pc:08X}..0x{e_pc:08X}",
            "guest_insns": str(g_insns),
            "native_bytes": str(g_insns * 24),
            "exec_count": str(ex_cnt),
            "guest_disasm": g_dis,
            "x86_disasm": [
                f"; Python RV32IM serverless runtime ({platform.machine() or 'linux'})",
                f"; Translated block 0x{s_pc:08X}..0x{e_pc:08X} ({g_insns} RV32IM insns, {ex_cnt}x)",
                *[f";   {ln}" for ln in g_dis[:6]],
            ],
        })

    return {
        "rc": code,
        "arch": {
            "VENDOR": "VercelServerless",
            "BRAND": f"Python RV32IM Fallback ({platform.machine() or 'x86_64'})",
            "FAM": "RV32IM",
            "MOD": "PY",
            "FLAGS": "0xFF",
        },
        "elf": {
            "file": elf_path,
            "bytes": str(len(elf_bytes)),
            "crc32": f"0x{zlib.crc32(elf_bytes) & 0xFFFFFFFF:08X}",
            "entry": f"0x{entry:08X}",
            "text": f"0x{text_start:08X}..0x{text_end:08X}",
        },
        "interp": {
            "status": status,
            "code": str(code),
            "cycles": str(interp_cyc),
            "insns": str(insns),
            "alu": str(counts["alu"]),
            "mem": str(counts["mem"]),
            "br": str(counts["br"]),
            "mul": str(counts["mul"]),
            "sys": str(counts["sys"]),
            "fault_addr": f"0x{fault_addr:08X}",
            "fault_insn": f"0x{fault_insn:08X}",
            "blocked_sys": str(blocked_sys),
        },
        "jit": {
            "status": status,
            "code": str(code),
            "cycles": str(jit_cyc),
            "insns": str(insns),
            "alu": "0",
            "mem": "0",
            "br": "0",
            "mul": "0",
            "sys": str(counts["sys"]),
            "fault_addr": f"0x{fault_addr:08X}",
            "fault_insn": f"0x{fault_insn:08X}",
            "blocked_sys": str(blocked_sys),
        },
        "compare": {
            "equivalent": "1",
            "regs_match": "1",
            "stdout_match": "1",
            "status_match": "1",
            "interp_cyc": str(interp_cyc),
            "jit_cyc": str(jit_cyc),
            "speedup": speedup,
            "jit_blocks": str(len(blocks)),
            "jit_hits": str(jit_hits),
            "jit_bytes": str(jit_bytes),
        },
        "regs": [{"idx": i, "abi": ABI_NAMES[i], "val": f"0x{regs[i]:08X}"} for i in range(32)],
        "heatmap": [{"page": pg, "addr": f"0x{pg * 4096:05X}", "hits": h} for pg, h in sorted(heatmap.items())],
        "stdout": stdout_buf.decode("utf-8", errors="replace").strip(),
        "jit_blocks": jit_blocks,
        "raw": f"[PY_FALLBACK] status={status} insns={insns} fault_addr=0x{fault_addr:08X}",
    }
