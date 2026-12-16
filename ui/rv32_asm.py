#!/usr/bin/env python3
"""
RV32IM Two-Pass Assembler, Disassembler, & ELF32 (EM_RISCV=243) Binary Builder.
Produces genuine ELF32 executables with separate PF_X .text (0x1000) and PF_W .data (0x20000)
segments for Mini-QEMU's W^X Sandbox.
"""
import re
import struct

TEXT_BASE = 0x00001000
DATA_BASE = 0x00020000

REG_MAP = {
    "zero": 0, "ra": 1, "sp": 2, "gp": 3, "tp": 4,
    "t0": 5, "t1": 6, "t2": 7, "s0": 8, "fp": 8, "s1": 9,
    "a0": 10, "a1": 11, "a2": 12, "a3": 13, "a4": 14, "a5": 15, "a6": 16, "a7": 17,
    "s2": 18, "s3": 19, "s4": 20, "s5": 21, "s6": 22, "s7": 23,
    "s8": 24, "s9": 25, "s10": 26, "s11": 27,
    "t3": 28, "t4": 29, "t5": 30, "t6": 31,
}
for i in range(32):
    REG_MAP[f"x{i}"] = i

ABI_NAMES = [
    "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1",
    "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7",
    "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11",
    "t3", "t4", "t5", "t6"
]


def reg(name: str) -> int:
    k = name.strip().lower()
    if k not in REG_MAP:
        raise ValueError(f"Unknown RISC-V register: {name}")
    return REG_MAP[k]


def enc_r(opcode, funct3, funct7, rd, rs1, rs2):
    return ((funct7 & 0x7F) << 25) | ((rs2 & 0x1F) << 20) | ((rs1 & 0x1F) << 15) | ((funct3 & 7) << 12) | ((rd & 0x1F) << 7) | (opcode & 0x7F)


def enc_i(opcode, funct3, rd, rs1, imm):
    return ((imm & 0xFFF) << 20) | ((rs1 & 0x1F) << 15) | ((funct3 & 7) << 12) | ((rd & 0x1F) << 7) | (opcode & 0x7F)


def enc_s(opcode, funct3, rs1, rs2, imm):
    u = imm & 0xFFF
    return ((u >> 5) << 25) | ((rs2 & 0x1F) << 20) | ((rs1 & 0x1F) << 15) | ((funct3 & 7) << 12) | ((u & 0x1F) << 7) | (opcode & 0x7F)


def enc_b(opcode, funct3, rs1, rs2, imm):
    u = imm & 0x1FFF
    b12 = (u >> 12) & 1
    b11 = (u >> 11) & 1
    b10_5 = (u >> 5) & 0x3F
    b4_1 = (u >> 1) & 0xF
    return (b12 << 31) | (b10_5 << 25) | ((rs2 & 0x1F) << 20) | ((rs1 & 0x1F) << 15) | ((funct3 & 7) << 12) | (b4_1 << 8) | (b11 << 7) | (opcode & 0x7F)


def enc_u(opcode, rd, imm20):
    return (imm20 & 0xFFFFF000) | ((rd & 0x1F) << 7) | (opcode & 0x7F)


def enc_j(opcode, rd, imm):
    u = imm & 0x1FFFFF
    b20 = (u >> 20) & 1
    b10_1 = (u >> 1) & 0x3FF
    b11 = (u >> 11) & 1
    b19_12 = (u >> 12) & 0xFF
    return (b20 << 31) | (b10_1 << 21) | (b11 << 20) | (b19_12 << 12) | ((rd & 0x1F) << 7) | (opcode & 0x7F)


def parse_imm(tok: str, labels=None) -> int:
    t = tok.strip()
    if labels and t in labels:
        return labels[t]
    return int(t, 0)


def parse_mem_op(op: str, labels=None):
    m = re.match(r"^\s*([^(]+?)\s*\(\s*([^)]+)\s*\)\s*$", op)
    if not m:
        raise ValueError(f"Expected offset(reg), got: {op}")
    return parse_imm(m.group(1), labels), reg(m.group(2))


def expand_pseudo(op: str, args):
    op = op.lower()
    if op == "nop":
        return [("addi", ["zero", "zero", "0"])]
    if op == "mv":
        return [("addi", [args[0], args[1], "0"])]
    if op == "not":
        return [("xori", [args[0], args[1], "-1"])]
    if op == "neg":
        return [("sub", [args[0], "zero", args[1]])]
    if op == "ret":
        return [("jalr", ["zero", "ra", "0"])]
    if op == "j":
        return [("jal", ["zero", args[0]])]
    if op == "jr":
        return [("jalr", ["zero", args[0], "0"])]
    if op == "call":
        return [("jal", ["ra", args[0]])]
    if op == "beqz":
        return [("beq", [args[0], "zero", args[1]])]
    if op == "bnez":
        return [("bne", [args[0], "zero", args[1]])]
    if op == "bltz":
        return [("blt", [args[0], "zero", args[1]])]
    if op == "bgez":
        return [("bge", [args[0], "zero", args[1]])]
    if op == "bgt":
        return [("blt", [args[1], args[0], args[2]])]
    if op == "ble":
        return [("bge", [args[1], args[0], args[2]])]
    if op == "bgtu":
        return [("bltu", [args[1], args[0], args[2]])]
    if op == "bleu":
        return [("bgeu", [args[1], args[0], args[2]])]
    if op in ("li", "la"):
        # Always expand to lui + addi (2 instructions) so label pass is constant-size
        return [(f"__{op}", args)]
    return [(op, args)]


def split_args(s: str):
    parts, cur, in_str = [], [], False
    for ch in s:
        if ch == '"':
            in_str = not in_str
            cur.append(ch)
        elif ch == "," and not in_str:
            parts.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        parts.append("".join(cur).strip())
    return parts


def unescape_str(s: str) -> bytes:
    s = s.strip()
    if s.startswith('"') and s.endswith('"'):
        s = s[1:-1]
    return s.encode("utf-8").decode("unicode_escape").encode("latin1")


def assemble_rv32im_elf(source: str) -> tuple[bytes, dict]:
    section = ".text"
    labels = {}
    text_items = []
    data_bytes = bytearray()
    pc = TEXT_BASE
    dp = DATA_BASE

    # Pass 1: collect labels & expand pseudo-ops
    for lineno, raw_line in enumerate(source.splitlines(), 1):
        line = re.sub(r"(#|//|;).*$", "", raw_line).strip()
        if not line:
            continue
        while ":" in line:
            idx = line.index(":")
            # ignore colons inside quotes
            if '"' in line[:idx]:
                break
            lbl = line[:idx].strip()
            labels[lbl] = pc if section == ".text" else dp
            line = line[idx + 1:].strip()
        if not line:
            continue
        if line.startswith("."):
            toks = line.split(None, 1)
            dir_name = toks[0].lower()
            rest = toks[1] if len(toks) > 1 else ""
            if dir_name == ".text":
                section = ".text"
            elif dir_name == ".data":
                section = ".data"
            elif dir_name in (".globl", ".global"):
                pass
            elif dir_name == ".align":
                n = 1 << int(rest, 0)
                if section == ".data":
                    while len(data_bytes) % n:
                        data_bytes.append(0)
                    dp = DATA_BASE + len(data_bytes)
            elif dir_name in (".asciz", ".string", ".ascii") and section == ".data":
                b = unescape_str(rest)
                data_bytes.extend(b)
                if dir_name != ".ascii":
                    data_bytes.append(0)
                dp = DATA_BASE + len(data_bytes)
            elif dir_name == ".word" and section == ".data":
                while len(data_bytes) % 4:
                    data_bytes.append(0)
                dp = DATA_BASE + len(data_bytes)
                for v in split_args(rest):
                    data_bytes.extend(struct.pack("<I", int(v, 0) & 0xFFFFFFFF))
                dp = DATA_BASE + len(data_bytes)
            elif dir_name == ".space" and section == ".data":
                sz = int(rest, 0)
                data_bytes.extend(b"\x00" * sz)
                dp = DATA_BASE + len(data_bytes)
            continue

        toks = line.split(None, 1)
        mnem = toks[0].strip()
        args = split_args(toks[1]) if len(toks) > 1 else []
        for e_op, e_args in expand_pseudo(mnem, args):
            n_words = 2 if e_op in ("__li", "__la") else 1
            text_items.append((lineno, pc, e_op, e_args, line))
            pc += 4 * n_words

    # Pass 2: encode machine instructions
    text_bytes = bytearray()
    r_table = {
        "add": (0x33, 0, 0x00), "sub": (0x33, 0, 0x20), "sll": (0x33, 1, 0x00),
        "slt": (0x33, 2, 0x00), "sltu": (0x33, 3, 0x00), "xor": (0x33, 4, 0x00),
        "srl": (0x33, 5, 0x00), "sra": (0x33, 5, 0x20), "or": (0x33, 6, 0x00),
        "and": (0x33, 7, 0x00),
        "mul": (0x33, 0, 0x01), "mulh": (0x33, 1, 0x01), "mulhsu": (0x33, 2, 0x01),
        "mulhu": (0x33, 3, 0x01), "div": (0x33, 4, 0x01), "divu": (0x33, 5, 0x01),
        "rem": (0x33, 6, 0x01), "remu": (0x33, 7, 0x01),
    }
    i_alu = {
        "addi": 0, "slti": 2, "sltiu": 3, "xori": 4, "ori": 6, "andi": 7,
    }
    loads = {"lb": 0, "lh": 1, "lw": 2, "lbu": 4, "lhu": 5}
    stores = {"sb": 0, "sh": 1, "sw": 2}
    branches = {"beq": 0, "bne": 1, "blt": 4, "bge": 5, "bltu": 6, "bgeu": 7}

    for lineno, ipc, op, args, src in text_items:
        try:
            if op in ("__li", "__la"):
                rd = reg(args[0])
                val = parse_imm(args[1], labels) & 0xFFFFFFFF
                lo = val & 0xFFF
                if lo >= 0x800:
                    lo_s = lo - 4096
                    hi = (val - lo_s) & 0xFFFFF000
                else:
                    lo_s = lo
                    hi = val & 0xFFFFF000
                text_bytes.extend(struct.pack("<II", enc_u(0x37, rd, hi), enc_i(0x13, 0, rd, rd, lo_s)))
            elif op == "lui":
                imm = parse_imm(args[1], labels)
                text_bytes.extend(struct.pack("<I", enc_u(0x37, reg(args[0]), imm << 12)))
            elif op == "auipc":
                imm = parse_imm(args[1], labels)
                text_bytes.extend(struct.pack("<I", enc_u(0x17, reg(args[0]), imm << 12)))
            elif op in r_table:
                oc, f3, f7 = r_table[op]
                text_bytes.extend(struct.pack("<I", enc_r(oc, f3, f7, reg(args[0]), reg(args[1]), reg(args[2]))))
            elif op in i_alu:
                text_bytes.extend(struct.pack("<I", enc_i(0x13, i_alu[op], reg(args[0]), reg(args[1]), parse_imm(args[2], labels))))
            elif op in ("slli", "srli", "srai"):
                f3 = 1 if op == "slli" else 5
                f7 = 0x20 if op == "srai" else 0
                shamt = parse_imm(args[2], labels) & 0x1F
                text_bytes.extend(struct.pack("<I", enc_r(0x13, f3, f7, reg(args[0]), reg(args[1]), shamt)))
            elif op in loads:
                off, rs1 = parse_mem_op(args[1], labels)
                text_bytes.extend(struct.pack("<I", enc_i(0x03, loads[op], reg(args[0]), rs1, off)))
            elif op in stores:
                off, rs1 = parse_mem_op(args[1], labels)
                text_bytes.extend(struct.pack("<I", enc_s(0x23, stores[op], rs1, reg(args[0]), off)))
            elif op in branches:
                tgt = parse_imm(args[2], labels)
                text_bytes.extend(struct.pack("<I", enc_b(0x63, branches[op], reg(args[0]), reg(args[1]), tgt - ipc)))
            elif op == "jal":
                if len(args) == 1:
                    rd, tgt = 1, parse_imm(args[0], labels)
                else:
                    rd, tgt = reg(args[0]), parse_imm(args[1], labels)
                text_bytes.extend(struct.pack("<I", enc_j(0x6F, rd, tgt - ipc)))
            elif op == "jalr":
                if len(args) == 3:
                    rd, rs1, imm = reg(args[0]), reg(args[1]), parse_imm(args[2], labels)
                elif len(args) == 2:
                    imm, rs1 = parse_mem_op(args[1], labels)
                    rd = reg(args[0])
                else:
                    rd, rs1, imm = 1, reg(args[0]), 0
                text_bytes.extend(struct.pack("<I", enc_i(0x67, 0, rd, rs1, imm)))
            elif op == "ecall":
                text_bytes.extend(struct.pack("<I", 0x00000073))
            elif op == "fence":
                text_bytes.extend(struct.pack("<I", 0x0000000F))
            else:
                raise ValueError(f"Unsupported mnemonic: {op}")
        except Exception as exc:
            raise ValueError(f"Line {lineno} ('{src}'): {exc}") from exc

    entry = labels.get("_start", TEXT_BASE)

    # Build ELF32 with 2 PT_LOAD headers (.text PF_R|PF_X=5, .data PF_R|PF_W=6)
    ehdr_size = 52
    phdr_size = 32
    has_data = len(data_bytes) > 0
    phnum = 2 if has_data else 1
    text_off = ehdr_size + phnum * phdr_size
    data_off = text_off + len(text_bytes)

    ehdr = struct.pack(
        "<16sHHIIIIIHHHHHH",
        b"\x7fELF\x01\x01\x01" + b"\x00" * 9,
        2,              # ET_EXEC
        0xF3,           # EM_RISCV
        1,              # EV_CURRENT
        entry,          # e_entry
        ehdr_size,      # e_phoff
        0,              # e_shoff
        0,              # e_flags
        ehdr_size,      # e_ehsize
        phdr_size,      # e_phentsize
        phnum,          # e_phnum
        0, 0, 0
    )
    ph_text = struct.pack("<IIIIIIII", 1, text_off, TEXT_BASE, TEXT_BASE, len(text_bytes), len(text_bytes), 5, 0x1000)
    out = bytearray(ehdr + ph_text)
    if has_data:
        ph_data = struct.pack("<IIIIIIII", 1, data_off, DATA_BASE, DATA_BASE, len(data_bytes), len(data_bytes), 6, 0x1000)
        out.extend(ph_data)
    out.extend(text_bytes)
    if has_data:
        out.extend(data_bytes)

    return bytes(out), {"entry": entry, "text_size": len(text_bytes), "data_size": len(data_bytes), "labels": labels}


def disasm_rv32(word: int, pc: int = 0) -> str:
    op = word & 0x7F
    rd = (word >> 7) & 0x1F
    f3 = (word >> 12) & 7
    rs1 = (word >> 15) & 0x1F
    rs2 = (word >> 20) & 0x1F
    f7 = (word >> 25) & 0x7F
    rn = ABI_NAMES
    def s12(v): return v - 4096 if v >= 2048 else v

    if op == 0x37: return f"lui {rn[rd]}, 0x{(word >> 12) & 0xFFFFF:x}"
    if op == 0x17: return f"auipc {rn[rd]}, 0x{(word >> 12) & 0xFFFFF:x}"
    if op == 0x6F:
        imm = ((word >> 31) << 20) | (word & 0xFF000) | (((word >> 20) & 1) << 11) | (((word >> 21) & 0x3FF) << 1)
        if imm & (1 << 20): imm -= (1 << 21)
        return f"jal {rn[rd]}, 0x{pc + imm:x}"
    if op == 0x67: return f"jalr {rn[rd]}, {s12(word >> 20)}({rn[rs1]})"
    if op == 0x63:
        names = {0: "beq", 1: "bne", 4: "blt", 5: "bge", 6: "bltu", 7: "bgeu"}
        imm = (((word >> 31) & 1) << 12) | (((word >> 7) & 1) << 11) | (((word >> 25) & 0x3F) << 5) | (((word >> 8) & 0xF) << 1)
        if imm & 0x1000: imm -= 0x2000
        return f"{names.get(f3,'b?')} {rn[rs1]}, {rn[rs2]}, 0x{pc + imm:x}"
    if op == 0x03:
        names = {0: "lb", 1: "lh", 2: "lw", 4: "lbu", 5: "lhu"}
        return f"{names.get(f3,'l?')} {rn[rd]}, {s12(word >> 20)}({rn[rs1]})"
    if op == 0x23:
        names = {0: "sb", 1: "sh", 2: "sw"}
        imm = s12(((word >> 25) << 5) | rd)
        return f"{names.get(f3,'s?')} {rn[rs2]}, {imm}({rn[rs1]})"
    if op == 0x13:
        imm = s12(word >> 20)
        if f3 == 0: return f"addi {rn[rd]}, {rn[rs1]}, {imm}"
        if f3 == 1: return f"slli {rn[rd]}, {rn[rs1]}, {rs2}"
        if f3 == 5: return f"{'srai' if (word & 0x40000000) else 'srli'} {rn[rd]}, {rn[rs1]}, {rs2}"
        names = {2: "slti", 3: "sltiu", 4: "xori", 6: "ori", 7: "andi"}
        return f"{names.get(f3,'opi?')} {rn[rd]}, {rn[rs1]}, {imm}"
    if op == 0x33:
        if f7 == 1:
            names = {0: "mul", 1: "mulh", 2: "mulhsu", 3: "mulhu", 4: "div", 5: "divu", 6: "rem", 7: "remu"}
            return f"{names.get(f3,'m?')} {rn[rd]}, {rn[rs1]}, {rn[rs2]}"
        if f3 == 0: return f"{'sub' if f7==0x20 else 'add'} {rn[rd]}, {rn[rs1]}, {rn[rs2]}"
        if f3 == 5: return f"{'sra' if f7==0x20 else 'srl'} {rn[rd]}, {rn[rs1]}, {rn[rs2]}"
        names = {1: "sll", 2: "slt", 3: "sltu", 4: "xor", 6: "or", 7: "and"}
        return f"{names.get(f3,'op?')} {rn[rd]}, {rn[rs1]}, {rn[rs2]}"
    if op == 0x73: return "ecall"
    if op == 0x0F: return "fence"
    return f".word 0x{word:08x}"
