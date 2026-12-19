#!/usr/bin/env python3
"""
XenoSandbox RV32IM Static Scanner, In-Place Error Rectifier, & Requirement-Based Generator.
Strictly scoped to XenoSandbox's RV32IM ISA, ELF32 (.text=0x1000, .data=0x20000),
and W^X / 1 MiB Bounds / Syscall Firewall (SYS_WRITE=64, SYS_EXIT=93).
"""
import argparse
import difflib
import os
import re
import time
from typing import Optional

from rv32_asm import ABI_NAMES, REG_MAP, assemble_rv32im_elf, split_args

VALID_MNEMONICS = {
    "lui", "auipc", "jal", "jalr",
    "beq", "bne", "blt", "bge", "bltu", "bgeu",
    "lb", "lh", "lw", "lbu", "lhu",
    "sb", "sh", "sw",
    "addi", "slti", "sltiu", "xori", "ori", "andi", "slli", "srli", "srai",
    "add", "sub", "sll", "slt", "sltu", "xor", "srl", "sra", "or", "and",
    "mul", "mulh", "mulhsu", "mulhu", "div", "divu", "rem", "remu",
    "ecall", "fence",
    "nop", "mv", "not", "neg", "ret", "j", "jr", "call",
    "beqz", "bnez", "bltz", "bgez", "bgt", "ble", "bgtu", "bleu", "li", "la",
}

MNEMONIC_ALIASES = {
    "mov": "mv",
    "move": "mv",
    "jmp": "j",
    "b": "j",
    "bra": "j",
    "addiu": "addi",
    "addu": "add",
    "subu": "sub",
    "l.w": "lw",
    "s.w": "sw",
    "syscall": "ecall",
    "svc": "ecall",
}

I_ALU_OPS = {"addi", "slti", "sltiu", "xori", "ori", "andi"}
SHIFT_IMM_OPS = {"slli", "srli", "srai"}
LOAD_OPS = {"lb", "lh", "lw", "lbu", "lhu"}
STORE_OPS = {"sb", "sh", "sw"}
BRANCH_OPS = {"beq", "bne", "blt", "bge", "bltu", "bgeu"}
BRANCH_ZERO_OPS = {"beqz", "bnez", "bltz", "bgez"}
BRANCH_PSEUDO_3 = {"bgt", "ble", "bgtu", "bleu"}
R_ALU_OPS = {
    "add", "sub", "sll", "slt", "sltu", "xor", "srl", "sra", "or", "and",
    "mul", "mulh", "mulhsu", "mulhu", "div", "divu", "rem", "remu",
}

X86_TO_RV_REG = {
    "eax": "a0", "rax": "a0", "ebx": "s1", "rbx": "s1",
    "ecx": "a2", "rcx": "a2", "edx": "a3", "rdx": "a3",
    "esi": "a1", "rsi": "a1", "edi": "a0", "rdi": "a0",
    "esp": "sp", "rsp": "sp", "ebp": "fp", "rbp": "fp",
}

ALLOWED_SYSCALLS = {64, 93}  # SYS_WRITE=64, SYS_EXIT=93


def _strip_comment(raw_line: str) -> tuple[str, str]:
    in_str = False
    for i, ch in enumerate(raw_line):
        if ch == '"':
            in_str = not in_str
        elif not in_str:
            if ch == ";":
                return raw_line[:i], raw_line[i:]
            if ch == "#":
                # Keep #<number> after an instruction/comma as an immediate typo to rectify, not a comment
                if raw_line[:i].strip() and re.match(r"^#-?(?:0x[0-9a-fA-F]+|\d+)\b", raw_line[i:]):
                    continue
                return raw_line[:i], raw_line[i:]
            if ch == "/" and i + 1 < len(raw_line) and raw_line[i + 1] == "/":
                return raw_line[:i], raw_line[i:]
    return raw_line, ""


def _fix_reg_token(tok: str) -> tuple[str, Optional[str]]:
    t = tok.strip()
    low = t.lower()
    if low.startswith(("$", "%")):
        stripped = low[1:]
        if stripped in REG_MAP:
            return stripped, f"Removed '{t[0]}' prefix on register '{t}' -> '{stripped}'"
        low = stripped
    if low.startswith("r") and low[1:].isdigit():
        idx = int(low[1:])
        if 0 <= idx <= 31:
            return f"x{idx}", f"Converted generic register '{t}' -> 'x{idx}'"
    if low in X86_TO_RV_REG:
        rv = X86_TO_RV_REG[low]
        return rv, f"Mapped x86 register '{t}' -> RV32 '{rv}'"
    if low in REG_MAP:
        return low, None
    matches = difflib.get_close_matches(low, list(REG_MAP.keys()), n=1, cutoff=0.6)
    if matches:
        return matches[0], f"Rectified register typo '{t}' -> '{matches[0]}'"
    return t, f"Unrecognized register '{t}'"


def _fix_imm_token(tok: str, labels: dict) -> tuple[str, Optional[str]]:
    t = tok.strip()
    if t.startswith("#"):
        return t[1:].strip(), f"Removed '#' immediate prefix on '{t}'"
    if t in labels:
        return t, None
    try:
        int(t, 0)
        return t, None
    except ValueError:
        if labels:
            m = difflib.get_close_matches(t, list(labels.keys()), n=1, cutoff=0.65)
            if m:
                return m[0], f"Rectified undefined label '{t}' -> '{m[0]}'"
    return t, None


def _fix_mem_operand(op: str, labels: dict) -> tuple[str, list[str]]:
    notes = []
    s = op.strip()
    # [reg] or [reg, off] -> off(reg)
    m_br = re.match(r"^\[\s*([^,\]]+?)\s*(?:,\s*([^\]]+))?\s*\]$", s)
    if m_br:
        r_fixed, r_note = _fix_reg_token(m_br.group(1))
        if r_note:
            notes.append(r_note)
        off = m_br.group(2) or "0"
        off_fixed, o_note = _fix_imm_token(off, labels)
        if o_note:
            notes.append(o_note)
        notes.append(f"Converted bracketed memory syntax '{s}' -> '{off_fixed}({r_fixed})'")
        return f"{off_fixed}({r_fixed})", notes

    # (reg) without offset -> 0(reg)
    m_no_off = re.match(r"^\(\s*([^)]+)\s*\)$", s)
    if m_no_off:
        r_fixed, r_note = _fix_reg_token(m_no_off.group(1))
        if r_note:
            notes.append(r_note)
        notes.append(f"Added missing 0 offset '{s}' -> '0({r_fixed})'")
        return f"0({r_fixed})", notes

    m_std = re.match(r"^([^(]+?)\s*\(\s*([^)]+)\s*\)$", s)
    if m_std:
        off_fixed, o_note = _fix_imm_token(m_std.group(1), labels)
        r_fixed, r_note = _fix_reg_token(m_std.group(2))
        if o_note:
            notes.append(o_note)
        if r_note:
            notes.append(r_note)
        return f"{off_fixed}({r_fixed})", notes

    return s, [f"Invalid memory operand '{s}' (expected offset(reg))"]


def _collect_labels(lines: list[str]) -> tuple[dict, bool]:
    labels = {}
    has_start = False
    section = ".text"
    pc = 0x1000
    dp = 0x20000
    for raw in lines:
        code, _ = _strip_comment(raw)
        line = code.strip()
        if not line:
            continue
        while ":" in line:
            idx = line.index(":")
            if '"' in line[:idx]:
                break
            lbl = line[:idx].strip()
            labels[lbl] = pc if section == ".text" else dp
            if lbl == "_start":
                has_start = True
            line = line[idx + 1:].strip()
        if not line:
            continue
        if line.startswith("."):
            low = line.split(None, 1)[0].lower()
            if low == ".text":
                section = ".text"
            elif low == ".data":
                section = ".data"
            continue
        toks = line.split(None, 1)
        mnem = toks[0].lower()
        pc += 8 if mnem in ("li", "la") else 4
    return labels, has_start


def lint_and_fix_rv32im(source: str, auto_fix: bool = True) -> dict:
    """
    Scan RV32IM source for syntax, register, immediate, label, and XenoSandbox guard errors,
    rectifying broken instructions in-place and verifying assembly.
    """
    t0 = time.perf_counter()
    raw_lines = source.splitlines()
    labels, has_start = _collect_labels(raw_lines)

    issues = []
    fixes = []
    out_lines = []
    section = ".text"
    first_text_idx = None
    last_a7 = None
    reg_const = {}  # simple intra-block constant tracking for W^X / OOB warnings

    for lineno, raw in enumerate(raw_lines, 1):
        code, comment = _strip_comment(raw)
        indent = raw[: len(raw) - len(raw.lstrip(" \t"))]
        stripped = code.strip()

        if not stripped:
            out_lines.append(raw)
            continue

        # Extract labels on the line
        lbl_prefix = ""
        rest = stripped
        while ":" in rest:
            idx = rest.index(":")
            if '"' in rest[:idx]:
                break
            lbl_prefix += rest[: idx + 1] + " "
            rest = rest[idx + 1 :].strip()

        if not rest:
            out_lines.append(raw)
            continue

        if rest.startswith("."):
            dir_tok = rest.split(None, 1)[0].lower()
            if dir_tok == ".text":
                section = ".text"
            elif dir_tok == ".data":
                section = ".data"
            out_lines.append(raw)
            continue

        if section != ".text":
            out_lines.append(raw)
            continue

        if first_text_idx is None:
            first_text_idx = len(out_lines)

        toks = rest.split(None, 1)
        orig_mnem = toks[0]
        mnem = orig_mnem.lower()
        args = split_args(toks[1]) if len(toks) > 1 else []
        line_notes = []
        extra_lines = []

        # Special convenience fixes before standard mnemonic check
        if mnem == "inc" and len(args) == 1:
            mnem = "addi"
            args = [args[0], args[0], "1"]
            line_notes.append(f"Expanded '{orig_mnem} {args[0]}' -> 'addi {args[0]}, {args[0]}, 1'")
        elif mnem == "dec" and len(args) == 1:
            mnem = "addi"
            args = [args[0], args[0], "-1"]
            line_notes.append(f"Expanded '{orig_mnem} {args[0]}' -> 'addi {args[0]}, {args[0]}, -1'")
        elif mnem in ("clr", "zero") and len(args) == 1:
            mnem = "mv"
            args = [args[0], "zero"]
            line_notes.append(f"Expanded '{orig_mnem} {args[0]}' -> 'mv {args[0]}, zero'")
        elif mnem == "halt":
            mnem = "li"
            args = ["a7", "93"]
            extra_lines.append(f"{indent}ecall")
            line_notes.append("Expanded 'halt' -> 'li a7, 93; ecall'")
        elif mnem in MNEMONIC_ALIASES:
            new_m = MNEMONIC_ALIASES[mnem]
            if new_m == "mv" and len(args) == 2:
                cand = args[1].lstrip("#")
                try:
                    int(cand, 0)
                    new_m = "li"
                except ValueError:
                    pass
            line_notes.append(f"Replaced alias '{orig_mnem}' -> '{new_m}'")
            mnem = new_m
        elif mnem not in VALID_MNEMONICS:
            # Prefer I-type ALU match if 3rd arg is an immediate; order addi before andi on ties
            pool = sorted(VALID_MNEMONICS)
            if len(args) == 3:
                try:
                    int(args[2].lstrip("#"), 0)
                    i_pool = ["addi", "slti", "sltiu", "xori", "ori", "andi"]
                    if difflib.get_close_matches(mnem, i_pool, n=1, cutoff=0.6):
                        pool = i_pool
                except ValueError:
                    pass
            close = difflib.get_close_matches(mnem, pool, n=1, cutoff=0.6)
            if close:
                line_notes.append(f"Rectified mnemonic typo '{orig_mnem}' -> '{close[0]}'")
                mnem = close[0]
            else:
                issues.append({"line": lineno, "severity": "error", "msg": f"Unsupported mnemonic '{orig_mnem}'"})

        # Validate & fix operands by instruction family
        if mnem in R_ALU_OPS and len(args) == 3:
            for i in range(3):
                args[i], note = _fix_reg_token(args[i])
                if note:
                    line_notes.append(note)
        elif mnem in I_ALU_OPS and len(args) == 3:
            for i in range(2):
                args[i], note = _fix_reg_token(args[i])
                if note:
                    line_notes.append(note)
            args[2], note = _fix_imm_token(args[2], labels)
            if note:
                line_notes.append(note)
            try:
                imm_v = int(args[2], 0)
                if imm_v < -2048 or imm_v > 2047:
                    if mnem == "addi" and args[1] == "zero":
                        mnem = "li"
                        args = [args[0], args[2]]
                        line_notes.append(f"Converted out-of-range 'addi {args[0]}, zero, {imm_v}' -> 'li {args[0]}, {imm_v}'")
                    elif mnem == "addi":
                        rd, rs1, big = args[0], args[1], args[2]
                        mnem = "li"
                        args = ["t6", big]
                        extra_lines.append(f"{indent}add {rd}, {rs1}, t6")
                        line_notes.append(f"Split 12-bit overflow 'addi {rd}, {rs1}, {big}' -> 'li t6, {big}; add {rd}, {rs1}, t6'")
                    else:
                        issues.append({"line": lineno, "severity": "error", "msg": f"Immediate {imm_v} exceeds 12-bit signed range [-2048, 2047]"})
            except ValueError:
                pass
        elif mnem in SHIFT_IMM_OPS and len(args) == 3:
            for i in range(2):
                args[i], note = _fix_reg_token(args[i])
                if note:
                    line_notes.append(note)
            args[2], note = _fix_imm_token(args[2], labels)
            if note:
                line_notes.append(note)
            try:
                sh = int(args[2], 0)
                if sh < 0 or sh > 31:
                    clamped = sh & 0x1F
                    line_notes.append(f"Clamped shift amount {sh} -> {clamped} (RV32 5-bit shamt)")
                    args[2] = str(clamped)
            except ValueError:
                pass
        elif mnem in LOAD_OPS or mnem in STORE_OPS:
            if len(args) == 3 and args[1].startswith("[") and args[2].endswith("]"):
                args = [args[0], f"{args[1]}, {args[2]}"]
            if len(args) == 2:
                args[0], note = _fix_reg_token(args[0])
                if note:
                    line_notes.append(note)
                args[1], m_notes = _fix_mem_operand(args[1], labels)
                line_notes.extend(m_notes)
                # Static W^X / OOB sandbox check
                if mnem in STORE_OPS:
                    m_mem = re.match(r"^([^(]+)\(([^)]+)\)$", args[1])
                    if m_mem:
                        try:
                            off_v = int(m_mem.group(1), 0)
                        except ValueError:
                            off_v = 0
                        base_r = m_mem.group(2)
                        if base_r in reg_const:
                            eff = (reg_const[base_r] + off_v) & 0xFFFFFFFF
                            if eff < 0x20000:
                                issues.append({
                                    "line": lineno,
                                    "severity": "warning",
                                    "msg": f"XenoSandbox W^X Guard: '{mnem}' writes to 0x{eff:X} (< 0x20000 .data) and will trap",
                                })
                            elif eff >= 0x100000:
                                issues.append({
                                    "line": lineno,
                                    "severity": "warning",
                                    "msg": f"XenoSandbox Bounds Guard: '{mnem}' writes to 0x{eff:X} (>= 1 MiB) and will trap",
                                })
        elif mnem in BRANCH_OPS or mnem in BRANCH_PSEUDO_3:
            if len(args) == 3:
                for i in range(2):
                    args[i], note = _fix_reg_token(args[i])
                    if note:
                        line_notes.append(note)
                args[2], note = _fix_imm_token(args[2], labels)
                if note:
                    line_notes.append(note)
        elif mnem in BRANCH_ZERO_OPS and len(args) == 2:
            args[0], note = _fix_reg_token(args[0])
            if note:
                line_notes.append(note)
            args[1], note = _fix_imm_token(args[1], labels)
            if note:
                line_notes.append(note)
        elif mnem in ("li", "la", "lui", "auipc") and len(args) == 2:
            args[0], note = _fix_reg_token(args[0])
            if note:
                line_notes.append(note)
            args[1], note = _fix_imm_token(args[1], labels)
            if note:
                line_notes.append(note)
            if mnem == "li":
                try:
                    val = int(args[1], 0)
                    reg_const[args[0]] = val
                    if args[0] in ("a7", "x17"):
                        last_a7 = val
                except ValueError:
                    pass
            elif mnem == "la" and args[1] in labels:
                reg_const[args[0]] = labels[args[1]]
        elif mnem in ("mv", "not", "neg") and len(args) == 2:
            for i in range(2):
                args[i], note = _fix_reg_token(args[i])
                if note:
                    line_notes.append(note)
        elif mnem in ("j", "call") and len(args) == 1:
            args[0], note = _fix_imm_token(args[0], labels)
            if note:
                line_notes.append(note)
        elif mnem == "jr" and len(args) == 1:
            args[0], note = _fix_reg_token(args[0])
            if note:
                line_notes.append(note)
        elif mnem == "jal":
            if len(args) == 1:
                args[0], note = _fix_imm_token(args[0], labels)
                if note:
                    line_notes.append(note)
            elif len(args) == 2:
                args[0], note = _fix_reg_token(args[0])
                if note:
                    line_notes.append(note)
                args[1], note = _fix_imm_token(args[1], labels)
                if note:
                    line_notes.append(note)
        elif mnem == "jalr":
            if len(args) == 1:
                args[0], note = _fix_reg_token(args[0])
                if note:
                    line_notes.append(note)
            elif len(args) == 3:
                for i in range(2):
                    args[i], note = _fix_reg_token(args[i])
                    if note:
                        line_notes.append(note)
                args[2], note = _fix_imm_token(args[2], labels)
                if note:
                    line_notes.append(note)
        elif mnem == "ecall":
            if last_a7 is not None and last_a7 not in ALLOWED_SYSCALLS:
                issues.append({
                    "line": lineno,
                    "severity": "warning",
                    "msg": f"XenoSandbox Syscall Firewall: a7={last_a7} is not allowed (only SYS_WRITE=64, SYS_EXIT=93)",
                })

        if auto_fix and line_notes:
            rebuilt = f"{indent}{lbl_prefix}{mnem}" + (f" {', '.join(args)}" if args else "")
            if comment:
                rebuilt += f" {comment.strip()}"
            out_lines.append(rebuilt)
            out_lines.extend(extra_lines)
            fixes.append({"line": lineno, "before": raw.strip(), "after": rebuilt.strip(), "notes": line_notes})
        else:
            out_lines.append(raw)
            for n in line_notes:
                issues.append({"line": lineno, "severity": "error", "msg": n})

    if auto_fix and not has_start and first_text_idx is not None:
        out_lines.insert(first_text_idx, "_start:")
        fixes.append({"line": first_text_idx + 1, "before": "(missing _start)", "after": "_start:", "notes": ["Inserted missing '_start:' entry label"]})

    fixed_source = "\n".join(out_lines) + ("\n" if source.endswith("\n") else "")
    asm_ok = False
    asm_error = None
    elf_meta = {}
    try:
        _, elf_meta = assemble_rv32im_elf(fixed_source)
        asm_ok = True
    except Exception as exc:
        asm_error = str(exc)
        issues.append({"line": 0, "severity": "error", "msg": asm_error})

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "ok": asm_ok,
        "lines_scanned": len(raw_lines),
        "elapsed_ms": elapsed_ms,
        "fixes": fixes,
        "issues": issues,
        "fixed_source": fixed_source,
        "asm_error": asm_error,
        "meta": elf_meta,
    }


def generate_rv32im_routine(task: str, params: Optional[dict] = None) -> dict:
    """
    Generate W^X-safe RV32IM assembly for XenoSandbox based on engineer requirements.
    """
    params = params or {}
    q = (task or "").strip().lower()
    n = max(1, min(int(params.get("n", 10)), 1000))
    a = int(params.get("a", 48))
    b = int(params.get("b", 18))
    out_reg = params.get("out_reg", "a0")
    if out_reg not in REG_MAP or out_reg == "zero":
        out_reg = "a0"

    if any(k in q for k in ("fib", "fibonacci")):
        template = "fibonacci"
        title = f"RV32IM Fibonacci (N={n} -> {out_reg})"
        code = f"""# XenoSandbox RV32IM: Iterative Fibonacci (N={n}, result in {out_reg})
.text
.globl _start
_start:
    li   t0, {n}        # N terms
    li   t1, 0          # F(0)
    li   t2, 1          # F(1)
    li   t3, 0          # loop counter
fib_loop:
    bge  t3, t0, fib_done
    add  t4, t1, t2
    mv   t1, t2
    mv   t2, t4
    addi t3, t3, 1
    j    fib_loop
fib_done:
    mv   {out_reg}, t1
    li   a7, 93         # SYS_EXIT
    ecall
"""
    elif any(k in q for k in ("fact", "factorial")):
        template = "factorial"
        title = f"RV32IM Factorial ({n}! -> {out_reg})"
        code = f"""# XenoSandbox RV32IM: Factorial using RV32M mul ({n}!, result in {out_reg})
.text
.globl _start
_start:
    li   t0, {n}
    li   t1, 1          # accumulator
fact_loop:
    ble  t0, zero, fact_done
    mul  t1, t1, t0     # RV32M hardware multiply
    addi t0, t0, -1
    j    fact_loop
fact_done:
    mv   {out_reg}, t1
    li   a7, 93         # SYS_EXIT
    ecall
"""
    elif "gcd" in q:
        template = "gcd"
        title = f"RV32IM Euclidean GCD ({a}, {b} -> {out_reg})"
        code = f"""# XenoSandbox RV32IM: Euclidean GCD({a}, {b}) using RV32M rem
.text
.globl _start
_start:
    li   t0, {a}
    li   t1, {b}
gcd_loop:
    beqz t1, gcd_done
    rem  t2, t0, t1
    mv   t0, t1
    mv   t1, t2
    j    gcd_loop
gcd_done:
    mv   {out_reg}, t0
    li   a7, 93         # SYS_EXIT
    ecall
"""
    elif any(k in q for k in ("sum", "array", "accumulate")):
        template = "sum_array"
        title = f"RV32IM .data Array Sum (result -> {out_reg})"
        code = f"""# XenoSandbox RV32IM: W^X-Safe .data Array Sum
.data
arr:
    .word 12, 25, 7, 41, 19, 8
.text
.globl _start
_start:
    la   t0, arr        # base in .data (>= 0x20000)
    li   t1, 6          # element count
    li   t2, 0          # running sum
sum_loop:
    beqz t1, sum_done
    lw   t3, 0(t0)
    add  t2, t2, t3
    addi t0, t0, 4
    addi t1, t1, -1
    j    sum_loop
sum_done:
    mv   {out_reg}, t2
    li   a7, 93         # SYS_EXIT
    ecall
"""
    elif any(k in q for k in ("print", "hello", "stdout", "write", "string")):
        template = "stdout_write"
        title = "RV32IM W^X-Safe STDOUT Message (SYS_WRITE=64)"
        code = f"""# XenoSandbox RV32IM: Write message from .data via SYS_WRITE (64)
.data
msg:
    .asciz "XenoSandbox RV32IM OK\\n"
.text
.globl _start
_start:
    li   a0, 1          # fd = stdout
    la   a1, msg        # buffer in .data
    li   a2, 22         # length
    li   a7, 64         # SYS_WRITE
    ecall
    li   a0, 0
    li   a7, 93         # SYS_EXIT
    ecall
"""
    else:
        template = "custom_loop"
        title = f"RV32IM W^X-Safe Counter Routine (N={n} -> {out_reg})"
        code = f"""# XenoSandbox RV32IM: W^X-Safe Routine Skeleton ({task or 'custom'})
.data
result_buf:
    .word 0
.text
.globl _start
_start:
    li   t0, 0          # accumulator
    li   t1, 1          # index
    li   t2, {n}        # limit
loop:
    bgt  t1, t2, done
    add  t0, t0, t1
    addi t1, t1, 1
    j    loop
done:
    la   t3, result_buf # W^X-safe write into .data
    sw   t0, 0(t3)
    mv   {out_reg}, t0
    li   a7, 93         # SYS_EXIT
    ecall
"""

    elf_bytes, meta = assemble_rv32im_elf(code)
    return {
        "ok": True,
        "template": template,
        "title": title,
        "source": code,
        "text_size": meta["text_size"],
        "data_size": meta["data_size"],
        "elf_size": len(elf_bytes),
    }


def main():
    ap = argparse.ArgumentParser(description="XenoSandbox RV32IM Fast Scanner & Rectifier")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Scan (and optionally rectify) an RV32IM .s file")
    p_scan.add_argument("input", help="Path to input .s file")
    p_scan.add_argument("--fix", action="store_true", help="Rectify errors and write output")
    p_scan.add_argument("--out", help="Output .s path (defaults to overwriting input when --fix is set)")

    p_gen = sub.add_parser("gen", help="Generate a W^X-safe RV32IM routine")
    p_gen.add_argument("task", help="Task description (fibonacci, factorial, gcd, sum, print, ...)")
    p_gen.add_argument("--n", type=int, default=10)
    p_gen.add_argument("--out-reg", default="a0")

    args = ap.parse_args()
    if args.cmd == "scan":
        with open(args.input, "r", encoding="utf-8") as f:
            src = f.read()
        res = lint_and_fix_rv32im(src, auto_fix=args.fix)
        print(f"Scanned {res['lines_scanned']} lines in {res['elapsed_ms']} ms | ok={res['ok']} | fixes={len(res['fixes'])} | issues={len(res['issues'])}")
        for fx in res["fixes"][:25]:
            print(f"  [FIX L{fx['line']}] {fx['before']}  ==>  {fx['after']}  ({'; '.join(fx['notes'])})")
        for iss in res["issues"][:25]:
            print(f"  [{iss['severity'].upper()} L{iss['line']}] {iss['msg']}")
        if args.fix:
            out_path = args.out or args.input
            with open(out_path, "w", encoding="utf-8") as f:
                f.write(res["fixed_source"])
            print(f"Wrote rectified RV32IM assembly to {out_path}")
    elif args.cmd == "gen":
        res = generate_rv32im_routine(args.task, {"n": args.n, "out_reg": args.out_reg})
        print(res["source"])


if __name__ == "__main__":
    main()
