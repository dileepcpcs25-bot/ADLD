#!/usr/bin/env python3
"""
Mini-QEMU · XenoSandbox Dual-ISA Dynamic Binary Translator & Malware Sandbox Studio
Calls native miniqemu.exe for 100% real x86-64 interpretation + JIT compilation,
and uses RV32IM + GNU objdump disassembly to inspect every JIT basic block live.
"""
import argparse
import base64
import http.server
import json
import os
import re
import shutil
import socketserver
import struct
import subprocess
import tempfile
import urllib.parse

from rv32_asm import ABI_NAMES, TEXT_BASE, assemble_rv32im_elf, disasm_rv32
from rv32_sim import simulate_rv32im
from rv32_tools import generate_rv32im_routine, lint_and_fix_rv32im

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UI_DIR = os.path.join(ROOT_DIR, "ui")
PAYLOAD_DIR = os.path.join(ROOT_DIR, "payloads")
BUILD_DIR = os.path.join(ROOT_DIR, "build")
MINIQEMU_EXE = os.path.join(ROOT_DIR, "miniqemu.exe")
OBJDUMP_EXE = (
    shutil.which("objdump")
    or next((p for p in (r"C:\mingw64\bin\objdump.exe", r"C:\msys64\ucrt64\bin\objdump.exe") if os.path.isfile(p)), "")
)

CATALOG = [
    {"id": "01_prime_sieve", "title": "Firmware 1 · Prime Sieve Benchmark", "kind": "firmware", "desc": "Eratosthenes sieve N=2000 x 40 (~1.66M guest insns) proving JIT speedup"},
    {"id": "02_matrix_mul", "title": "Firmware 2 · 10x10 DSP Matrix Multiply", "kind": "firmware", "desc": "Heavy RV32M mul + nested array addressing & memory page heatmap"},
    {"id": "03_telemetry_hash", "title": "Firmware 3 · Packet FNV Telemetry Digest", "kind": "firmware", "desc": "300 rounds of byte-level XOR + multiply hashing over packet telemetry"},
    {"id": "04_sensor_sort", "title": "Firmware 4 · Sensor Array Median Filter", "kind": "firmware", "desc": "In-place bubble sort on 16 ADC readings in sandbox .data RAM"},
    {"id": "05_malware_oob_exploit", "title": "Malware 1 · Buffer Overflow Exploit", "kind": "malware", "desc": "Attempts sw past 1 MiB Sandbox RAM (0x100400) -> caught by JIT Bounds Guard"},
    {"id": "06_malware_wx_injection", "title": "Malware 2 · .text W^X Shellcode Injection", "kind": "malware", "desc": "Attempts sw into executable .text (0x1010) -> caught by Hardware W^X Guard"},
    {"id": "07_malware_syscall_exfil", "title": "Malware 3 · Rogue Socket Exfiltration", "kind": "malware", "desc": "Issues unauthorized SYS_SOCKET (198) -> blocked by Syscall Firewall"},
]


def parse_kv(line: str):
    kv = {}
    for p in line.split("|"):
        if "=" in p:
            k, v = p.split("=", 1)
            kv[k.strip()] = v.strip()
    return kv


def disasm_x86_hex(hex_str: str) -> list[str]:
    raw = bytes.fromhex(hex_str)
    if not raw or not os.path.isfile(OBJDUMP_EXE):
        return []
    tf = None
    try:
        os.makedirs(BUILD_DIR, exist_ok=True)
        with tempfile.NamedTemporaryFile(delete=False, suffix=".bin", dir=BUILD_DIR) as f:
            f.write(raw)
            tf = f.name
        res = subprocess.run(
            [OBJDUMP_EXE, "-D", "-b", "binary", "-m", "i386:x86-64", "-M", "intel", tf],
            capture_output=True, text=True, timeout=5
        )
        lines = []
        for ln in res.stdout.splitlines():
            m = re.match(r"^\s*([0-9a-fA-F]+):\s+((?:[0-9a-fA-F]{2}\s)+)\s*(.+)$", ln)
            if m:
                lines.append(f"{m.group(1).rjust(3)}: {m.group(2).strip():<24} {m.group(3).strip()}")
        return lines
    except Exception:
        return []
    finally:
        if tf and os.path.exists(tf):
            try:
                os.remove(tf)
            except OSError:
                pass


def disasm_elf_range(elf_bytes: bytes, start_pc: int, end_pc: int) -> list[str]:
    if len(elf_bytes) < 52:
        return []
    e_phoff = struct.unpack_from("<I", elf_bytes, 28)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf_bytes, 42)
    text_vaddr = text_off = text_sz = 0
    for i in range(e_phnum):
        p_type, p_off, p_va, _, p_fsz, _, p_flg, _ = struct.unpack_from("<IIIIIIII", elf_bytes, e_phoff + i * e_phentsize)
        if p_type == 1 and (p_flg & 1):
            text_vaddr, text_off, text_sz = p_va, p_off, p_fsz
            break
    out = []
    for pc in range(start_pc, end_pc, 4):
        off = text_off + (pc - text_vaddr)
        if 0 <= off and off + 4 <= len(elf_bytes) and (pc - text_vaddr) < text_sz:
            w = struct.unpack_from("<I", elf_bytes, off)[0]
            out.append(f"0x{pc:04X}: [{w:08X}] {disasm_rv32(w, pc)}")
    return out


def run_miniqemu(elf_path: str, elf_bytes: bytes):
    if not (os.name == "nt" and os.path.isfile(MINIQEMU_EXE)):
        return simulate_rv32im(elf_path, elf_bytes, disasm_elf_range)
    proc = subprocess.run(
        [MINIQEMU_EXE, elf_path, "--mode", "compare", "--dump-jit"],
        capture_output=True, text=True, timeout=25, cwd=ROOT_DIR
    )
    out = proc.stdout
    data = {
        "rc": proc.returncode,
        "arch": {},
        "elf": {},
        "interp": {},
        "jit": {},
        "compare": {},
        "regs": [],
        "heatmap": [],
        "stdout": "",
        "jit_blocks": [],
        "raw": out,
    }
    in_stdout = False
    stdout_lines = []
    for raw in out.splitlines():
        line = raw.rstrip("\r\n")
        if line == "[STDOUT_BEGIN]":
            in_stdout = True
            continue
        if line == "[STDOUT_END]":
            in_stdout = False
            continue
        if in_stdout:
            stdout_lines.append(line)
            continue
        if line.startswith("[ARCH]"):
            data["arch"] = parse_kv(line[6:])
        elif line.startswith("[ELF]"):
            data["elf"] = parse_kv(line[5:])
        elif line.startswith("[RUN_INTERP]"):
            data["interp"] = parse_kv(line[12:])
        elif line.startswith("[RUN_JIT]"):
            data["jit"] = parse_kv(line[9:])
        elif line.startswith("[COMPARE]"):
            data["compare"] = parse_kv(line[9:])
        elif line.startswith("[REGS]"):
            regs = []
            for m in re.finditer(r"x(\d+)=(0x[0-9A-Fa-f]+)", line):
                idx = int(m.group(1))
                regs.append({"idx": idx, "abi": ABI_NAMES[idx], "val": m.group(2)})
            data["regs"] = regs
        elif line.startswith("[HEATMAP]"):
            hm = []
            for m in re.finditer(r"(\d+):(\d+)", line):
                pg = int(m.group(1))
                hm.append({"page": pg, "addr": f"0x{pg*4096:05X}", "hits": int(m.group(2))})
            data["heatmap"] = hm
        elif line.startswith("[JIT_BLOCK]"):
            kv = parse_kv(line[11:])
            g_range = kv.get("guest", "0x0..0x0").split("..")
            s_pc = int(g_range[0], 16)
            e_pc = int(g_range[1], 16) if len(g_range) > 1 else s_pc + 4
            hex_s = kv.get("hex", "")
            kv["guest_disasm"] = disasm_elf_range(elf_bytes, s_pc, e_pc)
            # Disassemble first 18 blocks in detail to keep response crisp
            kv["x86_disasm"] = disasm_x86_hex(hex_s) if len(data["jit_blocks"]) < 24 else []
            data["jit_blocks"].append(kv)

    data["stdout"] = "\n".join(stdout_lines).strip()
    return data


def get_payload_catalog():
    items = []
    for c in CATALOG:
        sp = os.path.join(PAYLOAD_DIR, f"{c['id']}.s")
        src = ""
        if os.path.isfile(sp):
            with open(sp, "r", encoding="utf-8") as f:
                src = f.read()
        items.append({**c, "source": src})
    return {"payloads": items}


def handle_run_request(body: dict):
    pid = os.path.basename(body.get("payload") or "01_prime_sieve")
    custom_src = body.get("source")
    elf_b64 = body.get("elf_b64")

    work_dir = BUILD_DIR if os.access(ROOT_DIR, os.W_OK) else tempfile.gettempdir()
    os.makedirs(work_dir, exist_ok=True)
    if elf_b64:
        elf_bytes = base64.b64decode(elf_b64)
        elf_path = os.path.join(work_dir, "uploaded_guest.elf")
        with open(elf_path, "wb") as f:
            f.write(elf_bytes)
    elif custom_src is not None:
        elf_bytes, _ = assemble_rv32im_elf(custom_src)
        elf_path = os.path.join(work_dir, "custom_studio.elf")
        with open(elf_path, "wb") as f:
            f.write(elf_bytes)
    else:
        elf_path = os.path.join(PAYLOAD_DIR, f"{pid}.elf")
        with open(elf_path, "rb") as f:
            elf_bytes = f.read()

    return run_miniqemu(elf_path, elf_bytes)


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=UI_DIR, **kwargs)

    def log_message(self, fmt, *args):
        pass

    def _json(self, code: int, payload):
        b = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/api/payloads":
            return self._json(200, get_payload_catalog())
        if parsed.path == "/docs/XenoSandbox_Complete_Study_Guide.pdf":
            fpath = os.path.join(ROOT_DIR, "XenoSandbox_Complete_Study_Guide.pdf")
            if os.path.isfile(fpath):
                with open(fpath, "rb") as f:
                    data = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "application/pdf")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
        if parsed.path in ("/docs", "/docs/"):
            self.path = "/docs/index.html"
        elif parsed.path == "/":
            self.path = "/index.html"
        return super().do_GET()

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        try:
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode("utf-8")) if n > 0 else {}
            if parsed.path == "/api/run":
                res = handle_run_request(body)
                return self._json(200, {"ok": True, "result": res})
            if parsed.path == "/api/fix":
                res = lint_and_fix_rv32im(body.get("source", ""), auto_fix=bool(body.get("auto_fix", True)))
                return self._json(200, {"ok": True, "result": res})
            if parsed.path == "/api/generate":
                res = generate_rv32im_routine(body.get("task", ""), body.get("params") or {})
                return self._json(200, {"ok": True, "result": res})
            return self._json(404, {"error": "Not found"})
        except Exception as exc:
            return self._json(400, {"ok": False, "error": str(exc)})


class ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8095)
    args = ap.parse_args()
    with ThreadingTCPServer((args.host, args.port), Handler) as httpd:
        print(f"[UI] Mini-QEMU XenoSandbox Studio listening on http://{args.host}:{args.port}", flush=True)
        httpd.serve_forever()


if __name__ == "__main__":
    main()
