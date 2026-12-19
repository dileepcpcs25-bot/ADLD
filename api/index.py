"""Vercel Python Serverless entrypoint for Mini-QEMU XenoSandbox Studio."""
import http.server
import json
import os
import sys
import urllib.parse

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UI_DIR = os.path.join(ROOT_DIR, "ui")
if UI_DIR not in sys.path:
    sys.path.insert(0, UI_DIR)

from server import get_payload_catalog, handle_run_request  # noqa: E402
from rv32_tools import generate_rv32im_routine, lint_and_fix_rv32im  # noqa: E402


class handler(http.server.BaseHTTPRequestHandler):
    def _send(self, code: int, content_type: str, data: bytes):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code: int, payload):
        self._send(code, "application/json; charset=utf-8", json.dumps(payload).encode("utf-8"))

    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/api/payloads":
            return self._json(200, get_payload_catalog())
        if path in ("/", "/index.html"):
            with open(os.path.join(UI_DIR, "index.html"), "rb") as f:
                return self._send(200, "text/html; charset=utf-8", f.read())
        if path in ("/docs", "/docs/", "/docs/index.html"):
            with open(os.path.join(UI_DIR, "docs", "index.html"), "rb") as f:
                return self._send(200, "text/html; charset=utf-8", f.read())
        if path.startswith("/docs/"):
            fname = os.path.basename(path)
            fpath = os.path.join(ROOT_DIR, fname) if fname == "XenoSandbox_Complete_Study_Guide.pdf" else os.path.join(UI_DIR, "docs", fname)
            if os.path.isfile(fpath):
                ctype = "application/pdf" if fname.endswith(".pdf") else ("image/png" if fname.endswith(".png") else "application/octet-stream")
                with open(fpath, "rb") as f:
                    return self._send(200, ctype, f.read())
        return self._json(404, {"error": "Not found"})

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        try:
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode("utf-8")) if n > 0 else {}
            if path == "/api/run":
                res = handle_run_request(body)
                return self._json(200, {"ok": True, "result": res})
            if path == "/api/fix":
                res = lint_and_fix_rv32im(body.get("source", ""), auto_fix=bool(body.get("auto_fix", True)))
                return self._json(200, {"ok": True, "result": res})
            if path == "/api/generate":
                res = generate_rv32im_routine(body.get("task", ""), body.get("params") or {})
                return self._json(200, {"ok": True, "result": res})
            return self._json(404, {"error": "Not found"})
        except Exception as exc:
            return self._json(400, {"ok": False, "error": str(exc)})
