"""Loopback-only browser UI for the SDK. All execution stays in the local VM."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files
import json

from .backends import build_target
from .cli import OWNER, call, initial_state, metadata, validate_json_dict
from .contract import MAX_SOURCE, compile_contract
from .hashing import canonical
from .ir import make_ir

ASSETS = {"/": ("index.html", "text/html"), "/studio.css": ("studio.css", "text/css"),
          "/studio.js": ("studio.js", "text/javascript")}
MAX_REQUEST = 524_288


def evaluate(payload):
    source = payload["source"]
    if not isinstance(source, str) or len(source) > MAX_SOURCE:
        raise ValueError("invalid source size")
    program = compile_contract(source)
    action = payload["action"]
    if action == "check":
        return metadata(program)
    if action == "run":
        storage_text = payload.get("storage", "")
        storage = validate_json_dict(storage_text, "storage") if storage_text else initial_state(program)
        return call(program, storage, payload["method"], validate_json_dict(payload["args"], "args"),
                    caller=payload.get("caller") or OWNER, trace=payload.get("trace") is True)
    if action == "build":
        target = payload["target"]
        if target == "fortyx":
            return program
        ir = make_ir(program)
        return ir if target == "ir" else build_target(ir, target)
    raise ValueError("unknown Studio action")


class Handler(BaseHTTPRequestHandler):
    def reply(self, status, mime, content):
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(content)

    def local_host(self):
        return self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"

    def do_GET(self):
        if not self.local_host() or self.path not in ASSETS:
            self.send_error(404)
            return
        name, mime = ASSETS[self.path]
        self.reply(200, mime, files("forte_lang").joinpath("studio_assets", name).read_bytes())

    def do_POST(self):
        if self.path != "/api" or not self.local_host():
            self.send_error(404)
            return
        if (self.headers.get("Origin") != f"http://127.0.0.1:{self.server.server_port}"
                or self.headers.get("X-Forte-Studio") != "1"
                or self.headers.get_content_type() != "application/json"):
            self.send_error(403)
            return
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= MAX_REQUEST:
                self.send_error(413)
                return
            self.connection.settimeout(5)
            result = evaluate(json.loads(self.rfile.read(size)))
            response = {"ok": True, "result": json.dumps(result, ensure_ascii=True, indent=2),
                        "state": canonical(result["state_after"]).decode() if "state_after" in result else None}
            status = 200
        except (ValueError, TypeError, KeyError, OverflowError, RecursionError, TimeoutError) as exc:
            response = {"ok": False, "error": str(exc)[:500]}
            status = 400
        self.reply(status, "application/json", canonical(response))


def serve(port):
    if not 0 <= port <= 65535:
        raise ValueError("port must be between 0 and 65535")
    with ThreadingHTTPServer(("127.0.0.1", port), Handler) as server:
        print(f"FORTE Studio  http://127.0.0.1:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
