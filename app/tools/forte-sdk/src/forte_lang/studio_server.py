"""Loopback-only offline FORTE Studio diagnostics API. No remote binding."""
from __future__ import annotations
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from .developer import diagnose, MESSAGES

ROOT = Path(__file__).resolve().parents[2] / 'studio'
MAX_BYTES = 1024 * 1024


def make_handler(studio_dir: Path = ROOT):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path not in ('/', '/index.html'):
                self.send_error(404); return
            data = (studio_dir / 'index.html').read_bytes()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; base-uri 'none'")
            self.send_header('Content-Length', str(len(data)))
            self.end_headers(); self.wfile.write(data)

        def do_POST(self):
            if self.path != '/api/diagnose':
                self.send_error(404); return
            try:
                size = int(self.headers.get('Content-Length', '-1'))
                if size < 0 or size > MAX_BYTES:
                    self.send_error(413); return
                if self.headers.get('Origin') not in (None, f'http://127.0.0.1:{self.server.server_port}', f'http://localhost:{self.server.server_port}'):
                    self.send_error(403); return
                payload = json.loads(self.rfile.read(size))
                if not isinstance(payload, dict) or not isinstance(payload.get('source'), str) or payload.get('locale', 'en') not in MESSAGES:
                    self.send_error(400); return
                result = diagnose(payload['source'], payload.get('locale', 'en'))
                data = json.dumps(result, ensure_ascii=False).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json; charset=utf-8')
                self.send_header('Cache-Control', 'no-store')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers(); self.wfile.write(data)
            except (ValueError, TypeError, UnicodeDecodeError, json.JSONDecodeError):
                self.send_error(400)
        def log_message(self, fmt, *args):
            pass
    return Handler


def serve(port: int = 8766):
    if not 1024 <= port <= 65535: raise ValueError('invalid port')
    if not (ROOT / 'index.html').exists():
        raise FileNotFoundError('Studio assets missing: install from source distribution')
    with ThreadingHTTPServer(('127.0.0.1', port), make_handler()) as server:
        print(f'FORTE Studio: http://127.0.0.1:{server.server_port}/', flush=True)
        server.serve_forever()

if __name__ == '__main__':
    serve()
