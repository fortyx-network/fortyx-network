#!/usr/bin/env python3
"""Raw-socket probes against the LIVE Python proxy (read-only / pre-forward failures only)."""
import socket, sys

def probe(port, raw, label, read_body=True):
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s.sendall(raw)
    out = b""
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            out += chunk
            if not read_body and b"\r\n\r\n" in out:
                break
            # stop after first response when content-length satisfied (requests here are Connection: close)
            if b"\r\n\r\n" in out:
                head, _, body = out.partition(b"\r\n\r\n")
                cl = None
                for line in head.split(b"\r\n")[1:]:
                    if line.lower().startswith(b"content-length:"):
                        cl = int(line.split(b":", 1)[1].strip())
                if cl is not None and len(body) >= cl:
                    break
    except socket.timeout:
        pass
    s.close()
    print(f"===== {label} (port {port}) =====")
    print(out.decode("iso-8859-1").replace("\r", "\\r"))
    print()

H = b"X-Fyx-Client-IP: 203.0.113.99\r\nConnection: close\r\n"
probe(8781, b"GET /api/status HTTP/1.1\r\nHost: x\r\n" + H + b"\r\n", "GET /api/status (proxied)")
probe(8781, b"GET /api/services HTTP/1.1\r\nHost: x\r\n" + H + b"\r\n", "GET /api/services (synthetic)")
probe(8781, b"GET /nonexistent HTTP/1.1\r\nHost: x\r\n" + H + b"\r\n", "GET /nonexistent -> 403")
probe(8781, b"PUT / HTTP/1.1\r\nHost: x\r\n" + H + b"Content-Length: 0\r\n\r\n", "PUT / -> 405")
probe(8781, b"BREW / HTTP/1.1\r\nHost: x\r\n" + H + b"\r\n", "BREW / -> 501 HTML?")
probe(8781, b"HEAD /api/status HTTP/1.1\r\nHost: x\r\n" + H + b"\r\n", "HEAD /api/status")
probe(8781, b"GET /api/../secret HTTP/1.1\r\nHost: x\r\n" + H + b"\r\n", "GET with .. -> 400")
probe(8781, b"POST /api/faucet/claim HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}", "POST faucet no IP header -> 400")
probe(8781, b"POST /api/faucet/claim HTTP/1.1\r\nHost: x\r\n" + H + b"Content-Type: text/plain\r\nContent-Length: 2\r\n\r\n{}", "POST faucet bad CT -> 415")
probe(8781, b"POST /api/faucet/claim HTTP/1.1\r\nHost: x\r\n" + H + b"Content-Type: application/json\r\nContent-Length: 47\r\n\r\n{\"address\": \"fort1ABCDEF0123456789ABCDEF0123456789ABCDEF01\"}", "POST faucet uppercase addr -> 400 bad_address")
probe(8781, b"POST /api/transactions/submit HTTP/1.1\r\nHost: x\r\n" + H + b"Content-Type: application/json\r\nContent-Length: 11\r\n\r\n{\"tx\": 1.5}", "POST submit float -> 400 invalid JSON")
probe(8781, b"POST /api/transactions/submit HTTP/1.1\r\nHost: x\r\n" + H + b"Content-Type: application/json\r\nContent-Length: 15\r\n\r\n{\"tx\": {}, \"x\": 1}", "POST submit extra key -> 400 shape")
probe(8782, b"GET /api/stats HTTP/1.1\r\nHost: x\r\n" + H + b"\r\n", "explorer GET /api/stats")
probe(8781, b"GET /api/status HTTP/1.0\r\n\r\n", "HTTP/1.0 no headers")
probe(8781, b"GET /api/status HTTP/9.9\r\nHost: x\r\n\r\n", "HTTP/9.9 -> 505?")
probe(8781, b"GARBAGE\r\n\r\n", "malformed request line")
