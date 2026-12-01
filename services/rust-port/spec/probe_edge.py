#!/usr/bin/env python3
import socket, time

def probe(port, raw, label):
    t0 = time.time()
    s = socket.create_connection(("127.0.0.1", port), timeout=15)
    s.sendall(raw)
    out = b""
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            out += chunk
    except socket.timeout:
        out += b"<TIMEOUT>"
    except ConnectionResetError:
        out += b"<RESET>"
    dt = time.time() - t0
    s.close()
    print(f"===== {label} ({dt:.2f}s, {len(out)} bytes) =====")
    print(repr(out[:600]))
    print()

probe(8781, b"GET /api/status HTTP/9.9\r\nHost: x\r\n\r\n", "HTTP/9.9")
probe(8781, b"GARBAGE\r\n\r\n", "one-word request line")
probe(8781, b"GET /api/status\r\n\r\n", "two-word GET (HTTP/0.9 style)")
probe(8781, b"POST /api/status\r\n\r\n", "two-word POST")
probe(8781, b"GET /api/status HTTP/1\r\nHost: x\r\n\r\n", "HTTP/1 (no minor)")
probe(8781, b"GET /api/status XYZ/1.1\r\nHost: x\r\n\r\n", "bad version scheme")
probe(8781, b"\r\nGET /api/services HTTP/1.1\r\nHost: x\r\nX-Fyx-Client-IP: 203.0.113.98\r\nConnection: close\r\n\r\n", "leading blank line")
probe(8781, b"GET /api/services HTTP/1.1\r\nHost: x\r\nX-Fyx-Client-IP: 203.0.113.98\r\nConnection: close\r\n\r\n", "services again (no leading blank)")
