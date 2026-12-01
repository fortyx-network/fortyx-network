# FORTE Studio v0.2.2 — Local diagnostics

Run from the extracted project root:

```bash
PYTHONPATH=src python -m forte_lang.studio_server
```

Open `http://127.0.0.1:8766/` on the same computer. The **Compile / Diagnose** button calls the existing offline `developer.diagnose` compiler and displays JSON containing the IR hash, ABI, CFG and basic type checks. No remote AI service, blockchain connection, contract execution, wallet, or deployment is performed.

The HTTP server binds to 127.0.0.1 only, rejects cross-origin requests with a foreign Origin header and rejects request bodies larger than 1 MiB. It is a developer preview, not a hardened internet-facing service. Browser editing alone still works when the HTML file is opened without the server, but the diagnose button requires the server.

The bundled wheel is a historical v0.1.0 build and is not the current source tree. Use `PYTHONPATH=src` or rebuild a wheel from source.
