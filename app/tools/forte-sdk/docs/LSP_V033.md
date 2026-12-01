# FORTE LSP v0.3.3 (experimental)

Launch with `PYTHONPATH=src python -m forte_lang.lsp` from the SDK directory. Communicates over standard input/output using LSP `Content-Length` framing; configure your editor's LSP client to launch that command. No network listener.

Supported: initialize, shutdown, exit, didOpen, didChange (incremental UTF-16 ranges), didClose, publishDiagnostics. Diagnostics run the existing offline FORTE compiler/verifier. Current compiler errors do not provide structured source locations, so errors are anchored to the first line rather than pretending to be precise. No autocomplete, semantic tokens, navigation, hover, AI, deployment or debugger protocol yet.

Do not expose the LSP process to untrusted input or treat static diagnostics as a security audit. Network execution and chain compatibility remain separately verified concerns.
