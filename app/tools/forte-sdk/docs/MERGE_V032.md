# FORTE v0.3.2 integration notes

Base: standalone FORTE Language SDK v0.3.1. Imported from developer-tools v0.2.2: local Studio HTTP server, browser editor, 8-language diagnostics, offline counter template and content-addressed package store. The original v0.3.1 compiler, canonical IR, backends and tests are preserved. Legacy v0.2.2 IR adapters were **not** overwritten because they are incompatible with the v0.3.1 IR envelope. Diagnostics use the v0.3.1 compiler and verifier.

Run: `PYTHONPATH=src python -m forte_lang.studio_server` then open `http://127.0.0.1:8766/`. This is local-only; no remote deployment, wallet or AI model. The legacy Studio HTML is experimental.

The wheel in `dist/` was removed because it contains the pre-merge version; build a fresh wheel before publishing. On-chain NEAR and Bitcoin behavior remains unverified.
