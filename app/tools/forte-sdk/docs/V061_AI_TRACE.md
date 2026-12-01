# FORTE v0.6.1: opt-in AI and trace navigation

`propose_with_openai(source, instruction, api_key=...)` sends source to an explicitly selected HTTPS provider. This may disclose proprietary source code; do not use with secrets. Network calls are never automatic. Candidate output is compiled locally using `validate_candidate`; it is never applied, executed, or deployed. The default API endpoint/model are configurable. Provider responses and compilation success do not imply safety or correctness. Offline tests use a fake transport and do not verify a real provider.

`TraceSession(result)` navigates a pre-recorded `debug_run` trace and supports `step(+/-N)` and `run_to(['OPCODE'])`. It is not a live debugger and does not expose runtime variables. It enforces a 100,000-step maximum.

Outstanding: full lifetime proof, compiler-AST-backed LSP, true live VM pause/resume, end-to-end external AI validation, network deployment and audit.
