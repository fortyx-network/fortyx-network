# FORTE v0.5.9 — Resource Flow Analysis

`forte_lang.resource_flow.resource_flow_report(source, max_paths=256)` compiles source with the canonical compiler and returns bounded, branch-aware summaries of TAKE_RESOURCE, PUT_RESOURCE, MOVE_RESOURCE and whether resource operations and external calls may share an abstract path.

Early RETURN terminates a path; IF branches are separated; short-circuit operations are conservatively approximated. The report is **not** a borrow checker, runtime balance check, lifetime proof, or vulnerability proof. A path cap may truncate results and is explicitly reported.

Run tests: `PYTHONPATH=src python -m unittest discover -s tests -q`.
