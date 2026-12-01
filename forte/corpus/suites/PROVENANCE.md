# Suite provenance — suites/ (corpus C2)

Copies of existing pytest files, taken 2026-11-29. The copies are for
reference and diffing; `runner/run_suites.py` executes the suites in fresh
/tmp staging copies of their home trees (originals are never modified,
`PYTHONDONTWRITEBYTECODE=1`).

| dir | files | origin | target lineage |
|---|---|---|---|
| `l1-97/` | 13 `test_forte_*.py` | `~/workspace/fortyx/v1.3-extracted/FORTYX_NETWORK_SERVICES_v1.3_20261117/tests/` | L1-1043 (173 cases: 166 pass, 7 environment failures — OpenSSL ML-DSA) |
| `stage4-17/` | 3 `test_forte_*.py` | `~/workspace/fortyx/work-ecdsa/tree/tests/` (`test_forte_resources_prod_gate.py`, `test_forte_sdk_v026_integration.py`, `test_forte_sdk_v026_node_parity.py`) | L1-1076 + SDK-2057 + Rust-S CLI |
| `sdk-core/` | 12 language-core files | `~/workspace/fortyx/work-ecdsa/tree/tools/forte-sdk/tests/` (`test_language.py`, `test_control_flow.py`, `test_ast.py`, `test_branch_borrows.py`, `test_last_use_borrows.py`, `test_local_borrow.py`, `test_mutable_locals.py`, `test_helper_branch_result.py`, `test_bounded_repeat.py`, `test_bounded_while.py`, `test_debug_source_lines.py`, `test_live_debug_and_moves.py`) | SDK-2057 (148 tests, all pass) |

Notes:
- The A0 survey ran an 8-file subset of the SDK language tests (95 pass +
  14 subtests); P1 fixes the corpus set to the 12 language-core files
  above (a superset) and records the exact list here.
- `l1-97/test_forte_v040.py` covers policy FORTE (v0.4). It is part of the
  historical 97-file set; policy FORTE's status as a conformance *target*
  is undecided (survey G7), so its results are reported inside the suite
  total and the policy data cases live separately in `cases/policy.json`.
- SDK-1059 ships no tests of its own (survey G2); it is covered by the
  data cases (C1/C3/C5/C6) instead.
