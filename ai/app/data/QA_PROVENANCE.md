# QA dataset provenance (milestone 2)

All QA pairs were produced by `scripts/make_qa_datasets.py` using ONLY
deterministic extraction from document structure (markdown tables,
bold-lead bullets, section headings, bold numeric spans) with fixed
question templates. Every answer is a verbatim span of the source
document. No LLM-generated text is used anywhere.

## Sources

- train: `/home/hatch/workspace/fortyx/DEVELOPMENT_POLICY_20261128.md` sha256 3a5daf0381fcdf8157d86e1b2ef5a7b6784dc38ce807656b42976115d90c11ff
- train: `/home/hatch/workspace/fortyx/CHAIN_LINEAGE.md` sha256 2c955f2f674dbdfb2580e3756ae82614a92ef5ceb270f89c5f208ee54935d539
- train: `/home/hatch/workspace/fortyx/MULTIHOST_PLAN_V2_20261128.md` sha256 58834c2ed300affdfa0481bee5e7f72a28defc14ed4cad5ed36e8026b414f9e2
- train: `/home/hatch/workspace/fortyx/app-v182-src/docs/FORTE_LANGUAGE.md` sha256 5b79b94bd19c8a0476e1438c7512917c56dde01fd2f2d26f41da3591d01c29b6
- train: `/home/hatch/workspace/fortyx-ai/FORTYX_AI_FEASIBILITY_20261128.md` sha256 77a41a13f0986a5e5c974c60f4eee6cb961758ef600004d0765beb88af3e5c50
- eval (held out): `/home/hatch/workspace/fortyx/PERFORMANCE_STATUS_20261128.md` sha256 efb0c0236886eb5a88a86bd8ef93093dae54cea4ceae27e19a2674f72216cc88
- eval (held out): `/home/hatch/workspace/fortyx/MULTIHOST_READINESS_20261128.md` sha256 cc6ce5ccbc76d310fe10a854b7a9e946f318989b9b94fb0d96a45e72b2e4ba9d

## Pair counts by (source, pattern)

- CHAIN_LINEAGE.md / bold-def: 7
- CHAIN_LINEAGE.md / cloze: 3
- CHAIN_LINEAGE.md / heading: 3
- CHAIN_LINEAGE.md / table: 15
- DEVELOPMENT_POLICY_20261128.md / bold-def: 12
- DEVELOPMENT_POLICY_20261128.md / cloze: 6
- DEVELOPMENT_POLICY_20261128.md / heading: 1
- FORTE_LANGUAGE.md / heading: 2
- FORTYX_AI_FEASIBILITY_20261128.md / bold-def: 9
- FORTYX_AI_FEASIBILITY_20261128.md / cloze: 25
- FORTYX_AI_FEASIBILITY_20261128.md / heading: 9
- FORTYX_AI_FEASIBILITY_20261128.md / table: 137
- MULTIHOST_PLAN_V2_20261128.md / bold-def: 12
- MULTIHOST_PLAN_V2_20261128.md / cloze: 11
- MULTIHOST_PLAN_V2_20261128.md / heading: 8
- MULTIHOST_PLAN_V2_20261128.md / table: 101
- MULTIHOST_READINESS_20261128.md / bold-def: 2
- MULTIHOST_READINESS_20261128.md / cloze: 12
- MULTIHOST_READINESS_20261128.md / heading: 6
- MULTIHOST_READINESS_20261128.md / table: 94
- PERFORMANCE_STATUS_20261128.md / bold-def: 6
- PERFORMANCE_STATUS_20261128.md / cloze: 10
- PERFORMANCE_STATUS_20261128.md / heading: 15
- PERFORMANCE_STATUS_20261128.md / table: 44

Totals: train 361 pairs / eval 189 pairs.
Train/eval overlap check: normalized-line hashes 0, 50-char shingle hashes 0.
qa_train.txt sha256 e860b25de8d6e574d479b2e0733230c8eaf13fad386f09f9fcdbf112c3a7f736
qa_eval.txt sha256 fef344bc2d5a2cae12399fbd536c6a4dcf0fa94e8ba41ed82a2ba504588c82be
