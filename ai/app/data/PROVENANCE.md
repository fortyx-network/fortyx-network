# Dataset provenance (LoRA smoke test, milestone 1)

All text is excerpted from the project owner's own FORTYX documents under `~/workspace/fortyx/`. No external data and no LLM-generated text is used. Train and eval come from different documents and were verified disjoint by SHA-256 line hashes and 50-char shingle hashes (0 overlaps).

## Train sources
- `DEVELOPMENT_POLICY_20261128.md` lines 1-60 (file sha256: ae0e33d8c62ab8ec470a6a889d129bf03db8048eae727652c0471367afddfbfb)
- `CHAIN_LINEAGE.md` lines 1-60 (file sha256: 2c955f2f674dbdfb2580e3756ae82614a92ef5ceb270f89c5f208ee54935d539)
## Eval sources (held out, never trained on)
- `PERFORMANCE_STATUS_20261128.md` lines 1-60 (file sha256: efb0c0236886eb5a88a86bd8ef93093dae54cea4ceae27e19a2674f72216cc88)
- `MULTIHOST_READINESS_20261128.md` lines 1-60 (file sha256: cc6ce5ccbc76d310fe10a854b7a9e946f318989b9b94fb0d96a45e72b2e4ba9d)
## Output files
- `train.txt` sha256: 53e6788555cf981f32571701627fca2acbbf95bc4f66dee741bb92205d0e0dac
- `eval.txt` sha256: d1fc0078850a1fa70a89e857efc52be482a76e5e40b70333b7d9aa71c945f62c
- line-hash overlap: 0 (79 train / 46 eval hashed lines)
- 50-char shingle overlap: 0 (4806 train / 4751 eval shingles)
