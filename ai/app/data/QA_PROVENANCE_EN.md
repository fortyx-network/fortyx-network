# QA dataset provenance — English (milestone 2 addendum)

All QA pairs were produced by `scripts/make_qa_datasets_en.py` using ONLY
deterministic extraction from document structure (markdown tables,
bold-lead bullets, section headings, bold numeric spans) with fixed
English question templates. Every answer is a verbatim span of the
source document. No LLM-generated text is used anywhere.

## Sources

- train: `/home/hatch/workspace/fortyx/app-current-20261120/docs/ARCHITECTURE.md` sha256 8db2ba1c8e210aab882b1f03c9a938405615c9f8fc73756e989217c291d4cd85
- train: `/home/hatch/workspace/fortyx/app-current-20261120/docs/FORTYX_REBRAND_AND_FYX_GENESIS.md` sha256 47e154066841537430f8b0e01527b7edf353c18a274d5c89e9da84e909f974fc
- train: `/home/hatch/workspace/fortyx/app-current-20261120/docs/FYX_SERVICES_V130.md` sha256 385a7b286862105489a60d1cba5b9466b8124de5d2d4b81b5c0429751c4c6987
- train: `/home/hatch/workspace/fortyx/app-current-20261120/docs/AMM_SWAP_20261118.md` sha256 bb7d19411bb36fd2308b1e2b9cce5b73766241e39eb5b2e088fdeab2f3ca8289
- train: `/home/hatch/workspace/fortyx/app-current-20261120/docs/TX_SLIM_DESIGN_20261118.md` sha256 111355ed7248b0bf90821ae242c98755771e5661ae543efe58972a1256e6413a
- train: `/home/hatch/workspace/fortyx/app-current-20261120/docs/STARK_POOL_V2_20261118.md` sha256 20c9fe91b399dcfc3fd1617373cb228d4270bbef71ac0e7d82a537159e252c9b
- train: `/home/hatch/workspace/fortyx/app-current-20261120/docs/FORTE_LANGUAGE.md` sha256 5b79b94bd19c8a0476e1438c7512917c56dde01fd2f2d26f41da3591d01c29b6
- train: `/home/hatch/workspace/fortyx-ai/CONTINUAL_LEARNING_DESIGN.md` sha256 8adc6a8b27c81b58ed555142055aceaf86826cdd043517606798a0a29ad271e9
- eval (held out): `/home/hatch/workspace/fortyx/app-current-20261120/docs/DANDELION_20261117.md` sha256 63c2f3dfebd580fae54e38e1c6b0e4e444eb048f949f032cf5b14528373f5389
- eval (held out): `/home/hatch/workspace/fortyx/app-current-20261120/docs/P2P_BASE_20261117.md` sha256 949d7038367e0c4d3f277115bd1615779071302f182aba32058f47b6d9fc7411

## Pair counts by (source, pattern)

- AMM_SWAP_20261118.md / bold-def: 5
- AMM_SWAP_20261118.md / cloze: 1
- AMM_SWAP_20261118.md / heading: 12
- AMM_SWAP_20261118.md / table: 6
- ARCHITECTURE.md / bold-def: 2
- ARCHITECTURE.md / heading: 6
- CONTINUAL_LEARNING_DESIGN.md / bold-def: 4
- CONTINUAL_LEARNING_DESIGN.md / heading: 6
- CONTINUAL_LEARNING_DESIGN.md / table: 16
- DANDELION_20261117.md / bold-def: 6
- DANDELION_20261117.md / cloze: 2
- DANDELION_20261117.md / heading: 9
- DANDELION_20261117.md / table: 6
- FORTE_LANGUAGE.md / heading: 3
- FORTYX_REBRAND_AND_FYX_GENESIS.md / cloze: 1
- FYX_SERVICES_V130.md / heading: 1
- P2P_BASE_20261117.md / bold-def: 20
- P2P_BASE_20261117.md / cloze: 10
- P2P_BASE_20261117.md / heading: 11
- P2P_BASE_20261117.md / table: 8
- STARK_POOL_V2_20261118.md / bold-def: 5
- STARK_POOL_V2_20261118.md / cloze: 3
- STARK_POOL_V2_20261118.md / heading: 13
- STARK_POOL_V2_20261118.md / table: 40
- TX_SLIM_DESIGN_20261118.md / bold-def: 27
- TX_SLIM_DESIGN_20261118.md / cloze: 20
- TX_SLIM_DESIGN_20261118.md / heading: 25
- TX_SLIM_DESIGN_20261118.md / table: 174

train pairs: 370, eval pairs: 72
Overlap: EN train/eval line-hash and 50-char shingle overlap = 0
(verified in-script); EN train also checked against the Japanese
eval text and EN eval against both train texts (collisions dropped).
Mixed training file data/qa_train_mix.txt = JA train pairs + EN train
pairs, shuffled with a fixed seed.
