# Dataset record — FORTYX AI Core, Milestone 1

## Corpus: TinyShakespeare

- **File**: `data/tinyshakespeare.txt` (1,115,394 bytes)
- **SHA-256**: `86c4e6aa9db7c042ec79f339dcb96d42b0075e16b8fc2e86bf0ca57e2dc565ed`
- **Source**: https://raw.githubusercontent.com/karpathy/char-rnn/master/data/tinyshakespeare/input.txt
  (the standard TinyShakespeare corpus assembled by Andrej Karpathy)
- **Content**: excerpts from the plays of William Shakespeare.
- **Rights status**: **Public domain.** Shakespeare's works (d. 1616) are
  in the public domain worldwide; the corpus is a plain-text compilation
  of those public-domain texts. No license restrictions on training use.

## Usage in this milestone

- The corpus is split into train / eval by content-hash block assignment
  (see `fai-train`): blocks are hashed, identical blocks always land on
  the same side, and the runner asserts the two sides share **zero**
  block hashes. Evaluation is measured only on the eval side.
- The BPE tokenizer is trained only on the train side.
- No other text is used as training data.

## Tokenizer-v2 corpus additions (Milestone 2, tokenizer training only)

The v2 BPE tokenizer is trained on the same TinyShakespeare train-side
subset as v1 **plus** the excerpts in `data/corpus_v2/`. These files are
used to train the *tokenizer only* in this milestone; they are not fed
to the language model. All are the project owner's own works, used
under the owner's explicit instruction (2026-11-28) permitting his own
FORTE/Rust code and Japanese documents in the tokenizer corpus.

| File | Bytes | SHA-256 | Content / source |
|---|---|---|---|
| `corpus_v2/forte_examples.txt` | 5,436 | `d9a893881f75066e9e0be55bc01d540927c2471e9fbf51ed2d614a88b6d8eef0` | Concatenation of the owner's FORTE contract examples (`~/workspace/fortyx/work/fortyx-v1.4-dev/examples/*.forte`, 11 files) |
| `corpus_v2/rust_excerpt.txt` | 25,807 | `bbda67d5ee32d57e2f9a425598d3939af420f9ec896f499dd4c811dafade3df8` | First 16,000 bytes each of the owner's FORTYX Rust sources `fortress-core/src/amm.rs` and `bft.rs` (app-current-20261120 tree) |
| `corpus_v2/ja_docs.txt` | 26,095 | `c53bd4232aed818eb7c442fea6d28d20e2d1dec3d2fdcc8c0480c14d42360878` | The owner's Japanese documents: `DEVELOPMENT_POLICY_20261128.md` in full + first 18,000 bytes of `MULTIHOST_PLAN_V2_20261128.md` (both from `~/workspace/fortyx/`) |

## Explicitly NOT used

- No GPT/LLM-generated text is used as training data (standing owner
  rule). Short strings embedded in source code as *unit-test fixtures*
  and *token-efficiency measurement samples* are test fixtures, not
  training data, and are never fed to the model or the tokenizer trainer.
- No text from the FAP work areas or chain-related trees.
