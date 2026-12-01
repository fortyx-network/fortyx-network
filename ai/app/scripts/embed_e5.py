#!/usr/bin/env python3
"""Method-B (supplementary arm) embeddings with a dedicated small
multilingual embedding model: intfloat/multilingual-e5-small
(118M params, 384-dim, MIT License), run locally via ONNX Runtime CPU.

Same output schema as the Rust `rag-embed` subcommand (Qwen3-0.6B
self-embeddings, the design §1.3 method B) so scripts/eval_method_b.py
treats both arms identically. Differences vs the Qwen arm, by the model
card's intended usage: texts get the "passage: " / "query: " prefixes,
the tokenizer adds [CLS]/[SEP], max length is the model's 512 tokens,
pooling is attention-mask mean pooling, vectors are L2-normalized.

Queries are taken verbatim from the method-A rag-eval outputs (the same
strings method A and the Qwen arm see); only the "query: " prefix is
added, as the model requires it.

No external API, no cost: model files were fetched once from
Hugging Face (free) into the local cache. Runs on CPU only.
"""
import json
import resource
import sys
import time
from pathlib import Path

sys.path.insert(0, "/tmp/pylibs")
import numpy as np
import onnxruntime as ort
from huggingface_hub import hf_hub_download
from tokenizers import Tokenizer

APP = Path(__file__).resolve().parent.parent
MAX_LEN = 512


def main():
    t0 = time.time()
    model_path = hf_hub_download("intfloat/multilingual-e5-small", "onnx/model.onnx")
    tok_path = hf_hub_download("intfloat/multilingual-e5-small", "onnx/tokenizer.json")
    tok = Tokenizer.from_file(tok_path)
    tok.enable_truncation(max_length=MAX_LEN)
    so = ort.SessionOptions()
    so.intra_op_num_threads = 2
    sess = ort.InferenceSession(model_path, so, providers=["CPUExecutionProvider"])
    in_names = [i.name for i in sess.get_inputs()]

    def embed(text):
        enc = tok.encode(text, add_special_tokens=True)
        ids = np.array([enc.ids], dtype=np.int64)
        mask = np.array([enc.attention_mask], dtype=np.int64)
        feeds = {"input_ids": ids, "attention_mask": mask}
        if "token_type_ids" in in_names:
            feeds["token_type_ids"] = np.array([enc.type_ids], dtype=np.int64)
        out = sess.run(None, feeds)[0]  # (1, seq, 384)
        m = mask.astype(np.float64)[..., None]
        v = (out.astype(np.float64) * m).sum(axis=1) / m.sum(axis=1)
        v = v[0]
        n = float(np.linalg.norm(v))
        return (v / n if n > 0 else v).tolist()

    doc = json.loads((APP / "eval" / "rag_chunks_unified.json").read_text(encoding="utf-8"))
    chunks = doc["chunks"]
    chunk_out = []
    for i, c in enumerate(chunks):
        v = embed("passage: " + c["text"])
        chunk_out.append({
            "id": c["id"], "source": c["source"], "lang": c["lang"],
            "vec": [round(float(x), 6) for x in v],
        })
        if (i + 1) % 100 == 0:
            print(f"e5: chunks {i + 1}/{len(chunks)} elapsed={time.time() - t0:.0f}s", flush=True)

    query_out = []
    for lang, fname in [("ja", "m3_rag_ja_unified_a.json"), ("en", "m3_rag_en_unified_a.json")]:
        rag = json.loads((APP / "eval" / "results" / fname).read_text(encoding="utf-8"))
        for row in rag["items"]:
            v = embed("query: " + row["query"])
            query_out.append({
                "lang": lang, "id": row["id"], "category": row["category"],
                "query": row["query"], "vec": [round(float(x), 6) for x in v],
            })

    peak_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0
    out = {
        "model": "intfloat/multilingual-e5-small (ONNX fp32, CPU)",
        "method": "attention-mask mean pooling + L2 normalize; 'query: '/'passage: ' prefixes per model card",
        "dim": 384,
        "max_tokens": MAX_LEN,
        "peak_rss_mb": round(peak_mb, 1),
        "chunks": chunk_out,
        "queries": query_out,
    }
    dest = APP / "eval" / "results" / "m3_embed_e5.json"
    dest.write_text(json.dumps(out), encoding="utf-8")
    print(f"e5 done: {len(chunk_out)} chunks, {len(query_out)} queries, "
          f"peak_rss={peak_mb:.0f} MB, elapsed={time.time() - t0:.0f}s -> {dest}")


if __name__ == "__main__":
    sys.exit(main())
