#!/usr/bin/env python3
"""Write a BF16 GGUF from the merged HF safetensors, without torch.

Fallback route for milestone 2 item 8: llama.cpp's convert_hf_to_gguf.py
needs torch, which could not be installed in this sandbox (the PyTorch
index is unreachable and the PyPI wheel download fails). This script
uses only gguf-py + numpy:

- ALL metadata (architecture hyper-parameters, tokenizer tokens/merges/
  types, chat template) is copied verbatim from the original Qwen3-0.6B
  Q4_K_M GGUF, so nothing about the tokenizer or architecture is
  re-derived by hand. Dropped fields: general.file_type (rewritten for
  BF16) and the quantize.imatrix.* provenance of the original file.
- Tensor data comes from the merged safetensors produced by the Rust
  `merge` subcommand (LoRA merged into the base weights). 2D weights are
  written as BF16 (their exact stored precision), 1D norm weights as
  F32 (llama.cpp conversion practice).
- HF -> GGUF tensor name mapping for Qwen3 (tied embeddings: no
  separate output weight).

The resulting BF16 GGUF is then quantized to Q4_K_M with the real
llama-quantize binary.
"""
import argparse
import json
import struct
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "work-gguf" / "gguf-venv" / "lib" / "python3.12" / "site-packages"))
import gguf  # noqa: E402


def load_safetensors(path):
    """Minimal safetensors reader (numpy only). Returns {name: (shape, dtype_str, np_array)}."""
    raw = Path(path).read_bytes()
    (hlen,) = struct.unpack("<Q", raw[:8])
    header = json.loads(raw[8 : 8 + hlen])
    base = 8 + hlen
    out = {}
    for name, meta in header.items():
        if name == "__metadata__":
            continue
        dt = meta["dtype"]
        shape = meta["shape"]
        s, e = meta["data_offsets"]
        buf = raw[base + s : base + e]
        if dt == "BF16":
            arr = np.frombuffer(buf, dtype=np.uint16).reshape(shape)
        elif dt == "F32":
            arr = np.frombuffer(buf, dtype=np.float32).reshape(shape)
        elif dt == "F16":
            arr = np.frombuffer(buf, dtype=np.float16).reshape(shape)
        else:
            raise ValueError(f"unsupported dtype {dt} for {name}")
        out[name] = (shape, dt, arr)
    return out


def gguf_name(hf: str) -> str:
    if hf == "model.embed_tokens.weight":
        return "token_embd.weight"
    if hf == "model.norm.weight":
        return "output_norm.weight"
    # model.layers.{i}.X
    parts = hf.split(".")
    i = parts[2]
    rest = ".".join(parts[3:])
    m = {
        "input_layernorm.weight": "attn_norm.weight",
        "post_attention_layernorm.weight": "ffn_norm.weight",
        "self_attn.q_proj.weight": "attn_q.weight",
        "self_attn.k_proj.weight": "attn_k.weight",
        "self_attn.v_proj.weight": "attn_v.weight",
        "self_attn.o_proj.weight": "attn_output.weight",
        "self_attn.q_norm.weight": "attn_q_norm.weight",
        "self_attn.k_norm.weight": "attn_k_norm.weight",
        "mlp.gate_proj.weight": "ffn_gate.weight",
        "mlp.up_proj.weight": "ffn_up.weight",
        "mlp.down_proj.weight": "ffn_down.weight",
    }
    if rest not in m:
        raise ValueError(f"unmapped tensor {hf}")
    return f"blk.{i}.{m[rest]}"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--merged", required=True)
    ap.add_argument("--template", default="models/qwen3-0.6b-q4_k_m.gguf")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    reader = gguf.GGUFReader(args.template)
    tensors = load_safetensors(args.merged)
    print(f"merged tensors: {len(tensors)}")

    writer = gguf.GGUFWriter(args.out, "qwen3", use_temp_file=False)
    skip = {"general.file_type"}
    copied = 0
    for name, field in reader.fields.items():
        if name in skip or name.startswith("quantize.imatrix") or name.startswith("GGUF."):
            continue
        types = field.types
        val = field.contents()
        if types[0] == gguf.GGUFValueType.ARRAY:
            writer.add_key_value(name, val, types[0], types[1])
        else:
            writer.add_key_value(name, val, types[0])
        copied += 1
    # BF16 file type enum value in gguf-py:
    writer.add_file_type(int(gguf.GGMLQuantizationType.BF16))
    print(f"metadata fields copied: {copied}")

    n = 0
    for hf_name, (shape, dt, arr) in tensors.items():
        gname = gguf_name(hf_name)
        if len(shape) == 1:
            # Norm weights -> F32.
            if dt == "BF16":
                f32 = (arr.astype(np.uint32) << 16).view(np.float32)
            else:
                f32 = arr.astype(np.float32)
            writer.add_tensor(gname, np.ascontiguousarray(f32))
        else:
            # 2D weights -> BF16 (round-to-nearest-even), whether the
            # merged file stored them as BF16 or F32.
            if dt == "BF16":
                u16 = arr
            elif dt == "F32":
                bits = arr.view(np.uint32)
                u16 = ((bits + 0x7FFF + ((bits >> 16) & 1)) >> 16).astype(np.uint16)
            else:
                raise ValueError(f"2D tensor {hf_name} has unsupported dtype {dt}")
            writer.add_tensor(
                gname,
                np.ascontiguousarray(u16),
                raw_shape=tuple(shape),
                raw_dtype=gguf.GGMLQuantizationType.BF16,
            )
        n += 1
    writer.write_header_to_file()
    writer.write_kv_data_to_file()
    writer.write_tensors_to_file()
    writer.close()
    print(f"wrote {args.out}: {n} tensors, {Path(args.out).stat().st_size / 1e6:.1f} MB")


if __name__ == "__main__":
    main()
