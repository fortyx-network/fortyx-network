#!/usr/bin/env python3
"""Dump the program JSON for every source case, preferring the chain-lineage
compiler (SDK-2057), then L1-1076, then L1-1043. Used to feed Rust verifiers."""
import json, os, sys, importlib

BASE = os.path.expanduser("~/workspace/fortyx")
jobs = json.load(open(sys.argv[1]))
out = {}
mods = []
sys.path.insert(0, os.path.join(BASE, "work-ecdsa/tree/tools/forte-sdk/src"))
mods.append(importlib.import_module("forte_lang.contract"))
for m in list(sys.modules):
    if m.split(".")[0] == "fortress":
        del sys.modules[m]
sys.path.insert(0, os.path.join(BASE, "work-ecdsa/tree"))
mods.append(importlib.import_module("fortress.forte_contract"))
for job in jobs:
    if "source" not in job or not job["source"]:
        continue
    for mod in mods:
        try:
            out[job["id"]] = mod.compile_contract(job["source"])
            break
        except Exception:
            continue
json.dump(out, open(sys.argv[2], "w"))
print("programs:", len(out))
