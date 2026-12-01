import json, sys
old = json.load(open(sys.argv[1])); off = json.load(open(sys.argv[2])); on = json.load(open(sys.argv[3]))
assert off["genesis"] == old["genesis"], "flag-off genesis does not reproduce the resident genesis"
assert on["genesis"]["chain_id"] == old["genesis"]["chain_id"] == "fortress-local-devnet-10"
assert set(on["genesis"]) ^ set(old["genesis"]) == {"evm_mode"}
for k in old["genesis"]:
    if k not in ("hash", "state_root", "shard_roots"):
        assert on["genesis"][k] == old["genesis"][k], k
assert all(on["state"][k] == off["state"][k] for k in off["state"]), "allocation differs"
assert set(on["state"]) - set(off["state"]) == {"evm_mode", "evm_codes", "evm_code_hash", "evm_storage"}
on["origin"] = old["origin"]
json.dump(on, open(sys.argv[4], "w"))
print("old genesis reproduced:", off["genesis"]["hash"])
print("NEW genesis:", on["genesis"]["hash"], "evm_mode", on["genesis"]["evm_mode"])
