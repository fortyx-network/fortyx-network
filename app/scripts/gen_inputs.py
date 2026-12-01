import json, sys
c = json.load(open(sys.argv[1])); g = c["genesis"]
base = {"initial_address": c["origin"]["initial_address"], "validators": g["validator_set"],
        "supply": c["origin"]["supply"], "native_symbol": g["native_symbol"], "tx_format": g["tx_format"]}
json.dump(base, open(sys.argv[2], "w"))
base["evm_mode"] = "evm-cancun-v1"
json.dump(base, open(sys.argv[3], "w"))
