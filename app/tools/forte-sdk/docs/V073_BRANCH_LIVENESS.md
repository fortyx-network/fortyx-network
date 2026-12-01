# v0.7.3 Branch Liveness

Compiler linear-resource join analysis now excludes branches guaranteed to return. Both continuing branches must agree on live resources. Every return still rejects unconsumed resources. This is a targeted fix, not full lifetime analysis.
