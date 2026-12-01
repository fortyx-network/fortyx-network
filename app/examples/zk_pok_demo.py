"""Local teaching demo of classical (not PQ) discrete-log proof-of-knowledge."""
from fortress.zk_pok import prove, verify
context = b'FORTRESS-local-example-not-a-transaction'
proof = prove(123456789, context=context)
print('Valid knowledge proof:', verify(proof, context=context))
print('Rejected in another context:', not verify(proof, context=b'another-context'))
