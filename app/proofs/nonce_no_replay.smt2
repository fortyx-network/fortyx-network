; A transaction with a fixed nonce cannot be accepted twice consecutively
; when the protocol requires next_nonce = old_nonce + 1.
(set-logic QF_BV)
(declare-fun old () (_ BitVec 64))
(declare-fun nonce () (_ BitVec 64))
(assert (bvult old #xffffffffffffffff))
(assert (= nonce (bvadd old #x0000000000000001)))
(assert (= nonce (bvadd nonce #x0000000000000001)))
(check-sat)
