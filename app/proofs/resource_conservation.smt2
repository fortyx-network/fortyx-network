; FORTRESS FORTE resource take/put arithmetic kernel, 64-bit storage.
; This proves a single valid transfer preserves the 65-bit total, not the VM.
(set-logic QF_BV)
(declare-fun free () (_ BitVec 64))
(declare-fun escrow () (_ BitVec 64))
(declare-fun amount () (_ BitVec 64))
(assert (bvule amount free))
(assert (bvule escrow (bvsub #xffffffffffffffff amount)))
(define-fun next-free () (_ BitVec 64) (bvsub free amount))
(define-fun next-escrow () (_ BitVec 64) (bvadd escrow amount))
(assert (not (= (bvadd ((_ zero_extend 1) next-free) ((_ zero_extend 1) next-escrow))
                (bvadd ((_ zero_extend 1) free) ((_ zero_extend 1) escrow)))))
(check-sat)
