; Consuming a live linear ticket makes it non-live. A second consume cannot
; satisfy the live precondition without an explicit reissue transition.
(set-logic QF_UF)
(declare-fun live-before () Bool)
(declare-fun live-after () Bool)
(assert live-before)
(assert (= live-after false))
(assert live-after)
(check-sat)
