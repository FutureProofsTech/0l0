; Path-A unit-quadratic identity, s = q-1 == -1 (mod q).
(set-logic QF_NIA)
(declare-const r Int)
(declare-const c Int)
(define-fun q () Int 33553537)
(define-fun s () Int 33553536)
(assert (and (>= r 0) (< r q) (>= c 0) (< c q)))
(assert
  (not
    (= (mod (* (+ r (* c s)) (+ r (* c s))) q)
       (mod (+ (* r r) (* 2 c r s) (* c c)) q))))
(check-sat)
