; Path-A unit-quadratic identity, s = 1.
; q = 33_553_537, r,c in [0,q): (r+c)^2 == r^2 + 2cr + c^2 (mod q).
(set-logic QF_NIA)
(declare-const r Int)
(declare-const c Int)
(define-fun q () Int 33553537)
(define-fun s () Int 1)
(assert (and (>= r 0) (< r q) (>= c 0) (< c q)))
(assert
  (not
    (= (mod (* (+ r (* c s)) (+ r (* c s))) q)
       (mod (+ (* r r) (* 2 c r s) (* c c)) q))))
(check-sat)
