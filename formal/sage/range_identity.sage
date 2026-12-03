# Sage certification script for the Path-A range identities.
# Run: sage formal/sage/range_identity.sage
q = 33_553_537
F = Integers(q)
S.<r, c> = PolynomialRing(F)
for s in [F(1), F(q - 1)]:
    lhs = (r + c * s) ^ 2
    rhs = r ^ 2 + 2 * c * r * s + c ^ 2
    assert lhs == rhs, "quadratic identity"
    assert s ^ 2 == 1, "unit square"

# Amount relation, coefficient-wise over the integers.
Z.<b0,b1,b2,b3,b4,b5,b6,b7,b8,b9,b10,b11,b12,b13,b14,b15,b16,b17,b18,b19> = PolynomialRing(ZZ)
bits = [b0,b1,b2,b3,b4,b5,b6,b7,b8,b9,b10,b11,b12,b13,b14,b15,b16,b17,b18,b19]
lhs = sum((2 ^ k) * (2 * bits[k] - 1) for k in range(20)) + (2 ^ 20 - 1)
rhs = 2 * sum((2 ^ k) * bits[k] for k in range(20))
assert lhs == rhs, "amount relation"

# Random modular trials.
set_random_seed(0xA0A1)
for _ in range(20000):
    r0 = ZZ.random_element(q)
    c0 = ZZ.random_element(q)
    for s0 in [1, q - 1]:
        z = (r0 + c0 * s0) % q
        assert (z * z) % q == (r0 * r0 + 2 * c0 * r0 * s0 + c0 * c0) % q

print("sage path-a checks: OK")
