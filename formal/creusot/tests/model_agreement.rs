//! Cross-check the Creusot model against the production v9 core.

use sq_pq_creusot::{add_mod, mul_mod, sub_mod, unit, unit_relation, unit_square, Q};
use sq_pq_core::v9::ring as core;

#[test]
fn scalar_model_matches_core() {
    let mut state: u64 = 0x1234_5678_9ABC_DEF0;
    for _ in 0..10_000 {
        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let a = u32::try_from(state % u64::from(Q)).expect("a");
        state = state.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
        let b = u32::try_from(state % u64::from(Q)).expect("b");
        assert_eq!(add_mod(a, b), core::add_mod(a, b));
        assert_eq!(sub_mod(a, b), core::sub_mod(a, b));
        assert_eq!(mul_mod(a, b), core::mul_mod(a, b));
    }
    for b in 0..=1 {
        let model = unit(b);
        let production = if b == 1 { 1 } else { core::Q - 1 };
        assert_eq!(model, production);
        assert_eq!(unit_relation(b), production);
        assert_eq!(unit_square(b), core::mul_mod(production, production));
        assert_eq!(unit_square(b), 1);
    }
}
