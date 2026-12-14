// is_zero via an inverse hint, but only one direction is constrained:
// x * inv == 1 - out is asserted, x * out == 0 is missing.
unconstrained fn inv_hint(x: Field) -> Field {
    if x == 0 { 0 } else { 1 / x }
}

fn main(x: Field) -> pub Field {
    // Safety: one-sided check
    let inv = unsafe { inv_hint(x) };
    let out = 1 - x * inv;
    out
}
