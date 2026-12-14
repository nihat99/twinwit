unconstrained fn inv_hint(x: Field) -> Field {
    if x == 0 { 0 } else { 1 / x }
}

fn main(x: Field) -> pub Field {
    // Safety: both directions constrained
    let inv = unsafe { inv_hint(x) };
    let out = 1 - x * inv;
    assert(x * out == 0);
    out
}
