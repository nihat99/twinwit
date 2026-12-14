unconstrained fn div_hint(n: u64, d: u64) -> (u64, u64) {
    (n / d, n % d)
}

fn main(n: u64, d: pub u64) -> pub u64 {
    assert(d != 0);
    // Safety: q, r are u64 (range-checked), r < d and q * d + r == n in Field
    let (q, r) = unsafe { div_hint(n, d) };
    assert(r < d);
    assert((q as Field) * (d as Field) + (r as Field) == n as Field);
    q
}
