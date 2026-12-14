// Division hint checked only with q*d + r == n: q and r are not range-checked
// and r < d is missing, so a malicious prover can pick another (q, r).
unconstrained fn div_hint(n: Field, d: Field) -> (Field, Field) {
    let nn = n as u64;
    let dd = d as u64;
    ((nn / dd) as Field, (nn % dd) as Field)
}

fn main(n: Field, d: pub Field) -> pub Field {
    // Safety: q * d + r == n is asserted below
    let (q, r) = unsafe { div_hint(n, d) };
    assert(q * d + r == n);
    q
}
