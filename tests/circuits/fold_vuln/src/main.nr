// The weak check sits in a separately compiled (folded) ACIR function.
unconstrained fn half_hint(x: Field) -> Field {
    x / 2
}

#[fold]
fn halve(x: Field) -> Field {
    // Safety: (missing) nothing ties the hint to x
    let h = unsafe { half_hint(x) };
    assert(h != x + 1);
    h
}

fn main(x: Field) -> pub Field {
    halve(x)
}
