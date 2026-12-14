unconstrained fn half_hint(x: Field) -> Field {
    x / 2
}

#[fold]
fn halve(x: Field) -> Field {
    // Safety: 2 * h == x pins h down in a prime field
    let h = unsafe { half_hint(x) };
    assert(2 * h == x);
    h
}

fn main(x: Field) -> pub Field {
    halve(x)
}
