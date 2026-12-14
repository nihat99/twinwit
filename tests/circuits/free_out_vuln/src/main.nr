// The returned value comes from a hint and is never constrained.
unconstrained fn secret_hint(x: Field) -> Field {
    x * 2
}

fn main(x: Field) -> pub Field {
    // Safety: (missing)
    let y = unsafe { secret_hint(x) };
    y
}
