// A comparison result from a hint, only checked to be boolean.
unconstrained fn lt_hint(a: u32, b: u32) -> bool {
    a < b
}

fn main(a: u32, b: u32) -> pub bool {
    // Safety: the result is a bool (that is all)
    let r = unsafe { lt_hint(a, b) };
    r
}
