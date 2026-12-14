// Square root hint: y * y == x has two roots (y and -y); the output is not unique.
unconstrained fn sqrt_hint(x: u32) -> Field {
    let mut r: u32 = 0;
    for i in 0..65536 {
        let c = i as u32;
        if c * c <= x { r = c; }
    }
    r as Field
}

fn main(x: u32) -> pub Field {
    // Safety: y * y == x
    let y = unsafe { sqrt_hint(x) };
    assert(y * y == x as Field);
    y
}
