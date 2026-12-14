unconstrained fn sqrt_hint(x: u32) -> u32 {
    let mut r: u32 = 0;
    for i in 0..65536 {
        let c = i as u32;
        if c * c <= x { r = c; }
    }
    r
}

fn main(x: u32) -> pub Field {
    // Safety: y is a u16 so -y is out of range; y * y == x picks one root
    let y = unsafe { sqrt_hint(x) };
    assert(y < 65536);
    let yf = y as Field;
    assert(yf * yf == x as Field);
    yf
}
