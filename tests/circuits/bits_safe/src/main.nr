unconstrained fn bits_hint(x: Field) -> [Field; 4] {
    let v = x as u8;
    [(v & 1) as Field, ((v >> 1) & 1) as Field, ((v >> 2) & 1) as Field, ((v >> 3) & 1) as Field]
}

fn main(x: Field) -> pub Field {
    // Safety: every bit is boolean and recombination is checked
    let b = unsafe { bits_hint(x) };
    for i in 0..4 {
        assert(b[i] * (b[i] - 1) == 0);
    }
    assert(b[0] + 2 * b[1] + 4 * b[2] + 8 * b[3] == x);
    b[3]
}
