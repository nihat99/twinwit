// Bits from a hint are recombined into x, but nothing forces each bit to be 0 or 1.
unconstrained fn bits_hint(x: Field) -> [Field; 4] {
    let v = x as u8;
    [(v & 1) as Field, ((v >> 1) & 1) as Field, ((v >> 2) & 1) as Field, ((v >> 3) & 1) as Field]
}

fn main(x: Field) -> pub Field {
    // Safety: recombination checked
    let b = unsafe { bits_hint(x) };
    assert(b[0] + 2 * b[1] + 4 * b[2] + 8 * b[3] == x);
    b[3]
}
