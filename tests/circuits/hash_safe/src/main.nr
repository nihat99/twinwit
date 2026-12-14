// Deterministic: output is a hash of the inputs.
fn main(a: Field, b: Field) -> pub Field {
    std::hash::pedersen_hash([a, b])
}
