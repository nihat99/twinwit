fn main(msg: [u8; 8]) -> pub [u8; 32] {
    std::hash::blake3(msg)
}
