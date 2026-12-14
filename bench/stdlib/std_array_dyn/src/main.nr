fn main(a: [u32; 8], i: u32, j: u32) -> pub u32 { let mut b = a; b[i] = b[j] + 1; b[(i + j) % 8] }
