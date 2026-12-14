// Dynamic array access with a range-checked index.
fn main(arr: [Field; 4], i: u32) -> pub Field {
    let mut a = arr;
    a[i] = a[i] + 1;
    a[3 - (i % 4)]
}
