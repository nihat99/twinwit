struct Point { x: Field, y: Field }

fn main(pts: [Point; 3], i: u32, j: u32) -> pub Point {
    let mut p = pts;
    p[i].x = p[i].x + p[j].y;
    p[(i + 1) % 3]
}
