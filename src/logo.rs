//! The animated logo: a slanted band of light over block letters, with dust.

use std::time::{SystemTime, UNIX_EPOCH};

const LOGO: [&str; 5] = [
    "  ███   ██   ██ ███████  █████  ██   ██  █████  ██   ██",
    " ██ ██  ██   ██   ███   ██   ██ ███  ██ ██   ██ ███ ███",
    "███████ ██   ██   ███   ██   ██ ██ █ ██ ██   ██ ██ █ ██",
    "██   ██ ██   ██   ███   ██   ██ ██  ███ ██   ██ ██   ██",
    "██   ██  █████    ███    █████  ██   ██  █████  ██   ██",
];
pub const WIDTH: u16 = 63;
pub const HEIGHT: u16 = 7;
const DUST: [char; 8] = ['⠁', '⠂', '⠄', '⡀', '⢀', '⠠', '⠐', '⠈'];

pub struct Star {
    x: u16,
    y: u16,
    char: char,
    phase: u64,
}

pub fn make_stars(count: usize) -> Vec<Star> {
    // A small xorshift generator: the dust only needs to look scattered.
    let mut seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |d| d.as_nanos() as u64)
        | 1;
    let mut next = move |below: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % below
    };
    (0..count)
        .map(|_| Star {
            x: next(u64::from(WIDTH)) as u16,
            y: next(u64::from(HEIGHT)) as u16,
            char: DUST[next(8) as usize],
            phase: next(8),
        })
        .collect()
}

/// (x, y, character, shade) for one frame; shade 0 is darkest.
pub fn cells(step: u64, stars: &[Star]) -> Vec<(u16, u16, char, usize)> {
    let mut cells = Vec::new();
    for star in stars {
        let level = (step / 3 + star.phase) % 8;
        if level < 5 {
            cells.push((star.x, star.y, star.char, (level % 3) as usize));
        }
    }
    let sweep = step % (u64::from(WIDTH) + 30);
    for (row, line) in LOGO.iter().enumerate() {
        for (col, c) in line.chars().enumerate() {
            if c != ' ' {
                let (x, y) = (col as u16 + 4, row as u16 + 1);
                let shade = match u64::from(x + y * 2).abs_diff(sweep) {
                    0..=1 => 6,
                    2..=3 => 5,
                    4..=6 => 4,
                    _ => 3,
                };
                cells.push((x, y, c, shade));
            }
        }
    }
    cells
}
