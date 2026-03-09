use tray_icon::Icon;

use crate::app::AppState;

const ICON_SIZE: u32 = 32;

// Material Design colors
const GREEN: [u8; 4] = [0x4C, 0xAF, 0x50, 0xFF]; // Protected
const YELLOW: [u8; 4] = [0xFF, 0xC1, 0x07, 0xFF]; // Scanning
const RED: [u8; 4] = [0xF4, 0x43, 0x36, 0xFF]; // Threat
const GRAY: [u8; 4] = [0x9E, 0x9E, 0x9E, 0xFF]; // Paused

pub struct IconSet {
    green: Vec<u8>,
    yellow: Vec<u8>,
    red: Vec<u8>,
    gray: Vec<u8>,
}

impl IconSet {
    pub fn new() -> Self {
        Self {
            green: make_circle_icon(GREEN),
            yellow: make_circle_icon(YELLOW),
            red: make_circle_icon(RED),
            gray: make_circle_icon(GRAY),
        }
    }

    pub fn icon_for_state(&self, state: &AppState) -> Icon {
        let rgba = match state {
            AppState::Protected => &self.green,
            AppState::Scanning => &self.yellow,
            AppState::ThreatFound => &self.red,
            AppState::Paused => &self.gray,
        };
        Icon::from_rgba(rgba.clone(), ICON_SIZE, ICON_SIZE)
            .expect("valid icon data")
    }
}

/// Generate a 32x32 RGBA image of a filled circle with the given color.
fn make_circle_icon(color: [u8; 4]) -> Vec<u8> {
    let size = ICON_SIZE as i32;
    let center = size / 2;
    let radius = center - 2; // 2px margin
    let r_sq = radius * radius;

    let mut pixels = vec![0u8; (ICON_SIZE * ICON_SIZE * 4) as usize];

    for y in 0..size {
        for x in 0..size {
            let dx = x - center;
            let dy = y - center;
            let dist_sq = dx * dx + dy * dy;

            let offset = ((y * size + x) * 4) as usize;

            if dist_sq <= r_sq {
                // Inside circle — full color
                pixels[offset] = color[0];
                pixels[offset + 1] = color[1];
                pixels[offset + 2] = color[2];
                pixels[offset + 3] = color[3];
            } else if dist_sq <= (radius + 1) * (radius + 1) {
                // Anti-alias edge — partial alpha
                pixels[offset] = color[0];
                pixels[offset + 1] = color[1];
                pixels[offset + 2] = color[2];
                pixels[offset + 3] = 128;
            }
            // else: transparent (already zeroed)
        }
    }

    pixels
}
