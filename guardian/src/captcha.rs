//! Verification challenges.
//!
//! Design (per the approved survey recommendation "C + A"):
//! - A composite risk score is computed for every verification attempt
//!   (account age, missing avatar, recent failed attempts, join recency,
//!   suspicious username keywords).
//! - Low risk  -> a simple randomised arithmetic challenge.
//! - High risk -> an image CAPTCHA generated locally in Rust (distorted
//!   characters, noise lines and dots on the FORTYX dark theme).
//! Answers are stored only as SHA-256 hashes in SQLite.

use ab_glyph::{FontVec, PxScale};
use image::{DynamicImage, ImageBuffer, ImageFormat, Rgb, Rgba, RgbaImage};
use imageproc::drawing::{draw_line_segment_mut, draw_text_mut};
use imageproc::geometric_transformations::{rotate_about_center, Interpolation};
use rand::Rng;
use serenity::model::user::User;
use sha2::{Digest, Sha256};

use crate::config::Config;

const FONT_BYTES: &[u8] = include_bytes!("../assets/DejaVuSans-Bold.ttf");
const CAPTCHA_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

pub fn hash_answer(answer: &str) -> String {
    let normalized = answer.trim().to_uppercase();
    let mut hasher = Sha256::new();
    hasher.update(normalized.as_bytes());
    format!("{:x}", hasher.finalize())
}

pub struct RiskAssessment {
    pub score: i64,
    pub reasons: Vec<String>,
    pub high_risk: bool,
}

/// Composite risk score for a verification attempt.
pub fn assess_risk(
    user: &User,
    joined_at_unix: Option<i64>,
    failed_attempts_24h: i64,
    now_unix: i64,
    config: &Config,
) -> RiskAssessment {
    let mut score: i64 = 0;
    let mut reasons = Vec::new();

    let account_age_days = (now_unix - user.id.created_at().unix_timestamp()) / 86_400;
    if account_age_days < 1 {
        score += 40;
        reasons.push("account_age<1d".to_string());
    } else if account_age_days < 7 {
        score += 25;
        reasons.push("account_age<7d".to_string());
    } else if account_age_days < 30 {
        score += 10;
        reasons.push("account_age<30d".to_string());
    }

    if user.avatar.is_none() {
        score += 20;
        reasons.push("no_avatar".to_string());
    }

    if failed_attempts_24h >= 3 {
        score += 25;
        reasons.push("failed_attempts>=3".to_string());
    } else if failed_attempts_24h >= 1 {
        score += 10;
        reasons.push("failed_attempts>=1".to_string());
    }

    if let Some(joined) = joined_at_unix {
        if now_unix - joined < 600 {
            score += 10;
            reasons.push("joined<10min".to_string());
        }
    }

    let name_l = user.name.to_lowercase();
    if name_l.contains("admin") || name_l.contains("official") || name_l.contains("support") {
        score += 10;
        reasons.push("suspicious_username".to_string());
    }

    RiskAssessment {
        score,
        reasons,
        high_risk: score >= config.captcha_risk_threshold,
    }
}

/// A simple randomised arithmetic challenge. Returns (question, answer).
pub fn simple_challenge() -> (String, String) {
    let mut rng = rand::thread_rng();
    let (a, b) = (rng.gen_range(2..=19), rng.gen_range(2..=19));
    match rng.gen_range(0..3) {
        0 => (format!("{a} + {b} = ?"), (a + b).to_string()),
        1 => {
            let (hi, lo) = if a >= b { (a, b) } else { (b, a) };
            (format!("{hi} - {lo} = ?"), (hi - lo).to_string())
        }
        _ => {
            let (a, b) = (rng.gen_range(2..=9), rng.gen_range(2..=9));
            (format!("{a} x {b} = ?"), (a * b).to_string())
        }
    }
}

/// Generates a CAPTCHA code and renders it to a PNG byte vector.
pub fn image_captcha() -> (String, Vec<u8>) {
    let mut rng = rand::thread_rng();
    let code: String = (0..5)
        .map(|_| CAPTCHA_ALPHABET[rng.gen_range(0..CAPTCHA_ALPHABET.len())] as char)
        .collect();
    let png = render_captcha(&code, &mut rng);
    (code, png)
}

fn render_captcha(code: &str, rng: &mut impl Rng) -> Vec<u8> {
    // FORTYX dark background.
    let mut canvas: ImageBuffer<Rgb<u8>, Vec<u8>> =
        ImageBuffer::from_pixel(260, 90, Rgb([11, 14, 19]));

    // Noise dots.
    for _ in 0..260 {
        let x = rng.gen_range(0..260);
        let y = rng.gen_range(0..90);
        let shade = rng.gen_range(40..110);
        canvas.put_pixel(x, y, Rgb([shade, shade, shade + 10]));
    }
    // Interference lines (silver).
    for _ in 0..4 {
        let start = (rng.gen_range(0..260) as f32, rng.gen_range(0..90) as f32);
        let end = (rng.gen_range(0..260) as f32, rng.gen_range(0..90) as f32);
        draw_line_segment_mut(&mut canvas, start, end, Rgb([110, 118, 135]));
    }

    // Characters: drawn individually, randomly rotated, then overlaid.
    let font = FontVec::try_from_vec(FONT_BYTES.to_vec()).expect("bundled font must parse");
    let mut rgba: RgbaImage = ImageBuffer::from_pixel(260, 90, Rgba([0, 0, 0, 0]));
    for (i, ch) in code.chars().enumerate() {
        let mut glyph_img: RgbaImage = ImageBuffer::from_pixel(56, 72, Rgba([0, 0, 0, 0]));
        let blue = rng.gen_range(140..=200);
        let color = Rgba([92, 201, 255, 255]);
        let _ = blue;
        let scale = PxScale::from(rng.gen_range(38.0..46.0));
        draw_text_mut(&mut glyph_img, color, 6, 8, scale, &font, &ch.to_string());
        let angle = rng.gen_range(-0.45f32..0.45f32);
        let rotated = rotate_about_center(
            &glyph_img,
            angle,
            Interpolation::Bilinear,
            Rgba([0, 0, 0, 0]),
        );
        let x = 14 + i as i64 * 48;
        let y = rng.gen_range(6..16) as i64;
        image::imageops::overlay(&mut rgba, &rotated, x, y);
    }

    // Composite glyphs over the dark canvas.
    for (x, y, px) in rgba.enumerate_pixels() {
        if px[3] > 0 {
            canvas.put_pixel(x, y, Rgb([px[0], px[1], px[2]]));
        }
    }
    // A couple of neon interference curves over the text.
    for _ in 0..2 {
        let y0 = rng.gen_range(10..80) as f32;
        let mut prev = (0.0f32, y0);
        for step in 1..=8 {
            let x = step as f32 * 32.5;
            let y = y0 + rng.gen_range(-9.0..9.0);
            draw_line_segment_mut(&mut canvas, prev, (x, y), Rgb([70, 130, 170]));
            prev = (x, y);
        }
    }

    let mut buf = std::io::Cursor::new(Vec::new());
    DynamicImage::ImageRgb8(canvas)
        .write_to(&mut buf, ImageFormat::Png)
        .expect("png encoding of an in-memory image cannot fail");
    buf.into_inner()
}
