#![allow(non_snake_case)]
//! The vector distance kernels (`engram_store::vector`): every index and
//! search compares vectors through them, so they are held to the arithmetic
//! they replace.
//!
//! * the floating-point kernels agree with a serial sum in `f64`, within
//!   what `f32` rounding allows, at every length from 0 to 70 (every
//!   remainder of the sixteen-lane loop, with and without full chunks) and
//!   at 1024;
//! * the code kernel `dot_i8` is EXACT: integer lanes, so it equals the
//!   serial `i64` sum bit for bit;
//! * a kernel reads `min(a.len(), b.len())` components, as the serial `zip`
//!   it replaced did.

use engram_store::vector::{dot_f32, dot_i8, dot_i8_f32, quantize, sq_dist_f32, sq_dist_i8_f32};

fn splitmix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn seeded(seed: u64, n: usize) -> Vec<f32> {
    (0..n)
        .map(|i| {
            let r = splitmix(seed.wrapping_mul(131).wrapping_add(i as u64));
            (((r >> 11) as f64 / (1u64 << 53) as f64) * 2.0 - 1.0) as f32
        })
        .collect()
}

fn lengths() -> Vec<usize> {
    (0..=70).chain([255, 256, 1024]).collect()
}

/// Agreement within what `n` roundings of `f32` allow against the terms'
/// magnitudes.
fn close(got: f32, want: f64, magnitude: f64, n: usize) {
    let tol = f64::from(f32::EPSILON) * magnitude * (n as f64 + 1.0) + 1e-9;
    assert!(
        (f64::from(got) - want).abs() <= tol,
        "got {got}, want {want} (tolerance {tol}, {n} components)"
    );
}

#[test]
fn the_float_kernels_agree_with_a_serial_f64_sum_at_every_remainder() {
    for n in lengths() {
        let (a, b) = (seeded(n as u64, n), seeded(9_000 + n as u64, n));
        let terms = a.iter().zip(&b).map(|(x, y)| f64::from(*x) * f64::from(*y));
        let magnitude: f64 = terms.clone().map(f64::abs).sum();
        close(dot_f32(&a, &b), terms.sum(), magnitude, n);

        let sq: Vec<f64> = a.iter().zip(&b).map(|(x, y)| (f64::from(*x) - f64::from(*y)).powi(2)).collect();
        close(sq_dist_f32(&a, &b), sq.iter().sum(), sq.iter().sum(), n);

        let (codes, scale) = quantize(&a);
        let dq: f64 = codes.iter().zip(&b).map(|(c, y)| f64::from(*c) * f64::from(*y)).sum();
        let dq_mag: f64 = codes.iter().zip(&b).map(|(c, y)| (f64::from(*c) * f64::from(*y)).abs()).sum();
        close(dot_i8_f32(&codes, &b), dq, dq_mag, n);

        let sd: Vec<f64> = codes
            .iter()
            .zip(&b)
            .map(|(c, y)| (f64::from(scale) * f64::from(*c) - f64::from(*y)).powi(2))
            .collect();
        close(sq_dist_i8_f32(&codes, scale, &b), sd.iter().sum(), sd.iter().sum(), 2 * n);
    }
}

#[test]
fn the_code_kernel_is_exact() {
    for n in lengths() {
        let (a, _) = quantize(&seeded(n as u64, n));
        let (b, _) = quantize(&seeded(5_000 + n as u64, n));
        let serial: i64 = a.iter().zip(&b).map(|(x, y)| i64::from(*x) * i64::from(*y)).sum();
        assert_eq!(dot_i8(&a, &b), serial, "{n} components");
    }
    // Every product at its largest magnitude, over a long vector: no lane
    // overflows.
    let a = vec![-127i8; 8_192];
    assert_eq!(dot_i8(&a, &a), 127 * 127 * 8_192);
}

#[test]
fn a_kernel_reads_the_shorter_of_its_two_inputs() {
    let a = seeded(1, 40);
    let b = seeded(2, 33);
    assert_eq!(dot_f32(&a, &b).to_bits(), dot_f32(&a[..33], &b).to_bits());
    assert_eq!(sq_dist_f32(&b, &a).to_bits(), sq_dist_f32(&b, &a[..33]).to_bits());
    let (codes, s) = quantize(&a);
    assert_eq!(dot_i8_f32(&codes, &b).to_bits(), dot_i8_f32(&codes[..33], &b).to_bits());
    assert_eq!(sq_dist_i8_f32(&codes, s, &b).to_bits(), sq_dist_i8_f32(&codes[..33], s, &b).to_bits());
    assert_eq!(dot_f32(&[], &a), 0.0);
}
