//! The arithmetic: dot products, the exponential, the error function, the sine
//! and the cosine, each written out, so that a vector is the same to the last
//! bit wherever it is computed.
//!
//! Rust neither reorders additions of floats nor fuses a multiplication with an
//! addition. What is left to fix is the order, which the sixteen lanes below do,
//! and the functions a platform's library computes in its own way, of which none
//! is called here.

/// The lanes a sum is kept in: one order of additions, whatever width a
/// processor has.
pub const LANES: usize = 16;

/// The lanes added up, halves onto halves.
fn fold(mut acc: [f32; LANES]) -> f32 {
    let mut n = LANES / 2;
    while n > 0 {
        let (low, high) = acc.split_at_mut(n);
        for (a, b) in low.iter_mut().zip(high.iter()) {
            *a += *b;
        }
        n /= 2;
    }
    acc[0]
}

/// The sum of the products of `a` and `b`, which are of one length.
#[must_use]
pub fn dot(a: &[f32], b: &[f32]) -> f32 {
    debug_assert_eq!(a.len(), b.len());
    let mut acc = [0.0f32; LANES];
    let (of_a, of_b) = (a.chunks_exact(LANES), b.chunks_exact(LANES));
    let (rest_a, rest_b) = (of_a.remainder(), of_b.remainder());
    for (x, y) in of_a.zip(of_b) {
        for ((s, x), y) in acc.iter_mut().zip(x).zip(y) {
            *s += x * y;
        }
    }
    for ((s, x), y) in acc.iter_mut().zip(rest_a).zip(rest_b) {
        *s += x * y;
    }
    fold(acc)
}

/// `out += by * x`.
pub fn add_scaled(out: &mut [f32], by: f32, x: &[f32]) {
    for (o, x) in out.iter_mut().zip(x) {
        *o += by * x;
    }
}

/// e to the power of `x`, within two units of the last place where the answer
/// is a normal number. Below -87 it is e^-87, about 1.6e-38.
#[inline]
#[must_use]
pub fn exp(x: f32) -> f32 {
    // x = n·ln 2 + r with r within half of ln 2: 2^n goes into the exponent,
    // and e^r is a polynomial. Adding 1.5·2^23 leaves the nearest whole number
    // in the low bits, with no call and no branch.
    const WHOLE: f32 = 12_582_912.0;
    let x = x.clamp(-87.0, 88.0);
    let shifted = x * std::f32::consts::LOG2_E + WHOLE;
    let n = shifted - WHOLE;
    let r = (x - n * 0.693_359_4) - n * -2.121_944_4e-4;
    let p = 1.987_569_1e-4;
    let p = p * r + 1.398_199_9e-3;
    let p = p * r + 8.333_452e-3;
    let p = p * r + 4.166_579_6e-2;
    let p = p * r + 1.666_666_5e-1;
    let p = p * r + 0.5;
    let e = (p * r * r + r) + 1.0;
    let two_to_n = f32::from_bits((shifted.to_bits().wrapping_sub(WHOLE.to_bits()).wrapping_add(127)) << 23);
    e * two_to_n
}

/// The error function, within 3e-7 (Abramowitz and Stegun, 7.1.26).
#[inline]
#[must_use]
pub fn erf(x: f32) -> f32 {
    let a = x.abs();
    let t = 1.0 / (1.0 + 0.327_591_1 * a);
    let p = 1.061_405_4;
    let p = p * t - 1.453_152;
    let p = p * t + 1.421_413_7;
    let p = p * t - 0.284_496_74;
    let p = p * t + 0.254_829_6;
    (1.0 - p * t * exp(-a * a)).copysign(x)
}

/// `x` as far as it is above nothing, smoothly: `x` times the share of a normal
/// distribution that lies below it.
#[inline]
#[must_use]
pub fn gelu(x: f32) -> f32 {
    0.5 * x * (1.0 + erf(x * std::f32::consts::FRAC_1_SQRT_2))
}

/// `x` times the logistic function of it.
#[inline]
#[must_use]
pub fn silu(x: f32) -> f32 {
    x / (1.0 + exp(-x))
}

/// The sine and the cosine of `x`, an angle in radians between 0 and a million.
#[must_use]
pub fn sin_cos(x: f64) -> (f64, f64) {
    // To the nearest quarter turn, whose length is taken away in two parts.
    let quarter = (x * std::f64::consts::FRAC_2_PI + 0.5) as u32;
    let n = f64::from(quarter);
    let r = (x - n * 1.570_796_326_734_125_6) - n * 6.077_100_506_506_192e-11;
    let z = r * r;
    let s = 1.589_690_995_211_55e-10;
    let s = s * z - 2.505_076_025_340_686_3e-8;
    let s = s * z + 2.755_731_370_707_006_8e-6;
    let s = s * z - 1.984_126_982_985_795e-4;
    let s = s * z + 8.333_333_333_322_49e-3;
    let s = s * z - 1.666_666_666_666_663_2e-1;
    let sin = r + r * z * s;
    let c = -1.135_964_755_778_819_5e-11;
    let c = c * z + 2.087_572_321_298_175e-9;
    let c = c * z - 2.755_731_435_139_066_3e-7;
    let c = c * z + 2.480_158_728_947_673e-5;
    let c = c * z - 1.388_888_888_887_411e-3;
    let c = c * z + 4.166_666_666_666_66e-2;
    let cos = 1.0 - 0.5 * z + z * z * c;
    match quarter % 4 {
        0 => (sin, cos),
        1 => (cos, -sin),
        2 => (-sin, -cos),
        _ => (-cos, sin),
    }
}

/// The `n`-th root of `x`, which is 1 or more: by halving, with nothing but
/// multiplications.
#[must_use]
pub fn root(x: f64, n: usize) -> f64 {
    let (mut low, mut high) = (1.0f64, x);
    for _ in 0..128 {
        let middle = low + (high - low) * 0.5;
        if (0..n).fold(1.0, |p, _| p * middle) > x {
            high = middle;
        } else {
            low = middle;
        }
    }
    low
}

/// `x` made a part of a whole: each e to its power, over the sum of all.
pub fn softmax(x: &mut [f32]) {
    let most = x.iter().fold(f32::NEG_INFINITY, |m, v| if *v > m { *v } else { m });
    for v in x.iter_mut() {
        *v = exp(*v - most);
    }
    let mut acc = [0.0f32; LANES];
    for part in x.chunks(LANES) {
        for (s, v) in acc.iter_mut().zip(part) {
            *s += v;
        }
    }
    let by = 1.0 / fold(acc);
    for v in x.iter_mut() {
        *v *= by;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Against the platform's own, over the whole range that is used: these
    /// are the only calls of it in the crate.
    #[test]
    fn each_function_is_as_near_as_it_says() {
        let steps = |from: f32, to: f32| (0..=20_000).map(move |i| from + (to - from) * (i as f32) / 20_000.0);
        for x in steps(-86.9, 87.9) {
            let (is, due) = (exp(x), x.exp());
            assert!((is - due).abs() <= due * 4e-7, "exp({x}) is {is}, {due} is right");
        }
        for x in steps(-12.0, 12.0) {
            let due = f64::from(x) * 0.5 * (1.0 + slow_erf(f64::from(x) / std::f64::consts::SQRT_2));
            assert!((f64::from(gelu(x)) - due).abs() <= 4e-7 * f64::from(x.abs().max(1.0)), "gelu({x}) is {}, {due} is right", gelu(x));
            let due = f64::from(x) / (1.0 + (-f64::from(x)).exp());
            assert!((f64::from(silu(x)) - due).abs() <= 1e-6 * f64::from(x.abs().max(1.0)), "silu({x}) is {}, {due} is right", silu(x));
        }
        for x in steps(0.0, 1_100.0) {
            let x = f64::from(x);
            let ((s, c), (ds, dc)) = (sin_cos(x), x.sin_cos());
            assert!((s - ds).abs() < 1e-12 && (c - dc).abs() < 1e-12, "sin_cos({x}) is {s}, {c}: {ds}, {dc} is right");
        }
    }

    #[test]
    fn a_root_taken_as_often_as_it_says_is_the_number() {
        for (x, n) in [(10_000.0f64, 16usize), (160_000.0, 16), (80_000.0, 32), (1.0, 7), (2.0, 1), (1e6, 64)] {
            let r = root(x, n);
            assert!((0..n).fold(1.0, |p, _| p * r) / x - 1.0 < 1e-12 && (r - x.powf(1.0 / n as f64)).abs() < 1e-9 * r, "{x}, {n}: {r}");
        }
    }

    /// The error function by its series, or beyond 3 by its continued
    /// fraction: slow, and good to twelve places.
    fn slow_erf(x: f64) -> f64 {
        let a = x.abs();
        let r = if a < 3.0 {
            let (mut term, mut sum) = (a, a);
            for n in 1..200 {
                let n = f64::from(n);
                term *= -a * a / n;
                sum += term / (2.0 * n + 1.0);
            }
            sum * 2.0 / std::f64::consts::PI.sqrt()
        } else {
            let mut f = 0.0;
            for k in (1..=60).rev() {
                f = f64::from(k) / 2.0 / (a + f);
            }
            1.0 - (-a * a).exp() / std::f64::consts::PI.sqrt() / (a + f)
        };
        r.copysign(x)
    }

    #[test]
    fn a_dot_product_takes_every_number_once() {
        for n in [0usize, 1, 15, 16, 17, 47, 384] {
            let a: Vec<f32> = (0..n).map(|i| i as f32).collect();
            let ones = vec![1.0f32; n];
            assert_eq!(dot(&a, &ones), (n * n.saturating_sub(1) / 2) as f32, "of {n} numbers");
        }
    }

    #[test]
    fn a_softmax_is_a_whole_and_keeps_the_order() {
        let mut x: Vec<f32> = (0..37).map(|i| (i as f32) * 0.3 - 200.0).collect();
        softmax(&mut x);
        assert!((x.iter().sum::<f32>() - 1.0).abs() < 1e-6);
        assert!(x.windows(2).all(|w| w[0] < w[1]));
    }
}
