//! Fixed-point summary statistics over integer samples.
//!
//! All arithmetic is integer-only so the module works in `no_std` kernel
//! context without floating point.
//!
//! # Fixed point
//!
//! `mean_fp` and `variance_fp` are scaled by [`FP_SCALE`] (`2^16`): the real
//! value is `fp / FP_SCALE`. `variance_fp` is the population variance
//! (dividing by `n`, not `n - 1`). The `std` feature adds floating-point views
//! through `std_support`.
//!
//! # Percentiles
//!
//! `median`, `p90`, and `p99` use the nearest-rank definition on the sorted
//! samples: `rank = ceil(p / 100 * n)`, clamped to `[1, n]`, and the result is
//! the sample at 0-based index `rank - 1`. The definition is stated here so
//! evidence files can reproduce a summary exactly.
//!
//! # Determinism and cost
//!
//! [`summarize`] copies samples into a fixed-capacity buffer and insertion
//! sorts it. The sort is stable, allocation-free, and O(n^2), which suits
//! benchmark-sized runs (tens to hundreds of samples). Callers that already
//! hold sorted samples, or that sort a larger buffer themselves, use
//! [`summarize_sorted`] and pay no extra stack.

/// Maximum number of samples [`summarize`] accepts.
pub const MAX_SUMMARY_SAMPLES: usize = 4096;

/// Number of fractional bits in `mean_fp` and `variance_fp`.
pub const FP_SCALE: u64 = 1 << 16;

/// Summary of one benchmark sample set.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Summary {
    /// Number of samples summarized.
    pub count: usize,
    /// Smallest sample.
    pub min: u64,
    /// Nearest-rank median.
    pub median: u64,
    /// Nearest-rank 90th percentile.
    pub p90: u64,
    /// Nearest-rank 99th percentile.
    pub p99: u64,
    /// Largest sample.
    pub max: u64,
    /// Arithmetic mean scaled by [`FP_SCALE`].
    pub mean_fp: u128,
    /// Population variance scaled by [`FP_SCALE`].
    pub variance_fp: u128,
}

/// Summarizes `samples`, copying them into a fixed stack buffer of at most
/// [`MAX_SUMMARY_SAMPLES`] entries.
///
/// Returns `None` for empty input, more samples than the fixed buffer holds,
/// or when the 128-bit variance accumulator would overflow (only possible for
/// sample values near `u64::MAX`).
#[must_use]
pub fn summarize(samples: &[u64]) -> Option<Summary> {
    if samples.is_empty() || samples.len() > MAX_SUMMARY_SAMPLES {
        return None;
    }
    let mut buffer = [0u64; MAX_SUMMARY_SAMPLES];
    let sorted = &mut buffer[..samples.len()];
    sorted.copy_from_slice(samples);
    insertion_sort(sorted);
    summarize_sorted(sorted)
}

/// Summarizes an ascending slice without copying it.
///
/// Returns `None` when `sorted` is empty, is not ascending, or when the
/// 128-bit variance accumulator would overflow.
#[must_use]
pub fn summarize_sorted(sorted: &[u64]) -> Option<Summary> {
    let count = sorted.len();
    if count == 0 || !sorted.windows(2).all(|pair| pair[0] <= pair[1]) {
        return None;
    }
    let n = count as u128;

    let mut total: u128 = 0;
    for &sample in sorted {
        total = total.checked_add(sample as u128)?;
    }
    let mean_scaled = total.checked_mul(FP_SCALE as u128)?;
    let mean_fp = mean_scaled / n;
    let residual = mean_scaled % n;

    // Sum of squared deviations from the truncated fixed-point mean.
    let mut squared: u128 = 0;
    for &sample in sorted {
        let scaled = sample as u128 * FP_SCALE as u128;
        let deviation = scaled.abs_diff(mean_fp);
        squared = squared.checked_add(deviation.checked_mul(deviation)?)?;
    }
    // The exact mean is `mean_fp + residual / n`. Correcting the truncated
    // mean removes `residual^2 / n` from the sum of squared deviations:
    //   sum((x - mean_fp - residual/n)^2)
    //     = sum((x - mean_fp)^2) - residual^2 / n
    // and the scaled population variance is that sum over `n * FP_SCALE`.
    let correction = residual.checked_mul(residual)? / n;
    let denominator = n.checked_mul(FP_SCALE as u128)?;
    let variance_fp = squared.saturating_sub(correction) / denominator;

    Some(Summary {
        count,
        min: sorted[0],
        median: nearest_rank(sorted, 50),
        p90: nearest_rank(sorted, 90),
        p99: nearest_rank(sorted, 99),
        max: sorted[count - 1],
        mean_fp,
        variance_fp,
    })
}

/// Nearest-rank percentile of an ascending non-empty slice.
fn nearest_rank(sorted: &[u64], percent: u64) -> u64 {
    let count = sorted.len() as u64;
    let rank = (percent * count).div_ceil(100).clamp(1, count);
    sorted[rank as usize - 1]
}

/// Stable in-place insertion sort.
fn insertion_sort(samples: &mut [u64]) {
    for index in 1..samples.len() {
        let mut position = index;
        while position > 0 && samples[position - 1] > samples[position] {
            samples.swap(position - 1, position);
            position -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_A: [u64; 10] = [2, 4, 4, 4, 5, 5, 7, 9, 1, 3];
    const SAMPLE_B: [u64; 5] = [10, 20, 30, 40, 50];
    const SAMPLE_C: [u64; 3] = [7, 7, 7];
    const SAMPLE_D: [u64; 4] = [0, 1, 2, 3];

    #[test]
    fn sample_a_hand_computed() {
        // Sorted: 1 2 3 4 4 4 5 5 7 9, n = 10, sum = 44, mean = 4.4.
        // Variance = E[x^2] - mean^2 = 24.2 - 19.36 = 4.84.
        // p90: rank = ceil(0.9 * 10) = 9 -> sorted[8] = 7.
        // p99: rank = ceil(0.99 * 10) = 10 -> sorted[9] = 9.
        let summary = summarize(&SAMPLE_A).expect("valid samples");
        assert_eq!(summary.count, 10);
        assert_eq!(summary.min, 1);
        assert_eq!(summary.max, 9);
        assert_eq!(summary.median, 4);
        assert_eq!(summary.p90, 7);
        assert_eq!(summary.p99, 9);
        assert_eq!(summary.mean_fp, 288_358); // floor(4.4 * 65536) = floor(288358.4)
        assert_eq!(summary.variance_fp, 317_194); // floor(4.84 * 65536) = floor(317194.24)
    }

    #[test]
    fn sample_b_hand_computed() {
        // n = 5, sum = 150, mean = 30 exactly, variance = 200 exactly.
        let summary = summarize(&SAMPLE_B).expect("valid samples");
        assert_eq!(summary.min, 10);
        assert_eq!(summary.max, 50);
        assert_eq!(summary.median, 30);
        // p90: rank = ceil(4.5) = 5 -> 50. p99: rank = ceil(4.95) = 5 -> 50.
        assert_eq!(summary.p90, 50);
        assert_eq!(summary.p99, 50);
        assert_eq!(summary.mean_fp, 30 * FP_SCALE as u128);
        assert_eq!(summary.variance_fp, 200 * FP_SCALE as u128);
    }

    #[test]
    fn single_sample_has_zero_variance() {
        let summary = summarize(&[42]).expect("valid sample");
        assert_eq!(summary.count, 1);
        assert_eq!(summary.min, 42);
        assert_eq!(summary.median, 42);
        assert_eq!(summary.p90, 42);
        assert_eq!(summary.p99, 42);
        assert_eq!(summary.max, 42);
        assert_eq!(summary.mean_fp, 42 * FP_SCALE as u128);
        assert_eq!(summary.variance_fp, 0);
    }

    #[test]
    fn identical_samples_have_zero_variance() {
        let summary = summarize(&SAMPLE_C).expect("valid samples");
        assert_eq!(summary.median, 7);
        assert_eq!(summary.mean_fp, 7 * FP_SCALE as u128);
        assert_eq!(summary.variance_fp, 0);
    }

    #[test]
    fn zero_based_samples_hand_computed() {
        // Sorted: 0 1 2 3, sum = 6, mean = 1.5, variance = 1.25.
        let summary = summarize(&SAMPLE_D).expect("valid samples");
        assert_eq!(summary.min, 0);
        assert_eq!(summary.max, 3);
        assert_eq!(summary.median, 1); // rank 2 -> index 1
        assert_eq!(summary.p90, 3); // rank 4 -> index 3
        assert_eq!(summary.p99, 3);
        assert_eq!(summary.mean_fp, 98_304); // 1.5 * 65536
        assert_eq!(summary.variance_fp, 81_920); // 1.25 * 65536
    }

    #[test]
    fn large_samples_keep_128_bit_variance() {
        // The variance of two samples near 2^32 exceeds u64 once scaled.
        let summary = summarize(&[0, u32::MAX as u64]).expect("valid samples");
        let mean = (u32::MAX as u128) * (FP_SCALE as u128) / 2;
        assert_eq!(summary.mean_fp, mean);
        let expected = mean * mean / FP_SCALE as u128;
        assert_eq!(summary.variance_fp, expected);
        assert!(summary.variance_fp > u64::MAX as u128);
    }

    #[test]
    fn invalid_inputs_are_rejected() {
        assert!(summarize(&[]).is_none());
        let too_many = [1u64; MAX_SUMMARY_SAMPLES + 1];
        assert!(summarize(&too_many).is_none());
        let max_allowed = [1u64; MAX_SUMMARY_SAMPLES];
        assert!(summarize(&max_allowed).is_some());
        assert!(summarize_sorted(&[]).is_none());
        assert!(summarize_sorted(&[2, 1]).is_none());
    }

    #[test]
    fn input_order_does_not_matter() {
        let mut reversed = SAMPLE_A;
        reversed.reverse();
        assert_eq!(summarize(&SAMPLE_A), summarize(&reversed));
    }

    #[test]
    fn summarize_sorted_matches_summarize() {
        let mut sorted = SAMPLE_A;
        sorted.sort_unstable();
        assert_eq!(summarize(&SAMPLE_A), summarize_sorted(&sorted));
    }

    #[test]
    fn per_cent_ranks_follow_nearest_rank() {
        let samples: [u64; 100] = core::array::from_fn(|index| index as u64);
        let summary = summarize(&samples).expect("valid samples");
        assert_eq!(summary.median, 49); // rank 50 -> index 49
        assert_eq!(summary.p90, 89); // rank 90 -> index 89
        assert_eq!(summary.p99, 98); // rank 99 -> index 98
        assert_eq!(summary.max, 99);
    }
}
