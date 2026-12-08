//! Host-side conveniences enabled by the `std` feature.
//!
//! The kernel-facing modules stay allocator-free; this module adds a growable
//! sample sink and floating-point views of the fixed-point statistics for
//! benchmark drivers running on a host.

extern crate std;

use std::vec::Vec;

use crate::runner::Sink;
use crate::stats::{Summary, FP_SCALE};

/// Growable sample sink backed by `Vec<u64>`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct VecSink {
    samples: Vec<u64>,
}

impl VecSink {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            samples: Vec::new(),
        }
    }

    #[must_use]
    pub fn samples(&self) -> &[u64] {
        &self.samples
    }

    /// Recorded samples, mutable for in-place sorting.
    #[must_use]
    pub fn samples_mut(&mut self) -> &mut [u64] {
        &mut self.samples
    }

    /// Sorts the recorded samples ascending.
    pub fn sort(&mut self) {
        self.samples.sort_unstable();
    }
}

impl Sink for VecSink {
    fn record(&mut self, sample: u64) {
        self.samples.push(sample);
    }
}

impl Summary {
    /// Arithmetic mean as `f64`.
    #[must_use]
    pub fn mean(&self) -> f64 {
        self.mean_fp as f64 / FP_SCALE as f64
    }

    /// Population variance as `f64`.
    #[must_use]
    pub fn variance(&self) -> f64 {
        self.variance_fp as f64 / FP_SCALE as f64
    }

    /// Population standard deviation as `f64`.
    #[must_use]
    pub fn std_dev(&self) -> f64 {
        self.variance().sqrt()
    }

    /// Coefficient of variation (`std_dev / mean`), or `None` for a zero mean.
    #[must_use]
    pub fn coefficient_of_variation(&self) -> Option<f64> {
        let mean = self.mean();
        if mean == 0.0 {
            None
        } else {
            Some(self.std_dev() / mean)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runner::{run, RunConfig};
    use crate::stats::summarize;

    #[test]
    fn vec_sink_collects_every_sample() {
        let (outcome, mut sink) =
            run::<VecSink, _>(RunConfig::new(1, 5), || 7u64).expect("run completes");
        assert_eq!(outcome.measured, 5);
        assert_eq!(sink.samples(), &[7, 7, 7, 7, 7]);
        sink.sort();
        assert_eq!(sink.samples_mut().len(), 5);
    }

    #[test]
    fn float_views_match_fixed_point() {
        let summary = summarize(&[10, 20, 30, 40, 50]).expect("summary");
        assert!((summary.mean() - 30.0).abs() < 1.0 / FP_SCALE as f64);
        assert!((summary.variance() - 200.0).abs() < 1.0 / FP_SCALE as f64);
        assert!((summary.std_dev() - 200.0f64.sqrt()).abs() < 0.001);
        assert!(summary.coefficient_of_variation().is_some());

        let zero = summarize(&[0, 0]).expect("summary");
        assert_eq!(zero.coefficient_of_variation(), None);
    }
}
