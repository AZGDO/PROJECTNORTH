//! Deterministic warmup and measurement loop.
//!
//! The runner executes a closure a fixed number of warmup times, then records
//! one `u64` sample per measured iteration into fixed-capacity storage. It
//! performs no timing itself: the closure returns the sample (cycles,
//! nanoseconds, whatever the caller's clock produces), which keeps the runner
//! usable from kernel code and trivially testable with synthetic closures.
//!
//! A sink either keeps samples ([`ArraySink`]), keeps only a count
//! ([`CountSink`]), or discards them ([`DiscardSink`]). When a sink fills
//! before every measured iteration was recorded, the runner stops with
//! [`RunError::SinkFull`] and the samples already recorded remain valid:
//! iterations execute in order and are never partially recorded.

use crate::stats::{summarize_sorted, Summary};

/// Maximum number of samples [`ArraySink`] stores when sized by the caller.
pub const MAX_SAMPLES: usize = 1024;

/// Receives measured samples from the runner.
pub trait Sink {
    /// Records one sample.
    fn record(&mut self, sample: u64);

    /// Whether the sink cannot store another sample.
    fn is_full(&self) -> bool {
        false
    }
}

/// Fixed-capacity sample sink.
#[derive(Clone, Copy, Debug)]
pub struct ArraySink<const N: usize> {
    samples: [u64; N],
    len: usize,
}

impl<const N: usize> ArraySink<N> {
    /// Number of samples this sink stores.
    pub const CAPACITY: usize = N;

    #[must_use]
    pub const fn new() -> Self {
        Self {
            samples: [0; N],
            len: 0,
        }
    }

    /// Recorded samples in iteration order.
    #[must_use]
    pub fn samples(&self) -> &[u64] {
        &self.samples[..self.len]
    }

    /// Recorded samples in iteration order, mutable for in-place sorting.
    #[must_use]
    pub fn samples_mut(&mut self) -> &mut [u64] {
        &mut self.samples[..self.len]
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl<const N: usize> Default for ArraySink<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Sink for ArraySink<N> {
    fn record(&mut self, sample: u64) {
        if self.len < N {
            self.samples[self.len] = sample;
            self.len += 1;
        }
    }

    fn is_full(&self) -> bool {
        self.len >= N
    }
}

/// Sink that keeps nothing but the sample count and the last sample.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CountSink {
    count: usize,
    last: u64,
}

impl CountSink {
    #[must_use]
    pub const fn count(&self) -> usize {
        self.count
    }

    /// Most recently recorded sample.
    #[must_use]
    pub const fn last(&self) -> u64 {
        self.last
    }
}

impl Sink for CountSink {
    fn record(&mut self, sample: u64) {
        self.count += 1;
        self.last = sample;
    }
}

/// Sink that discards samples entirely.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DiscardSink;

impl Sink for DiscardSink {
    fn record(&mut self, _sample: u64) {}
}

/// Plan for one run: how many warmup and measured iterations execute.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RunConfig {
    pub warmup: u32,
    pub iterations: u32,
}

impl RunConfig {
    #[must_use]
    pub const fn new(warmup: u32, iterations: u32) -> Self {
        Self { warmup, iterations }
    }
}

/// Error returned by [`run`] and [`run_with`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RunError {
    /// `iterations` was zero: an empty run has no evidence.
    NoIterations,
    /// The sink filled before every measured iteration was recorded.
    SinkFull,
}

/// Outcome of a completed run.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RunOutcome {
    /// Warmup iterations executed.
    pub warmup: u32,
    /// Measured iterations recorded.
    pub measured: u32,
    /// Last warmup sample, useful to detect warmup drift.
    pub last_warmup_sample: u64,
}

/// Runs `config.warmup` warmup iterations, then `config.iterations` measured
/// iterations, recording each measured sample into a default-constructed sink.
///
/// # Errors
///
/// [`RunError::NoIterations`] when `config.iterations` is zero, or
/// [`RunError::SinkFull`] when the sink's capacity is smaller than the
/// iteration count.
pub fn run<S: Sink + Default, F: FnMut() -> u64>(
    config: RunConfig,
    mut measure: F,
) -> Result<(RunOutcome, S), RunError> {
    let mut sink = S::default();
    let outcome = run_with(config, &mut sink, &mut measure)?;
    Ok((outcome, sink))
}

/// Runs `config.warmup` warmup iterations, then `config.iterations` measured
/// iterations recorded into `sink`.
///
/// The loop is sequential and single-threaded by construction, so the
/// sequence of closure calls is exactly deterministic for a deterministic
/// closure.
///
/// # Errors
///
/// [`RunError::NoIterations`] when `config.iterations` is zero, or
/// [`RunError::SinkFull`] when the sink is full before all iterations ran.
/// Samples recorded before the error stay in `sink`.
pub fn run_with<S: Sink, F: FnMut() -> u64>(
    config: RunConfig,
    sink: &mut S,
    mut measure: F,
) -> Result<RunOutcome, RunError> {
    if config.iterations == 0 {
        return Err(RunError::NoIterations);
    }
    let mut last_warmup_sample = 0;
    for _ in 0..config.warmup {
        last_warmup_sample = measure();
    }
    for measured in 0..config.iterations {
        if sink.is_full() {
            return Err(RunError::SinkFull);
        }
        sink.record(measure());
        if sink.is_full() && measured + 1 < config.iterations {
            return Err(RunError::SinkFull);
        }
    }
    Ok(RunOutcome {
        warmup: config.warmup,
        measured: config.iterations,
        last_warmup_sample,
    })
}

/// Runs a measurement into an [`ArraySink`] and summarizes the sorted samples.
///
/// Returns `None` when the run failed (no iterations, or `N` smaller than the
/// iteration count) or when the samples cannot be summarized (empty input or
/// 128-bit accumulator overflow).
#[must_use]
pub fn run_summary<const N: usize, F: FnMut() -> u64>(
    config: RunConfig,
    measure: F,
) -> Option<Summary> {
    let (_, mut sink) = run::<ArraySink<N>, F>(config, measure).ok()?;
    sink.samples_mut().sort_unstable();
    summarize_sorted(sink.samples())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warmup_runs_before_measurement() {
        let mut calls = 0u32;
        let (outcome, sink) = run::<ArraySink<8>, _>(RunConfig::new(3, 4), || {
            calls += 1;
            calls as u64
        })
        .expect("run completes");
        assert_eq!(outcome.warmup, 3);
        assert_eq!(outcome.measured, 4);
        assert_eq!(outcome.last_warmup_sample, 3);
        assert_eq!(sink.samples(), &[4, 5, 6, 7]);
        assert_eq!(calls, 7);
    }

    #[test]
    fn zero_iterations_is_rejected_and_runs_no_closure() {
        let mut calls = 0u32;
        let result = run::<ArraySink<4>, _>(RunConfig::new(5, 0), || {
            calls += 1;
            1
        });
        assert_eq!(result.err(), Some(RunError::NoIterations));
        assert_eq!(calls, 0);
    }

    #[test]
    fn full_sink_stops_the_run_and_keeps_recorded_samples() {
        let mut sink = ArraySink::<3>::new();
        let result = run_with(RunConfig::new(0, 5), &mut sink, || 9);
        assert_eq!(result, Err(RunError::SinkFull));
        assert_eq!(sink.samples(), &[9, 9, 9]);
        assert_eq!(sink.len(), 3);
        assert_eq!(ArraySink::<3>::CAPACITY, 3);
    }

    #[test]
    fn exact_capacity_completes() {
        let (outcome, sink) = run::<ArraySink<4>, _>(RunConfig::new(1, 4), || 2).expect("run");
        assert_eq!(outcome.measured, 4);
        assert_eq!(sink.samples(), &[2, 2, 2, 2]);
    }

    #[test]
    fn count_and_discard_sinks() {
        let (outcome, sink) = run::<CountSink, _>(RunConfig::new(2, 6), || 11).expect("run");
        assert_eq!(outcome.measured, 6);
        assert_eq!(sink.count(), 6);
        assert_eq!(sink.last(), 11);
        run::<DiscardSink, _>(RunConfig::new(0, 2), || 0).expect("run");
    }

    #[test]
    fn run_summary_matches_direct_summary() {
        let summary = run_summary::<16, _>(RunConfig::new(2, 5), || 3).expect("summary available");
        let expected = crate::stats::summarize(&[3, 3, 3, 3, 3]).expect("direct summary");
        assert_eq!(summary, expected);
        assert_eq!(summary.count, 5);
    }

    #[test]
    fn run_summary_is_none_when_run_fails() {
        assert!(run_summary::<2, _>(RunConfig::new(0, 3), || 1).is_none());
        assert!(run_summary::<8, _>(RunConfig::new(0, 0), || 1).is_none());
    }
}
