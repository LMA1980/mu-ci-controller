//! Distribution-free Split Conformal stage duration quantile calibrator (#307-#310).
//!
//! Computes finite, non-negative `(1 - alpha)` ETA intervals stratified by
//! `(repo, stage_id, arch, cpu_cluster)` with hierarchical fallback to repo/stage and global
//! priors when stratum sample counts are small. Emits strictly advisory early-warning events
//! without altering hard `timeout_seconds` enforcement.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

/// Default miscoverage rate (`alpha = 0.10` -> target `90%` empirical coverage).
pub const DEFAULT_CONFORMAL_ALPHA: f64 = 0.10;

/// Default rolling duration window retained per stratum.
pub const DEFAULT_CONFORMAL_WINDOW_SIZE: usize = 200;

/// Default minimum completed samples required before using a stratum directly.
pub const DEFAULT_MIN_STRATUM_SAMPLES: usize = 10;

/// Stratification key identifying a CI stage execution cohort.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct StageStratificationKey {
    pub repo: String,
    pub stage_id: String,
    pub arch: String,
    pub cpu_cluster: String,
}

impl StageStratificationKey {
    /// Constructs a normalized stratification key (lowercase repo, arch, and cpu_cluster).
    #[must_use]
    pub fn new(repo: &str, stage_id: &str, arch: &str, cpu_cluster: &str) -> Self {
        let norm_arch = arch.trim().to_ascii_lowercase();
        let norm_cluster = cpu_cluster.trim().to_ascii_lowercase();
        Self {
            repo: repo.trim().to_ascii_lowercase(),
            stage_id: stage_id.trim().to_string(),
            arch: if norm_arch.is_empty() {
                "unknown".to_string()
            } else {
                norm_arch
            },
            cpu_cluster: if norm_cluster.is_empty() {
                "generic".to_string()
            } else {
                norm_cluster
            },
        }
    }

    fn fallback_keys(&self) -> [(Self, CalibrationScope); 5] {
        [
            (self.clone(), CalibrationScope::ExactStratum),
            (
                Self {
                    repo: self.repo.clone(),
                    stage_id: self.stage_id.clone(),
                    arch: self.arch.clone(),
                    cpu_cluster: "*".to_string(),
                },
                CalibrationScope::RepoStageArch,
            ),
            (
                Self {
                    repo: self.repo.clone(),
                    stage_id: self.stage_id.clone(),
                    arch: "*".to_string(),
                    cpu_cluster: "*".to_string(),
                },
                CalibrationScope::RepoStage,
            ),
            (
                Self {
                    repo: "*".to_string(),
                    stage_id: self.stage_id.clone(),
                    arch: self.arch.clone(),
                    cpu_cluster: "*".to_string(),
                },
                CalibrationScope::StageArchGlobal,
            ),
            (
                Self {
                    repo: "*".to_string(),
                    stage_id: "*".to_string(),
                    arch: "*".to_string(),
                    cpu_cluster: "*".to_string(),
                },
                CalibrationScope::GlobalPrior,
            ),
        ]
    }
}

/// Indicates which level of the stratification hierarchy produced an ETA interval.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalibrationScope {
    ExactStratum,
    RepoStageArch,
    RepoStage,
    StageArchGlobal,
    GlobalPrior,
}

/// Configuration parameters for the Split Conformal stage duration calibrator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConformalConfig {
    pub alpha: f64,
    pub window_size: usize,
    pub min_stratum_samples: usize,
    pub fallback_prior_median_secs: f64,
    pub fallback_prior_half_width_secs: f64,
}

impl Default for ConformalConfig {
    fn default() -> Self {
        Self {
            alpha: DEFAULT_CONFORMAL_ALPHA,
            window_size: DEFAULT_CONFORMAL_WINDOW_SIZE,
            min_stratum_samples: DEFAULT_MIN_STRATUM_SAMPLES,
            fallback_prior_median_secs: 60.0,
            fallback_prior_half_width_secs: 180.0,
        }
    }
}

impl ConformalConfig {
    fn sanitized_alpha(&self) -> f64 {
        if self.alpha.is_finite() {
            self.alpha.clamp(0.001, 0.50)
        } else {
            DEFAULT_CONFORMAL_ALPHA
        }
    }

    fn sanitized_window_size(&self) -> usize {
        self.window_size.max(2)
    }

    fn sanitized_min_samples(&self) -> usize {
        self.min_stratum_samples.max(2)
    }

    fn sanitized_prior(&self) -> (f64, f64) {
        let med = if self.fallback_prior_median_secs.is_finite()
            && self.fallback_prior_median_secs >= 0.0
        {
            self.fallback_prior_median_secs
        } else {
            60.0
        };
        let hw = if self.fallback_prior_half_width_secs.is_finite()
            && self.fallback_prior_half_width_secs >= 0.0
        {
            self.fallback_prior_half_width_secs
        } else {
            180.0
        };
        (med, hw)
    }
}

/// Calibrated finite non-negative `(1 - alpha)` stage duration prediction interval.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConformalEtaInterval {
    pub point_estimate_secs: f64,
    pub lower_bound_secs: f64,
    pub upper_bound_secs: f64,
    pub quantile_secs: f64,
    pub alpha: f64,
    pub coverage_target: f64,
    pub sample_count: u32,
    pub calibration_scope: CalibrationScope,
    pub finite_sample_saturated: bool,
}

/// Non-destructive early warning advisory emitted when a running stage exceeds its calibrated
/// conformal upper bound while remaining below its hard `timeout_seconds`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuntimeAnomalyAdvisory {
    pub stage_id: String,
    pub elapsed_secs: u64,
    pub upper_bound_secs: f64,
    pub timeout_seconds: u64,
    pub exceeds_conformal_upper: bool,
    pub within_timeout: bool,
    /// Always `true`: conformal advisories never terminate active stages.
    pub advisory_only: bool,
    pub severity: String,
    pub message: String,
}

#[derive(Debug, Clone)]
struct RollingWindow {
    samples: VecDeque<f64>,
}

impl RollingWindow {
    fn new(capacity: usize) -> Self {
        Self {
            samples: VecDeque::with_capacity(capacity.min(64)),
        }
    }

    fn push(&mut self, value: f64, capacity: usize) {
        while self.samples.len() >= capacity {
            self.samples.pop_front();
        }
        self.samples.push_back(value);
    }

    fn len(&self) -> usize {
        self.samples.len()
    }
}

/// Computes the deterministic median of a non-empty slice using `f64::total_cmp`.
fn deterministic_median(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        (sorted[mid - 1] + sorted[mid]) * 0.5
    }
}

/// Computes the Split Conformal non-conformity residual quantile over a rolling window.
///
/// Splits the ordered window deterministically into a proper-training subset (even indices) to
/// estimate the center $\hat{y}$ and a calibration subset (odd indices) to measure absolute
/// residuals $r_i = |y_i - \hat{y}|$. Using `ceil((n + 1) * (1 - alpha))` order statistics
/// provides exact finite-sample distribution-free coverage $\ge 1 - \alpha$ for exchangeable
/// distributions while keeping all output bounds finite and non-negative.
fn compute_split_conformal_interval(
    window: &RollingWindow,
    config: &ConformalConfig,
    scope: CalibrationScope,
) -> ConformalEtaInterval {
    let alpha = config.sanitized_alpha();
    let coverage_target = (1.0 - alpha).clamp(0.50, 0.999);
    let n_total = window.len();
    let sample_count = u32::try_from(n_total).unwrap_or(u32::MAX);

    let mut train: Vec<f64> = Vec::with_capacity(n_total.div_ceil(2));
    let mut calib: Vec<f64> = Vec::with_capacity(n_total / 2);
    for (idx, &val) in window.samples.iter().enumerate() {
        if idx % 2 == 0 {
            train.push(val);
        } else {
            calib.push(val);
        }
    }
    if calib.is_empty() {
        calib.extend_from_slice(&train);
    }

    let point_estimate = deterministic_median(&train).max(0.0);
    let mut residuals: Vec<f64> = calib.iter().map(|&d| (d - point_estimate).abs()).collect();
    residuals.sort_by(f64::total_cmp);

    let n_cal = residuals.len();
    let raw_rank = ((n_cal as f64 + 1.0) * coverage_target).ceil() as usize;
    let finite_sample_saturated = raw_rank > n_cal;
    let q_val = if n_cal == 0 {
        0.0
    } else if finite_sample_saturated {
        // Preserve finite non-negative JSON bounds while flagging small-sample saturation.
        let max_res = residuals[n_cal - 1];
        max_res.max(point_estimate)
    } else {
        let idx = raw_rank.saturating_sub(1).min(n_cal - 1);
        residuals[idx]
    };

    let quantile_secs = if q_val.is_finite() && q_val >= 0.0 {
        q_val
    } else {
        0.0
    };
    let lower_bound_secs = (point_estimate - quantile_secs).max(0.0);
    let upper_bound_secs = (point_estimate + quantile_secs).max(lower_bound_secs);

    ConformalEtaInterval {
        point_estimate_secs: point_estimate,
        lower_bound_secs,
        upper_bound_secs,
        quantile_secs,
        alpha,
        coverage_target,
        sample_count,
        calibration_scope: scope,
        finite_sample_saturated,
    }
}

/// Rolling, stratified Split Conformal stage duration calibrator.
#[derive(Debug, Clone)]
pub struct ConformalDurationCalibrator {
    config: ConformalConfig,
    strata: BTreeMap<StageStratificationKey, RollingWindow>,
    total_observations: u32,
}

impl Default for ConformalDurationCalibrator {
    fn default() -> Self {
        Self::new(ConformalConfig::default())
    }
}

impl ConformalDurationCalibrator {
    /// Creates a new calibrator with the given configuration.
    #[must_use]
    pub fn new(config: ConformalConfig) -> Self {
        Self {
            config,
            strata: BTreeMap::new(),
            total_observations: 0,
        }
    }

    /// Returns a copy of the active calibrator configuration.
    #[must_use]
    pub fn config(&self) -> ConformalConfig {
        self.config.clone()
    }

    /// Returns the total number of accepted observations across all strata.
    #[must_use]
    pub fn total_observations(&self) -> u32 {
        self.total_observations
    }

    /// Returns the rolling sample count stored for an exact stratification key.
    #[must_use]
    pub fn stratum_sample_count(&self, key: &StageStratificationKey) -> u32 {
        self.strata
            .get(key)
            .map(|w| u32::try_from(w.len()).unwrap_or(u32::MAX))
            .unwrap_or(0)
    }

    /// Overrides the fallback prior median and half-width used when sample counts are sparse.
    pub fn seed_global_prior(&mut self, median_secs: f64, half_width_secs: f64) {
        if median_secs.is_finite() && median_secs >= 0.0 {
            self.config.fallback_prior_median_secs = median_secs;
        }
        if half_width_secs.is_finite() && half_width_secs >= 0.0 {
            self.config.fallback_prior_half_width_secs = half_width_secs;
        }
    }

    /// Records a completed stage duration into its exact stratum and all hierarchical fallback
    /// rollup strata. Non-finite or negative durations are ignored and return `false`.
    pub fn record_observation(&mut self, key: &StageStratificationKey, duration_secs: f64) -> bool {
        if !duration_secs.is_finite() || duration_secs < 0.0 {
            return false;
        }
        let cap = self.config.sanitized_window_size();
        for (fallback_key, _) in key.fallback_keys() {
            let win = self
                .strata
                .entry(fallback_key)
                .or_insert_with(|| RollingWindow::new(cap));
            win.push(duration_secs, cap);
        }
        self.total_observations = self.total_observations.saturating_add(1);
        true
    }

    /// Predicts a calibrated `(1 - alpha)` ETA interval for the requested stratum, falling back
    /// gracefully up the hierarchy to repo/stage and global priors when sample counts are small.
    #[must_use]
    pub fn predict(&self, key: &StageStratificationKey) -> ConformalEtaInterval {
        let min_samples = self.config.sanitized_min_samples();
        let candidates = key.fallback_keys();

        for (candidate_key, scope) in &candidates {
            if let Some(window) = self.strata.get(candidate_key) {
                if window.len() >= min_samples {
                    return compute_split_conformal_interval(window, &self.config, *scope);
                }
            }
        }

        // If any global observations exist (even below min_stratum_samples), prefer empirical
        // bounds with `finite_sample_saturated = true` unless empty.
        let (global_key, _) = &candidates[4];
        if let Some(window) = self.strata.get(global_key) {
            if window.len() >= 2 {
                return compute_split_conformal_interval(
                    window,
                    &self.config,
                    CalibrationScope::GlobalPrior,
                );
            }
        }

        let alpha = self.config.sanitized_alpha();
        let (med, hw) = self.config.sanitized_prior();
        ConformalEtaInterval {
            point_estimate_secs: med,
            lower_bound_secs: (med - hw).max(0.0),
            upper_bound_secs: med + hw,
            quantile_secs: hw,
            alpha,
            coverage_target: (1.0 - alpha).clamp(0.50, 0.999),
            sample_count: 0,
            calibration_scope: CalibrationScope::GlobalPrior,
            finite_sample_saturated: true,
        }
    }
}

/// Evaluates whether an active stage has exceeded its conformal upper bound.
///
/// Strictly advisory: `advisory_only` is always `true` and callers must never terminate active
/// jobs below their configured `timeout_seconds`.
#[must_use]
pub fn evaluate_runtime_anomaly_advisory(
    stage_id: &str,
    elapsed_secs: u64,
    eta: &ConformalEtaInterval,
    timeout_seconds: u64,
) -> Option<RuntimeAnomalyAdvisory> {
    if !eta.upper_bound_secs.is_finite() || (elapsed_secs as f64) <= eta.upper_bound_secs {
        return None;
    }
    let within_timeout = elapsed_secs < timeout_seconds;
    let severity = if within_timeout {
        "warning"
    } else {
        "timeout_exceeded"
    };
    let message = if within_timeout {
        format!(
            "Stage '{}' elapsed {}s exceeds calibrated {:.0}% conformal upper bound ({:.1}s) while remaining within timeout_seconds={}s (advisory only; execution continues)",
            stage_id,
            elapsed_secs,
            eta.coverage_target * 100.0,
            eta.upper_bound_secs,
            timeout_seconds
        )
    } else {
        format!(
            "Stage '{}' elapsed {}s exceeds both conformal upper bound ({:.1}s) and timeout_seconds={}s",
            stage_id, elapsed_secs, eta.upper_bound_secs, timeout_seconds
        )
    };
    Some(RuntimeAnomalyAdvisory {
        stage_id: stage_id.to_string(),
        elapsed_secs,
        upper_bound_secs: eta.upper_bound_secs,
        timeout_seconds,
        exceeds_conformal_upper: true,
        within_timeout,
        advisory_only: true,
        severity: severity.to_string(),
        message,
    })
}

/// Aggregates per-stage conformal ETA intervals into a finite job-level summary bound.
#[must_use]
pub fn aggregate_job_eta(stage_etas: &[ConformalEtaInterval]) -> Option<ConformalEtaInterval> {
    if stage_etas.is_empty() {
        return None;
    }
    let mut point = 0.0_f64;
    let mut lower = 0.0_f64;
    let mut upper = 0.0_f64;
    let mut quantile = 0.0_f64;
    let mut min_samples = u32::MAX;
    let mut saturated = false;
    let mut worst_scope = CalibrationScope::ExactStratum;

    for eta in stage_etas {
        point += eta.point_estimate_secs.max(0.0);
        lower += eta.lower_bound_secs.max(0.0);
        upper += eta.upper_bound_secs.max(0.0);
        quantile += eta.quantile_secs.max(0.0);
        min_samples = min_samples.min(eta.sample_count);
        saturated |= eta.finite_sample_saturated;
        worst_scope = match (worst_scope, eta.calibration_scope) {
            (_, CalibrationScope::GlobalPrior) | (CalibrationScope::GlobalPrior, _) => {
                CalibrationScope::GlobalPrior
            }
            (_, CalibrationScope::StageArchGlobal) | (CalibrationScope::StageArchGlobal, _) => {
                CalibrationScope::StageArchGlobal
            }
            (_, CalibrationScope::RepoStage) | (CalibrationScope::RepoStage, _) => {
                CalibrationScope::RepoStage
            }
            (_, CalibrationScope::RepoStageArch) | (CalibrationScope::RepoStageArch, _) => {
                CalibrationScope::RepoStageArch
            }
            _ => CalibrationScope::ExactStratum,
        };
    }

    let first = &stage_etas[0];
    Some(ConformalEtaInterval {
        point_estimate_secs: point,
        lower_bound_secs: lower.max(0.0),
        upper_bound_secs: upper.max(lower),
        quantile_secs: quantile.max(0.0),
        alpha: first.alpha,
        coverage_target: first.coverage_target,
        sample_count: if min_samples == u32::MAX {
            0
        } else {
            min_samples
        },
        calibration_scope: worst_scope,
        finite_sample_saturated: saturated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic xorshift64 PRNG for Miri-safe synthetic skewed distributions.
    struct XorShift64(u64);
    impl XorShift64 {
        fn next_f64(&mut self) -> f64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            ((x >> 11) as f64) / ((1_u64 << 53) as f64)
        }

        fn next_exponential(&mut self, mean: f64) -> f64 {
            let u = self.next_f64().clamp(1e-6, 1.0 - 1e-6);
            -mean * u.ln()
        }
    }

    #[test]
    fn empirical_coverage_meets_target_on_skewed_exponential_distribution() {
        let alpha = 0.10;
        let mut cal = ConformalDurationCalibrator::new(ConformalConfig {
            alpha,
            window_size: 400,
            min_stratum_samples: 20,
            fallback_prior_median_secs: 60.0,
            fallback_prior_half_width_secs: 180.0,
        });
        let key = StageStratificationKey::new(
            "LMA1980/mu-ci-controller",
            "test-check",
            "riscv64",
            "a100",
        );
        let mut rng = XorShift64(0xC0FF_EE01_2345_6789);

        // Fit on 200 right-skewed exponential stage durations.
        for _ in 0..200 {
            let d = 5.0 + rng.next_exponential(45.0);
            assert!(cal.record_observation(&key, d));
        }

        let eta = cal.predict(&key);
        assert_eq!(eta.calibration_scope, CalibrationScope::ExactStratum);
        assert!(eta.lower_bound_secs.is_finite() && eta.lower_bound_secs >= 0.0);
        assert!(eta.upper_bound_secs.is_finite() && eta.upper_bound_secs >= eta.lower_bound_secs);
        assert!(!eta.finite_sample_saturated);

        let trials: usize = 500;
        let mut covered: usize = 0;
        for _ in 0..trials {
            let d = 5.0 + rng.next_exponential(45.0);
            if d >= eta.lower_bound_secs && d <= eta.upper_bound_secs {
                covered += 1;
            }
        }
        let empirical_coverage = (covered as f64) / (trials as f64);
        assert!(
            empirical_coverage >= (1.0 - alpha) - 0.03,
            "empirical coverage {:.3} fell significantly below target {:.3} (interval [{:.2}, {:.2}])",
            empirical_coverage,
            1.0 - alpha,
            eta.lower_bound_secs,
            eta.upper_bound_secs
        );
    }

    #[test]
    fn hierarchical_fallback_handles_sparse_clusters_and_invalid_inputs() {
        let mut cal = ConformalDurationCalibrator::new(ConformalConfig {
            alpha: 0.15,
            window_size: 100,
            min_stratum_samples: 10,
            fallback_prior_median_secs: 45.0,
            fallback_prior_half_width_secs: 90.0,
        });

        let k_x100 = StageStratificationKey::new("org/repo", "build-check", "riscv64", "x100");
        let k_a100 = StageStratificationKey::new("org/repo", "build-check", "riscv64", "a100");
        let k_other_repo =
            StageStratificationKey::new("org/other", "build-check", "riscv64", "generic");
        let k_unknown = StageStratificationKey::new("org/new", "new-stage", "x86_64", "generic");

        // No samples -> global prior
        let prior = cal.predict(&k_unknown);
        assert_eq!(prior.calibration_scope, CalibrationScope::GlobalPrior);
        assert_eq!(prior.sample_count, 0);
        assert!(prior.finite_sample_saturated);

        // Reject NaN, Inf, and negative durations
        assert!(!cal.record_observation(&k_x100, f64::NAN));
        assert!(!cal.record_observation(&k_x100, f64::INFINITY));
        assert!(!cal.record_observation(&k_x100, -1.5));
        assert_eq!(cal.total_observations(), 0);

        // Populate only x100 stratum with 16 durations
        for i in 0..16_u32 {
            assert!(cal.record_observation(&k_x100, 30.0 + f64::from(i)));
        }
        assert_eq!(
            cal.predict(&k_x100).calibration_scope,
            CalibrationScope::ExactStratum
        );
        assert_eq!(
            cal.predict(&k_a100).calibration_scope,
            CalibrationScope::RepoStageArch
        );
        assert_eq!(
            cal.predict(&k_other_repo).calibration_scope,
            CalibrationScope::StageArchGlobal
        );
        assert_eq!(
            cal.predict(&k_unknown).calibration_scope,
            CalibrationScope::GlobalPrior
        );
    }

    #[test]
    fn anomaly_advisory_flags_above_upper_bound_without_killing_below_timeout() {
        let eta = ConformalEtaInterval {
            point_estimate_secs: 40.0,
            lower_bound_secs: 20.0,
            upper_bound_secs: 60.0,
            quantile_secs: 20.0,
            alpha: 0.10,
            coverage_target: 0.90,
            sample_count: 30,
            calibration_scope: CalibrationScope::ExactStratum,
            finite_sample_saturated: false,
        };

        assert!(evaluate_runtime_anomaly_advisory("build-check", 55, &eta, 900).is_none());
        assert!(evaluate_runtime_anomaly_advisory("build-check", 60, &eta, 900).is_none());

        let advisory = evaluate_runtime_anomaly_advisory("build-check", 75, &eta, 900)
            .expect("expected warning advisory above conformal upper bound");
        assert!(advisory.exceeds_conformal_upper);
        assert!(advisory.within_timeout);
        assert!(advisory.advisory_only);
        assert_eq!(advisory.severity, "warning");
        assert_eq!(advisory.timeout_seconds, 900);
    }

    #[test]
    fn deterministic_tie_handling_produces_identical_bounds() {
        let mut cal = ConformalDurationCalibrator::new(ConformalConfig::default());
        let key = StageStratificationKey::new("org/repo", "fmt-check", "x86_64", "generic");
        for _ in 0..24 {
            cal.record_observation(&key, 12.0);
        }
        let a = cal.predict(&key);
        let b = cal.predict(&key);
        assert_eq!(a, b);
        assert_eq!(a.point_estimate_secs, 12.0);
        assert_eq!(a.lower_bound_secs, 12.0);
        assert_eq!(a.upper_bound_secs, 12.0);
        assert_eq!(a.quantile_secs, 0.0);
    }
}
