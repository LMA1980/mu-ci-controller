//! Combinatorial DAG stage priority scoring and deterministic fallback selection (#303-#306).
//!
//! Strictly enforces single-slot execution per worker node (`ENFORCED_MAX_SLOTS_PER_NODE = 1`)
//! across heterogeneous `riscv64` and `x86_64` worker pools, combines critical-path slack,
//! architecture/cluster affinity, bounded starvation-free aging, and optional pointer/attention
//! scores guarded behind explicit freshness and confidence thresholds.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Hard per-node concurrent stage ceiling enforced by the combinatorial planner.
pub const ENFORCED_MAX_SLOTS_PER_NODE: u32 = 1;

/// Default estimated duration (seconds) when no conformal or historical estimate is supplied.
pub const DEFAULT_STAGE_DURATION_SECS: f64 = 60.0;

/// Hardware-exclusive tags that reserve specialized silicon when non-exclusive stages can run elsewhere.
pub const HW_EXCLUSIVE_TAGS: &[&str] = &[
    "k3",
    "spacemit",
    "x100",
    "a100",
    "native",
    "ground-truth",
    "bench",
    "verification",
];

/// Heterogeneous CPU cluster class advertised by a worker node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CpuCluster {
    X100,
    A100,
    Generic,
}

impl CpuCluster {
    /// Returns the canonical lowercase cluster key used for stratification and telemetry.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::X100 => "x100",
            Self::A100 => "a100",
            Self::Generic => "generic",
        }
    }

    /// Infers the cluster class from worker architecture and capability tags.
    #[must_use]
    pub fn infer(arch: &str, tags: &[String]) -> Self {
        let _ = arch;
        if tags.iter().any(|t| t.eq_ignore_ascii_case("a100")) {
            Self::A100
        } else if tags.iter().any(|t| t.eq_ignore_ascii_case("x100")) {
            Self::X100
        } else {
            Self::Generic
        }
    }
}

/// Snapshot of a worker node's eligibility and affinity metadata for DAG priority scoring.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerSlotCandidate {
    pub node_id: String,
    pub arch: String,
    pub cpu_cluster: CpuCluster,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub toolchains: Vec<String>,
    pub max_slots: u32,
    pub active_slots: u32,
    pub exclusive_locked: bool,
    pub ram_total_mb: u64,
    pub cpu_load_pct: f32,
    pub telemetry_age_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affinity_mask: Option<u32>,
}

/// Representation of a DAG stage node used for critical-path analysis and queue ranking.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DagStageNode {
    pub stage_id: String,
    pub fifo_index: u32,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toolchain: Option<String>,
    #[serde(default)]
    pub depends_on: Vec<String>,
    pub estimated_duration_secs: f64,
    pub wait_secs: u64,
    pub exclusive: bool,
    /// Deterministic priority weight used by the lock-free fallback ordering.
    pub tag_priority: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_cluster: Option<CpuCluster>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub affinity_mask: Option<u32>,
}

/// Optional neural / pointer-attention priority logits emitted by an external or local solver.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NeuralScoreSnapshot {
    #[serde(default)]
    pub scores: BTreeMap<String, f64>,
    pub confidence: f64,
    pub telemetry_age_secs: u64,
    #[serde(default)]
    pub solver_timed_out: bool,
}

/// Tunable policy bounds governing combinatorial scoring, aging, and fallback gating.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SchedulerPolicyConfig {
    pub max_telemetry_age_secs: u64,
    pub min_confidence: f64,
    pub critical_path_weight: f64,
    pub slack_weight: f64,
    pub affinity_bonus: f64,
    pub neural_weight: f64,
    pub aging_boost_per_sec: f64,
    pub max_aging_boost: f64,
    pub hw_exclusive_mismatch_penalty: f64,
}

impl Default for SchedulerPolicyConfig {
    fn default() -> Self {
        Self {
            max_telemetry_age_secs: 30,
            min_confidence: 0.65,
            critical_path_weight: 1.0,
            slack_weight: 0.5,
            affinity_bonus: 25.0,
            neural_weight: 20.0,
            aging_boost_per_sec: 0.25,
            max_aging_boost: 300.0,
            hw_exclusive_mismatch_penalty: 15.0,
        }
    }
}

/// Reason why the planner fell back deterministically to FIFO/tag-priority ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FallbackReason {
    TelemetryStale,
    LowConfidence,
    InvalidScore,
    SolverTimeout,
    MissingSnapshot,
}

impl FallbackReason {
    /// Returns a concise, stable diagnostic string suitable for structured warning logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TelemetryStale => "telemetry_stale",
            Self::LowConfidence => "low_confidence",
            Self::InvalidScore => "invalid_score",
            Self::SolverTimeout => "solver_timeout",
            Self::MissingSnapshot => "missing_snapshot",
        }
    }
}

/// Active ordering mode selected for a scheduling pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SchedulingMode {
    CombinatorialHeuristic,
    CombinatorialWithNeural,
    FallbackFifoTagPriority,
}

/// Computed DAG critical-path and slack telemetry for a single stage.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StageCriticalPathMetrics {
    pub stage_id: String,
    pub earliest_start_secs: f64,
    pub earliest_finish_secs: f64,
    pub latest_start_secs: f64,
    pub slack_secs: f64,
    pub remaining_critical_path_secs: f64,
    pub out_degree: u32,
}

/// Score breakdown for a single ready stage in dispatch order.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ScheduledStageOrder {
    pub stage_id: String,
    pub priority_score: f64,
    pub critical_path_secs: f64,
    pub slack_secs: f64,
    pub aging_boost: f64,
    pub affinity_score: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub neural_score: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preferred_node_id: Option<String>,
    pub mode: SchedulingMode,
}

/// Complete ordered dispatch plan for a set of ready DAG stages.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StagePriorityPlan {
    pub mode: SchedulingMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<FallbackReason>,
    pub ordered_stages: Vec<ScheduledStageOrder>,
    pub enforced_max_slots_per_node: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry_warning: Option<String>,
}

/// Single-slot assignment emitted by the combinatorial planner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageAssignment {
    pub stage_id: String,
    pub node_id: String,
    pub slot_index: u32,
    pub mode: SchedulingMode,
}

/// Summary metrics captured from a deterministic DAG scheduling replay simulation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayMetrics {
    pub makespan_secs: u64,
    pub max_concurrent_per_node_observed: u32,
    pub dependency_violations: u32,
    pub tag_violations: u32,
    pub dispatch_order: Vec<String>,
    pub fallback_invocations: u32,
}

fn sanitize_duration(duration_secs: f64) -> f64 {
    if duration_secs.is_finite() && duration_secs >= 0.0 {
        duration_secs
    } else {
        DEFAULT_STAGE_DURATION_SECS
    }
}

/// Computes a deterministic fallback priority score from required stage tags.
///
/// More constrained stages (explicit architecture, cluster, or hardware-exclusive tags)
/// sort ahead of unconstrained stages when ties occur under FIFO/tag-priority fallback.
#[must_use]
pub fn compute_default_tag_priority(tags: &[String], exclusive: bool) -> u32 {
    let mut score: u32 = u32::from(exclusive).saturating_mul(20);
    for tag in tags {
        let lower = tag.trim().to_ascii_lowercase();
        if HW_EXCLUSIVE_TAGS.contains(&lower.as_str()) {
            score = score.saturating_add(10);
        } else if matches!(
            lower.as_str(),
            "riscv64" | "x86_64" | "aarch64" | "arm64" | "miri"
        ) {
            score = score.saturating_add(6);
        } else if lower != "default" && !lower.is_empty() {
            score = score.saturating_add(2);
        }
    }
    score
}

/// Computes the bounded starvation-prevention aging boost for a waiting stage.
#[must_use]
pub fn compute_bounded_aging_boost(wait_secs: u64, policy: &SchedulerPolicyConfig) -> f64 {
    let rate = if policy.aging_boost_per_sec.is_finite() && policy.aging_boost_per_sec >= 0.0 {
        policy.aging_boost_per_sec
    } else {
        0.0
    };
    let cap = if policy.max_aging_boost.is_finite() && policy.max_aging_boost >= 0.0 {
        policy.max_aging_boost
    } else {
        0.0
    };
    (wait_secs as f64 * rate).clamp(0.0, cap)
}

/// Computes DAG forward/backward critical-path metrics (EST, EFT, LST, slack, bottom-level).
///
/// Handles disconnected graphs and gracefully degrades on cyclic dependencies without panicking.
#[must_use]
pub fn compute_critical_paths(
    all_stages: &[DagStageNode],
) -> BTreeMap<String, StageCriticalPathMetrics> {
    let mut by_id: BTreeMap<&str, &DagStageNode> = BTreeMap::new();
    for stage in all_stages {
        by_id.insert(stage.stage_id.as_str(), stage);
    }

    let mut in_degree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut successors: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for stage in all_stages {
        let id = stage.stage_id.as_str();
        in_degree.entry(id).or_insert(0);
        successors.entry(id).or_default();
        for dep in &stage.depends_on {
            if by_id.contains_key(dep.as_str()) && dep.as_str() != id {
                successors.entry(dep.as_str()).or_default().push(id);
                *in_degree.entry(id).or_insert(0) += 1;
            }
        }
    }

    for succs in successors.values_mut() {
        succs.sort_unstable();
        succs.dedup();
    }

    let mut queue: VecDeque<&str> = in_degree
        .iter()
        .filter_map(|(&id, &deg)| (deg == 0).then_some(id))
        .collect();
    let mut topo_order: Vec<&str> = Vec::with_capacity(all_stages.len());
    let mut remaining_in = in_degree.clone();

    while let Some(id) = queue.pop_front() {
        topo_order.push(id);
        if let Some(succs) = successors.get(id) {
            for &succ in succs {
                if let Some(deg) = remaining_in.get_mut(succ) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        queue.push_back(succ);
                    }
                }
            }
        }
    }

    let mut est: BTreeMap<&str, f64> = BTreeMap::new();
    let mut eft: BTreeMap<&str, f64> = BTreeMap::new();
    for stage in all_stages {
        let id = stage.stage_id.as_str();
        let dur = sanitize_duration(stage.estimated_duration_secs);
        est.insert(id, 0.0);
        eft.insert(id, dur);
    }

    for &id in &topo_order {
        let dur = sanitize_duration(by_id[id].estimated_duration_secs);
        let start = *est.get(id).unwrap_or(&0.0);
        let finish = start + dur;
        eft.insert(id, finish);
        if let Some(succs) = successors.get(id) {
            for &succ in succs {
                let entry = est.entry(succ).or_insert(0.0);
                if finish > *entry {
                    *entry = finish;
                }
            }
        }
    }

    let makespan = eft.values().copied().fold(0.0_f64, f64::max);

    let mut lft: BTreeMap<&str, f64> = BTreeMap::new();
    let mut lst: BTreeMap<&str, f64> = BTreeMap::new();
    let mut b_level: BTreeMap<&str, f64> = BTreeMap::new();

    for stage in all_stages {
        let id = stage.stage_id.as_str();
        let dur = sanitize_duration(stage.estimated_duration_secs);
        lft.insert(id, makespan);
        lst.insert(id, (makespan - dur).max(0.0));
        b_level.insert(id, dur);
    }

    for &id in topo_order.iter().rev() {
        let dur = sanitize_duration(by_id[id].estimated_duration_secs);
        let succs = successors.get(id).map(Vec::as_slice).unwrap_or(&[]);
        let (latest_finish, max_succ_bl) = if succs.is_empty() {
            (makespan, 0.0)
        } else {
            let mut min_lst = makespan;
            let mut max_bl = 0.0_f64;
            for &succ in succs {
                let succ_lst = *lst.get(succ).unwrap_or(&makespan);
                if succ_lst < min_lst {
                    min_lst = succ_lst;
                }
                let succ_bl = *b_level.get(succ).unwrap_or(&0.0);
                if succ_bl > max_bl {
                    max_bl = succ_bl;
                }
            }
            (min_lst, max_bl)
        };
        let latest_start = (latest_finish - dur).max(0.0);
        lft.insert(id, latest_finish);
        lst.insert(id, latest_start);
        b_level.insert(id, dur + max_succ_bl);
    }

    let mut metrics = BTreeMap::new();
    for stage in all_stages {
        let id = stage.stage_id.as_str();
        let earliest_start_secs = *est.get(id).unwrap_or(&0.0);
        let earliest_finish_secs = *eft.get(id).unwrap_or(&0.0);
        let latest_start_secs = *lst.get(id).unwrap_or(&0.0);
        let slack_secs = (latest_start_secs - earliest_start_secs).max(0.0);
        let remaining_critical_path_secs = *b_level.get(id).unwrap_or(&0.0);
        let out_degree = successors
            .get(id)
            .map(|s| u32::try_from(s.len()).unwrap_or(u32::MAX))
            .unwrap_or(0);
        metrics.insert(
            stage.stage_id.clone(),
            StageCriticalPathMetrics {
                stage_id: stage.stage_id.clone(),
                earliest_start_secs,
                earliest_finish_secs,
                latest_start_secs,
                slack_secs,
                remaining_critical_path_secs,
                out_degree,
            },
        );
    }

    metrics
}

/// Validates a neural/pointer-attention score snapshot strictly without locks or side effects.
pub fn validate_neural_snapshot(
    snapshot: Option<&NeuralScoreSnapshot>,
    ready_stage_ids: &[&str],
    policy: &SchedulerPolicyConfig,
) -> Result<(), FallbackReason> {
    let Some(snap) = snapshot else {
        return Err(FallbackReason::MissingSnapshot);
    };
    if snap.solver_timed_out {
        return Err(FallbackReason::SolverTimeout);
    }
    if snap.telemetry_age_secs > policy.max_telemetry_age_secs {
        return Err(FallbackReason::TelemetryStale);
    }
    if !snap.confidence.is_finite() || snap.confidence < 0.0 || snap.confidence > 1.0 {
        return Err(FallbackReason::InvalidScore);
    }
    if snap.confidence < policy.min_confidence {
        return Err(FallbackReason::LowConfidence);
    }
    for value in snap.scores.values() {
        if !value.is_finite() {
            return Err(FallbackReason::InvalidScore);
        }
    }
    for stage_id in ready_stage_ids {
        if let Some(score) = snap.scores.get(*stage_id) {
            if !score.is_finite() {
                return Err(FallbackReason::InvalidScore);
            }
        }
    }
    Ok(())
}

/// Checks whether a worker satisfies hard constraints (tags, toolchain, affinity mask, and
/// strict `max_slots = 1` isolation).
#[must_use]
pub fn worker_matches_stage_hard_constraints(
    stage: &DagStageNode,
    worker: &WorkerSlotCandidate,
) -> bool {
    let effective_limit = worker.max_slots.min(ENFORCED_MAX_SLOTS_PER_NODE);
    if worker.exclusive_locked || worker.active_slots >= effective_limit {
        return false;
    }
    if let Some(ref req_tc) = stage.toolchain {
        if !worker.toolchains.iter().any(|t| t == req_tc) {
            return false;
        }
    }
    if let (Some(stage_mask), Some(worker_mask)) = (stage.affinity_mask, worker.affinity_mask) {
        if (stage_mask & worker_mask) == 0 {
            return false;
        }
    }
    stage.tags.is_empty()
        || stage
            .tags
            .iter()
            .all(|req| req == "default" || worker.tags.iter().any(|t| t.eq_ignore_ascii_case(req)))
}

/// Computes a finite affinity score pairing a stage with a candidate worker slot.
#[must_use]
pub fn worker_affinity_score(
    stage: &DagStageNode,
    worker: &WorkerSlotCandidate,
    policy: &SchedulerPolicyConfig,
) -> f64 {
    let mut score = 0.0;
    let bonus = if policy.affinity_bonus.is_finite() {
        policy.affinity_bonus.max(0.0)
    } else {
        0.0
    };
    let penalty = if policy.hw_exclusive_mismatch_penalty.is_finite() {
        policy.hw_exclusive_mismatch_penalty.max(0.0)
    } else {
        0.0
    };

    if let Some(ref pref_arch) = stage.preferred_arch {
        if worker.arch.eq_ignore_ascii_case(pref_arch) {
            score += bonus;
        }
    }
    if let Some(pref_cluster) = stage.preferred_cluster {
        if worker.cpu_cluster == pref_cluster {
            score += bonus;
        }
    }
    if let (Some(stage_mask), Some(worker_mask)) = (stage.affinity_mask, worker.affinity_mask) {
        if (stage_mask & worker_mask) != 0 {
            score += bonus * 0.5;
        }
    }

    let stage_requests_hw = stage.tags.iter().any(|t| {
        let lower = t.to_ascii_lowercase();
        HW_EXCLUSIVE_TAGS.contains(&lower.as_str())
    });
    let worker_is_hw = worker.tags.iter().any(|t| {
        let lower = t.to_ascii_lowercase();
        HW_EXCLUSIVE_TAGS.contains(&lower.as_str())
    });
    if !stage_requests_hw && worker_is_hw {
        score -= penalty;
    }

    let load = if worker.cpu_load_pct.is_finite() {
        f64::from(worker.cpu_load_pct.clamp(0.0, 100.0))
    } else {
        0.0
    };
    score - (load * 0.01)
}

/// Strictly lock-free, side-effect-free deterministic fallback ordering (`tag_priority DESC`,
/// `fifo_index ASC`, `stage_id ASC`).
#[must_use]
pub fn fallback_fifo_tag_order(ready_stages: &[&DagStageNode]) -> Vec<ScheduledStageOrder> {
    let mut sorted: Vec<&DagStageNode> = ready_stages.to_vec();
    sorted.sort_by(|a, b| {
        b.tag_priority
            .cmp(&a.tag_priority)
            .then_with(|| a.fifo_index.cmp(&b.fifo_index))
            .then_with(|| a.stage_id.cmp(&b.stage_id))
    });
    sorted
        .into_iter()
        .map(|stage| ScheduledStageOrder {
            stage_id: stage.stage_id.clone(),
            priority_score: f64::from(stage.tag_priority),
            critical_path_secs: sanitize_duration(stage.estimated_duration_secs),
            slack_secs: 0.0,
            aging_boost: 0.0,
            affinity_score: 0.0,
            neural_score: None,
            preferred_node_id: None,
            mode: SchedulingMode::FallbackFifoTagPriority,
        })
        .collect()
}

/// Ranks ready DAG stages using critical-path slack, architecture/cluster affinity, bounded
/// aging, and optional freshness-/confidence-guarded neural pointer scores.
///
/// Always falls back deterministically to FIFO/tag-priority ordering when a neural snapshot is
/// stale, timed out, below confidence threshold, contains non-finite values, or when all
/// candidate workers report stale telemetry.
#[must_use]
pub fn rank_ready_stages(
    all_stages: &[DagStageNode],
    ready_stage_ids: &[String],
    workers: &[WorkerSlotCandidate],
    neural: Option<&NeuralScoreSnapshot>,
    policy: &SchedulerPolicyConfig,
) -> StagePriorityPlan {
    let by_id: BTreeMap<&str, &DagStageNode> = all_stages
        .iter()
        .map(|s| (s.stage_id.as_str(), s))
        .collect();
    let ready_nodes: Vec<&DagStageNode> = ready_stage_ids
        .iter()
        .filter_map(|id| by_id.get(id.as_str()).copied())
        .collect();

    if ready_nodes.is_empty() {
        return StagePriorityPlan {
            mode: SchedulingMode::CombinatorialHeuristic,
            fallback_reason: None,
            ordered_stages: Vec::new(),
            enforced_max_slots_per_node: ENFORCED_MAX_SLOTS_PER_NODE,
            telemetry_warning: None,
        };
    }

    let ready_refs: Vec<&str> = ready_nodes.iter().map(|s| s.stage_id.as_str()).collect();

    // Check worker telemetry freshness if workers are present.
    let all_workers_stale = !workers.is_empty()
        && workers
            .iter()
            .all(|w| w.telemetry_age_secs > policy.max_telemetry_age_secs);
    if all_workers_stale {
        let warning = format!(
            "DAG scheduler fallback active (reason={}): all {} worker telemetry samples exceed max_telemetry_age_secs={}s",
            FallbackReason::TelemetryStale.as_str(),
            workers.len(),
            policy.max_telemetry_age_secs
        );
        return StagePriorityPlan {
            mode: SchedulingMode::FallbackFifoTagPriority,
            fallback_reason: Some(FallbackReason::TelemetryStale),
            ordered_stages: fallback_fifo_tag_order(&ready_nodes),
            enforced_max_slots_per_node: ENFORCED_MAX_SLOTS_PER_NODE,
            telemetry_warning: Some(warning),
        };
    }

    let (mode, use_neural) = match neural {
        Some(snap) => match validate_neural_snapshot(Some(snap), &ready_refs, policy) {
            Ok(()) => (SchedulingMode::CombinatorialWithNeural, true),
            Err(reason) => {
                let warning = format!(
                    "DAG scheduler fallback active (reason={}): confidence={:.3} min_confidence={:.3} telemetry_age_secs={} max_age_secs={} timed_out={}",
                    reason.as_str(),
                    snap.confidence,
                    policy.min_confidence,
                    snap.telemetry_age_secs,
                    policy.max_telemetry_age_secs,
                    snap.solver_timed_out
                );
                return StagePriorityPlan {
                    mode: SchedulingMode::FallbackFifoTagPriority,
                    fallback_reason: Some(reason),
                    ordered_stages: fallback_fifo_tag_order(&ready_nodes),
                    enforced_max_slots_per_node: ENFORCED_MAX_SLOTS_PER_NODE,
                    telemetry_warning: Some(warning),
                };
            }
        },
        None => (SchedulingMode::CombinatorialHeuristic, false),
    };

    let cp_metrics = compute_critical_paths(all_stages);
    let max_slack = cp_metrics
        .values()
        .map(|m| m.slack_secs)
        .fold(0.0_f64, f64::max);

    let mut ordered: Vec<(ScheduledStageOrder, u32)> = Vec::with_capacity(ready_nodes.len());

    for stage in &ready_nodes {
        let cp = cp_metrics.get(&stage.stage_id);
        let critical_path_secs = cp
            .map(|m| m.remaining_critical_path_secs)
            .unwrap_or_else(|| sanitize_duration(stage.estimated_duration_secs));
        let slack_secs = cp.map(|m| m.slack_secs).unwrap_or(0.0);
        let slack_urgency = (max_slack - slack_secs).max(0.0);
        let aging_boost = compute_bounded_aging_boost(stage.wait_secs, policy);

        // Select best eligible worker for affinity scoring (respecting max_slots = 1).
        let mut best_worker: Option<(&str, f64)> = None;
        for worker in workers {
            if worker.telemetry_age_secs > policy.max_telemetry_age_secs {
                continue;
            }
            if !worker_matches_stage_hard_constraints(stage, worker) {
                continue;
            }
            let aff = worker_affinity_score(stage, worker, policy);
            let is_better = match best_worker {
                None => true,
                Some((best_id, best_aff)) => {
                    aff.total_cmp(&best_aff).is_gt()
                        || (aff.total_cmp(&best_aff).is_eq() && worker.node_id.as_str() < best_id)
                }
            };
            if is_better {
                best_worker = Some((worker.node_id.as_str(), aff));
            }
        }

        // Slightly prioritize constrained stages (fewer eligible workers) to avoid head-of-line blocking.
        let eligible_count = workers
            .iter()
            .filter(|w| {
                w.telemetry_age_secs <= policy.max_telemetry_age_secs
                    && worker_matches_stage_hard_constraints(stage, w)
            })
            .count();
        let scarcity_bonus = if eligible_count == 1 {
            policy.affinity_bonus * 0.5
        } else {
            0.0
        };

        let (preferred_node_id, affinity_score) = match best_worker {
            Some((id, aff)) => (Some(id.to_string()), aff),
            None => (None, 0.0),
        };

        let neural_score = if use_neural {
            neural
                .and_then(|snap| snap.scores.get(&stage.stage_id).copied())
                .filter(|v| v.is_finite())
        } else {
            None
        };

        let cp_weight = if policy.critical_path_weight.is_finite() {
            policy.critical_path_weight.max(0.0)
        } else {
            1.0
        };
        let sl_weight = if policy.slack_weight.is_finite() {
            policy.slack_weight.max(0.0)
        } else {
            0.0
        };
        let nn_weight = if policy.neural_weight.is_finite() {
            policy.neural_weight.max(0.0)
        } else {
            0.0
        };

        let neural_term = neural_score
            .map(|s| s.clamp(-10.0, 10.0) * nn_weight)
            .unwrap_or(0.0);

        let raw_score = critical_path_secs * cp_weight
            + slack_urgency * sl_weight
            + affinity_score
            + scarcity_bonus
            + aging_boost
            + f64::from(stage.tag_priority) * 0.1
            + neural_term;
        let priority_score = if raw_score.is_finite() {
            raw_score
        } else {
            0.0
        };

        ordered.push((
            ScheduledStageOrder {
                stage_id: stage.stage_id.clone(),
                priority_score,
                critical_path_secs,
                slack_secs,
                aging_boost,
                affinity_score,
                neural_score,
                preferred_node_id,
                mode,
            },
            stage.fifo_index,
        ));
    }

    ordered.sort_by(|(a, a_fifo), (b, b_fifo)| {
        b.priority_score
            .total_cmp(&a.priority_score)
            .then_with(|| a_fifo.cmp(b_fifo))
            .then_with(|| a.stage_id.cmp(&b.stage_id))
    });

    StagePriorityPlan {
        mode,
        fallback_reason: None,
        ordered_stages: ordered.into_iter().map(|(item, _)| item).collect(),
        enforced_max_slots_per_node: ENFORCED_MAX_SLOTS_PER_NODE,
        telemetry_warning: None,
    }
}

/// Greedily matches ranked ready stages to idle worker slots, strictly enforcing `max_slots = 1`
/// per node (`slot_index == 0`).
#[must_use]
pub fn assign_ready_stages_single_slot(
    all_stages: &[DagStageNode],
    ready_stage_ids: &[String],
    workers: &[WorkerSlotCandidate],
    neural: Option<&NeuralScoreSnapshot>,
    policy: &SchedulerPolicyConfig,
) -> (Vec<StageAssignment>, StagePriorityPlan) {
    let plan = rank_ready_stages(all_stages, ready_stage_ids, workers, neural, policy);
    let stage_by_id: BTreeMap<&str, &DagStageNode> = all_stages
        .iter()
        .map(|s| (s.stage_id.as_str(), s))
        .collect();

    let mut assigned_nodes: BTreeSet<String> = BTreeSet::new();
    let mut assignments: Vec<StageAssignment> = Vec::new();

    for entry in &plan.ordered_stages {
        let Some(stage) = stage_by_id.get(entry.stage_id.as_str()) else {
            continue;
        };

        let mut best_candidate: Option<(&WorkerSlotCandidate, f64)> = None;
        for worker in workers {
            if assigned_nodes.contains(&worker.node_id) {
                continue;
            }
            if !worker_matches_stage_hard_constraints(stage, worker) {
                continue;
            }
            let aff = worker_affinity_score(stage, worker, policy);
            let is_better = match best_candidate {
                None => true,
                Some((best_w, best_aff)) => {
                    aff.total_cmp(&best_aff).is_gt()
                        || (aff.total_cmp(&best_aff).is_eq() && worker.node_id < best_w.node_id)
                }
            };
            if is_better {
                best_candidate = Some((worker, aff));
            }
        }

        if let Some((worker, _)) = best_candidate {
            assigned_nodes.insert(worker.node_id.clone());
            assignments.push(StageAssignment {
                stage_id: stage.stage_id.clone(),
                node_id: worker.node_id.clone(),
                slot_index: 0,
                mode: plan.mode,
            });
        }
    }

    (assignments, plan)
}

/// Deterministic discrete-event replay harness comparing baseline FIFO against combinatorial
/// critical-path + affinity scheduling while checking dependency legality, tag legality, and
/// `max_slots = 1` invariance.
#[must_use]
pub fn simulate_dag_replay(
    stages: &[DagStageNode],
    workers: &[WorkerSlotCandidate],
    neural: Option<&NeuralScoreSnapshot>,
    policy: &SchedulerPolicyConfig,
    use_fifo_baseline: bool,
) -> ReplayMetrics {
    let mut completed: BTreeSet<String> = BTreeSet::new();
    let mut running: BTreeMap<String, (String, u64)> = BTreeMap::new(); // stage_id -> (node_id, finish_time)
    let mut node_active: BTreeMap<String, u32> =
        workers.iter().map(|w| (w.node_id.clone(), 0)).collect();
    let stage_by_id: BTreeMap<&str, &DagStageNode> =
        stages.iter().map(|s| (s.stage_id.as_str(), s)).collect();
    let worker_by_id: BTreeMap<&str, &WorkerSlotCandidate> =
        workers.iter().map(|w| (w.node_id.as_str(), w)).collect();

    let mut now: u64 = 0;
    let mut max_concurrent_observed: u32 = 0;
    let mut dependency_violations: u32 = 0;
    let mut tag_violations: u32 = 0;
    let mut fallback_invocations: u32 = 0;
    let mut dispatch_order: Vec<String> = Vec::with_capacity(stages.len());

    // Bounded safety iteration count prevents infinite loops on unsatisfiable traces.
    let max_steps = stages.len().saturating_mul(4).saturating_add(16);
    for _ in 0..max_steps {
        if completed.len() == stages.len() {
            break;
        }

        let mut ready_ids: Vec<String> = stages
            .iter()
            .filter(|s| {
                !completed.contains(&s.stage_id)
                    && !running.contains_key(&s.stage_id)
                    && s.depends_on.iter().all(|d| completed.contains(d))
            })
            .map(|s| s.stage_id.clone())
            .collect();

        if use_fifo_baseline {
            ready_ids.sort_by_key(|id| (stage_by_id[id.as_str()].fifo_index, id.clone()));
            let mut busy_now: BTreeSet<String> = node_active
                .iter()
                .filter_map(|(nid, &cnt)| (cnt > 0).then_some(nid.clone()))
                .collect();
            for stage_id in &ready_ids {
                let stage = stage_by_id[stage_id.as_str()];
                let chosen = workers.iter().find(|w| {
                    !busy_now.contains(&w.node_id)
                        && worker_matches_stage_hard_constraints(stage, w)
                });
                if let Some(worker) = chosen {
                    if !stage.depends_on.iter().all(|d| completed.contains(d)) {
                        dependency_violations = dependency_violations.saturating_add(1);
                    }
                    if !worker_matches_stage_hard_constraints(stage, worker) {
                        tag_violations = tag_violations.saturating_add(1);
                    }
                    let dur = sanitize_duration(stage.estimated_duration_secs).ceil() as u64;
                    let cnt = node_active.entry(worker.node_id.clone()).or_insert(0);
                    *cnt = cnt.saturating_add(1);
                    max_concurrent_observed = max_concurrent_observed.max(*cnt);
                    busy_now.insert(worker.node_id.clone());
                    running.insert(stage_id.clone(), (worker.node_id.clone(), now + dur.max(1)));
                    dispatch_order.push(stage_id.clone());
                }
            }
        } else {
            let live_workers: Vec<WorkerSlotCandidate> = workers
                .iter()
                .map(|w| {
                    let mut clone = w.clone();
                    clone.active_slots = *node_active.get(&w.node_id).unwrap_or(&0);
                    clone
                })
                .collect();
            let (assignments, plan) =
                assign_ready_stages_single_slot(stages, &ready_ids, &live_workers, neural, policy);
            if plan.fallback_reason.is_some() {
                fallback_invocations = fallback_invocations.saturating_add(1);
            }
            for assignment in assignments {
                let stage = stage_by_id[assignment.stage_id.as_str()];
                let worker = worker_by_id[assignment.node_id.as_str()];
                if !stage.depends_on.iter().all(|d| completed.contains(d)) {
                    dependency_violations = dependency_violations.saturating_add(1);
                }
                if !worker.tags.is_empty()
                    && !stage.tags.iter().all(|req| {
                        req == "default" || worker.tags.iter().any(|t| t.eq_ignore_ascii_case(req))
                    })
                {
                    tag_violations = tag_violations.saturating_add(1);
                }
                let dur = sanitize_duration(stage.estimated_duration_secs).ceil() as u64;
                let cnt = node_active.entry(assignment.node_id.clone()).or_insert(0);
                *cnt = cnt.saturating_add(1);
                max_concurrent_observed = max_concurrent_observed.max(*cnt);
                running.insert(
                    assignment.stage_id.clone(),
                    (assignment.node_id, now + dur.max(1)),
                );
                dispatch_order.push(assignment.stage_id);
            }
        }

        let Some(next_finish) = running.values().map(|(_, fin)| *fin).min() else {
            break;
        };
        now = next_finish;
        let finished: Vec<(String, String)> = running
            .iter()
            .filter_map(|(sid, (nid, fin))| (*fin <= now).then_some((sid.clone(), nid.clone())))
            .collect();
        for (sid, nid) in finished {
            running.remove(&sid);
            completed.insert(sid);
            if let Some(cnt) = node_active.get_mut(&nid) {
                *cnt = cnt.saturating_sub(1);
            }
        }
    }

    ReplayMetrics {
        makespan_secs: now,
        max_concurrent_per_node_observed: max_concurrent_observed,
        dependency_violations,
        tag_violations,
        dispatch_order,
        fallback_invocations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn worker(
        node_id: &str,
        arch: &str,
        cluster: CpuCluster,
        tags: &[&str],
        max_slots: u32,
    ) -> WorkerSlotCandidate {
        WorkerSlotCandidate {
            node_id: node_id.to_string(),
            arch: arch.to_string(),
            cpu_cluster: cluster,
            tags: tags.iter().map(|s| s.to_string()).collect(),
            toolchains: vec!["stable".to_string()],
            max_slots,
            active_slots: 0,
            exclusive_locked: false,
            ram_total_mb: 16384,
            cpu_load_pct: 10.0,
            telemetry_age_secs: 2,
            affinity_mask: match cluster {
                CpuCluster::X100 => Some(0x00FF),
                CpuCluster::A100 => Some(0xFF00),
                CpuCluster::Generic => Some(0xFFFF),
            },
        }
    }

    fn stage(
        id: &str,
        fifo: u32,
        dur: f64,
        deps: &[&str],
        tags: &[&str],
        pref_arch: Option<&str>,
    ) -> DagStageNode {
        let tag_vec: Vec<String> = tags.iter().map(|s| s.to_string()).collect();
        DagStageNode {
            stage_id: id.to_string(),
            fifo_index: fifo,
            tag_priority: compute_default_tag_priority(&tag_vec, false),
            tags: tag_vec,
            toolchain: None,
            depends_on: deps.iter().map(|s| s.to_string()).collect(),
            estimated_duration_secs: dur,
            wait_secs: 0,
            exclusive: false,
            preferred_arch: pref_arch.map(str::to_string),
            preferred_cluster: None,
            affinity_mask: None,
        }
    }

    #[test]
    fn critical_path_scorer_reduces_makespan_and_enforces_single_slot() {
        let workers = vec![
            worker(
                "worker-x86-a",
                "x86_64",
                CpuCluster::Generic,
                &["build", "test", "x86_64"],
                4, // Intentionally advertise > 1 to prove planner strictly clamps to 1
            ),
            worker(
                "worker-riscv64-a",
                "riscv64",
                CpuCluster::X100,
                &["build", "test", "riscv64", "x100"],
                2,
            ),
        ];

        // Two short leaf tasks queued ahead of a long critical-path chain:
        // FIFO launches both short tasks first, delaying the 100s -> 80s chain.
        let stages = vec![
            stage("short-a", 0, 20.0, &[], &["build"], None),
            stage("short-b", 1, 20.0, &[], &["build"], None),
            stage("long-root", 2, 100.0, &[], &["build"], Some("x86_64")),
            stage(
                "long-tail",
                3,
                80.0,
                &["long-root"],
                &["test"],
                Some("riscv64"),
            ),
        ];
        let policy = SchedulerPolicyConfig::default();

        let fifo = simulate_dag_replay(&stages, &workers, None, &policy, true);
        let cp = simulate_dag_replay(&stages, &workers, None, &policy, false);

        assert_eq!(fifo.dependency_violations, 0);
        assert_eq!(fifo.tag_violations, 0);
        assert_eq!(cp.dependency_violations, 0);
        assert_eq!(cp.tag_violations, 0);
        assert!(fifo.max_concurrent_per_node_observed <= ENFORCED_MAX_SLOTS_PER_NODE);
        assert!(cp.max_concurrent_per_node_observed <= ENFORCED_MAX_SLOTS_PER_NODE);
        assert!(
            cp.makespan_secs < fifo.makespan_secs,
            "critical-path makespan ({}s) should beat FIFO ({}s)",
            cp.makespan_secs,
            fifo.makespan_secs
        );
        assert_eq!(cp.dispatch_order[0], "long-root");
    }

    #[test]
    fn bounded_aging_prevents_starvation_of_short_waiting_stage() {
        let workers = vec![worker(
            "worker-x86-a",
            "x86_64",
            CpuCluster::Generic,
            &["build"],
            1,
        )];
        let mut short_waiting = stage("short-old", 0, 10.0, &[], &["build"], None);
        short_waiting.wait_secs = 10_000; // Capped at max_aging_boost = 300.0
        let long_new = stage("long-new", 1, 120.0, &[], &["build"], None);
        let stages = vec![short_waiting, long_new];
        let policy = SchedulerPolicyConfig::default();

        let plan = rank_ready_stages(
            &stages,
            &["short-old".to_string(), "long-new".to_string()],
            &workers,
            None,
            &policy,
        );
        assert_eq!(plan.ordered_stages[0].stage_id, "short-old");
        assert_eq!(plan.ordered_stages[0].aging_boost, policy.max_aging_boost);
        assert_eq!(plan.enforced_max_slots_per_node, 1);
    }

    #[test]
    fn neural_fault_injection_triggers_deterministic_fifo_tag_fallback() {
        let workers = vec![worker(
            "worker-riscv64-a",
            "riscv64",
            CpuCluster::A100,
            &["build", "a100", "riscv64"],
            1,
        )];
        let stages = vec![
            stage("generic-first", 0, 50.0, &[], &["build"], None),
            stage("hw-second", 1, 10.0, &[], &["build", "a100"], None),
        ];
        let ready = vec!["generic-first".to_string(), "hw-second".to_string()];
        let policy = SchedulerPolicyConfig::default();

        // 1. Stale telemetry
        let stale = NeuralScoreSnapshot {
            scores: BTreeMap::from([("generic-first".to_string(), 9.0)]),
            confidence: 0.95,
            telemetry_age_secs: 120,
            solver_timed_out: false,
        };
        let p_stale = rank_ready_stages(&stages, &ready, &workers, Some(&stale), &policy);
        assert_eq!(p_stale.mode, SchedulingMode::FallbackFifoTagPriority);
        assert_eq!(
            p_stale.fallback_reason,
            Some(FallbackReason::TelemetryStale)
        );
        assert!(p_stale.telemetry_warning.is_some());
        assert_eq!(p_stale.ordered_stages[0].stage_id, "hw-second");

        // 2. NaN score
        let nan_snap = NeuralScoreSnapshot {
            scores: BTreeMap::from([("generic-first".to_string(), f64::NAN)]),
            confidence: 0.95,
            telemetry_age_secs: 1,
            solver_timed_out: false,
        };
        let p_nan = rank_ready_stages(&stages, &ready, &workers, Some(&nan_snap), &policy);
        assert_eq!(p_nan.mode, SchedulingMode::FallbackFifoTagPriority);
        assert_eq!(p_nan.fallback_reason, Some(FallbackReason::InvalidScore));

        // 3. Solver timeout
        let timeout_snap = NeuralScoreSnapshot {
            scores: BTreeMap::from([("generic-first".to_string(), 5.0)]),
            confidence: 0.95,
            telemetry_age_secs: 1,
            solver_timed_out: true,
        };
        let p_to = rank_ready_stages(&stages, &ready, &workers, Some(&timeout_snap), &policy);
        assert_eq!(p_to.mode, SchedulingMode::FallbackFifoTagPriority);
        assert_eq!(p_to.fallback_reason, Some(FallbackReason::SolverTimeout));

        // 4. Low confidence
        let low_conf = NeuralScoreSnapshot {
            scores: BTreeMap::from([("generic-first".to_string(), 5.0)]),
            confidence: 0.25,
            telemetry_age_secs: 1,
            solver_timed_out: false,
        };
        let p_lc = rank_ready_stages(&stages, &ready, &workers, Some(&low_conf), &policy);
        assert_eq!(p_lc.mode, SchedulingMode::FallbackFifoTagPriority);
        assert_eq!(p_lc.fallback_reason, Some(FallbackReason::LowConfidence));

        // 5. Valid snapshot applies neural weighting
        let valid = NeuralScoreSnapshot {
            scores: BTreeMap::from([
                ("generic-first".to_string(), 8.0),
                ("hw-second".to_string(), 0.0),
            ]),
            confidence: 0.92,
            telemetry_age_secs: 1,
            solver_timed_out: false,
        };
        let p_ok = rank_ready_stages(&stages, &ready, &workers, Some(&valid), &policy);
        assert_eq!(p_ok.mode, SchedulingMode::CombinatorialWithNeural);
        assert!(p_ok.fallback_reason.is_none());
        assert_eq!(p_ok.ordered_stages[0].stage_id, "generic-first");
    }

    #[test]
    fn valid_assignments_never_exceed_one_slot_per_node() {
        let workers = vec![
            worker("node-a", "x86_64", CpuCluster::Generic, &["build"], 8),
            worker("node-b", "riscv64", CpuCluster::X100, &["build"], 4),
        ];
        let stages = vec![
            stage("s1", 0, 30.0, &[], &["build"], None),
            stage("s2", 1, 25.0, &[], &["build"], None),
            stage("s3", 2, 20.0, &[], &["build"], None),
        ];
        let ready = vec!["s1".to_string(), "s2".to_string(), "s3".to_string()];
        let (assignments, plan) = assign_ready_stages_single_slot(
            &stages,
            &ready,
            &workers,
            None,
            &SchedulerPolicyConfig::default(),
        );
        assert_eq!(plan.enforced_max_slots_per_node, 1);
        assert_eq!(assignments.len(), 2);
        let mut seen = BTreeSet::new();
        for a in assignments {
            assert_eq!(a.slot_index, 0);
            assert!(seen.insert(a.node_id), "duplicate node assignment");
        }
    }

    #[test]
    fn affinity_mask_prevents_illegal_cross_cluster_dispatch() {
        let workers = vec![
            worker("node-x100", "riscv64", CpuCluster::X100, &["riscv64"], 1),
            worker("node-a100", "riscv64", CpuCluster::A100, &["riscv64"], 1),
        ];
        let mut a100_stage = stage("matrix-bench", 0, 45.0, &[], &["riscv64"], None);
        a100_stage.preferred_cluster = Some(CpuCluster::A100);
        a100_stage.affinity_mask = Some(0xFF00);
        let (assignments, _) = assign_ready_stages_single_slot(
            &[a100_stage],
            &["matrix-bench".to_string()],
            &workers,
            None,
            &SchedulerPolicyConfig::default(),
        );
        assert_eq!(assignments.len(), 1);
        assert_eq!(assignments[0].node_id, "node-a100");
    }
}
