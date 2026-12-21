use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use chrono::{Duration, Utc};
use mu_ci_controller::{
    app::create_router,
    cluster::ClusterRegistry,
    config::Config,
    conformal::StageStratificationKey,
    console::{ConsoleConfig, ConsoleState},
    dag_priority::{
        assign_ready_stages_single_slot, compute_default_tag_priority, CpuCluster, DagStageNode,
        SchedulerPolicyConfig, ENFORCED_MAX_SLOTS_PER_NODE,
    },
    job::{Job, JobStore, StageRecord, StageStatus},
    webhook::AppState,
};
use mu_ci_ipc::WorkerRegistration;
use serde_json::Value;
use std::sync::Arc;
use tokio::sync::{broadcast, mpsc};
use tower::ServiceExt;

fn test_config() -> Config {
    Config {
        job_timeout_seconds: 900,
        allow_insecure_no_secret: true,
        log_api_key: None,
        ..Config::default()
    }
}

async fn setup_app() -> (axum::Router, Arc<AppState>) {
    let config = test_config();
    let job_store = JobStore::new(50, None);
    let cluster = ClusterRegistry::new();
    let (tx, _rx) = mpsc::channel(16);
    let (log_broadcaster, _) = broadcast::channel(64);
    let console = ConsoleState::new(ConsoleConfig::from_config(&config));
    let state = Arc::new(AppState {
        config,
        job_store,
        cluster,
        tx,
        log_broadcaster,
        console,
    });
    let app = create_router(state.clone());
    (app, state)
}

#[tokio::test]
async fn api_queue_and_jobs_expose_conformal_eta_and_advisory_without_premature_kill() {
    let (app, state) = setup_app().await;

    // Register a generic riscv64 worker node (no lab hostnames).
    let (cmd_tx, _cmd_rx) = mpsc::channel(8);
    state
        .cluster
        .register(
            WorkerRegistration {
                node_id: "worker-riscv64-a".to_string(),
                arch: "riscv64".to_string(),
                tags: vec![
                    "build".to_string(),
                    "riscv64".to_string(),
                    "a100".to_string(),
                ],
                max_slots: 1,
                ram_total_mb: 32768,
                btrfs_enabled: false,
                toolchains: vec!["stable".to_string()],
                rust_semver: Some("1.85.0".to_string()),
            },
            cmd_tx,
        )
        .await;

    // Seed calibrated duration observations tightly clustered around 30s.
    let key = StageStratificationKey::new("LMA1980/example-repo", "build-check", "riscv64", "a100");
    let obs: Vec<_> = (0..24)
        .map(|i| (key.clone(), 28.0 + (i % 5) as f64))
        .collect();
    state.job_store.seed_conformal_observations(&obs);

    let job = Job {
        id: "job-conformal-1".to_string(),
        event_type: "push".to_string(),
        repo_name: "LMA1980/example-repo".to_string(),
        clone_url: "https://github.com/LMA1980/example-repo.git".to_string(),
        commit_sha: "0123456789abcdef0123456789abcdef01234567".to_string(),
        ref_name: "refs/heads/main".to_string(),
        sender: "ci-bot".to_string(),
        pr_number: None,
        queued_at: Utc::now() - Duration::seconds(180),
    };
    state
        .job_store
        .enqueue_job(job, std::path::PathBuf::from("logs/job-conformal-1.log"))
        .await;
    state
        .job_store
        .set_stages(
            "job-conformal-1",
            vec![StageRecord {
                id: "build-check".to_string(),
                name: "Build Check".to_string(),
                tags: vec![
                    "build".to_string(),
                    "riscv64".to_string(),
                    "a100".to_string(),
                ],
                threads: 4,
                toolchain: None,
                depends_on: vec![],
                status: StageStatus::Running {
                    node_id: "worker-riscv64-a".to_string(),
                    started_at: Utc::now() - Duration::seconds(120),
                    pid: Some(4242),
                },
                assigned_node: Some("worker-riscv64-a".to_string()),
                exclusive: false,
                skip_if_unavailable: false,
                skip_reason_code: None,
                skip_capability: None,
            }],
        )
        .await;
    state
        .job_store
        .update_status(
            "job-conformal-1",
            mu_ci_controller::job::JobStatus::Running {
                started_at: Utc::now() - Duration::seconds(120),
            },
        )
        .await;

    // 1. Verify /api/queue
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/queue")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let queue_json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(queue_json["status"], "busy");
    let active = &queue_json["active_job"];
    assert_eq!(active["runtime_anomaly_advisory"], true);
    assert_eq!(
        active["conformal_eta"]["calibration_scope"],
        "exact_stratum"
    );
    assert_eq!(
        active["runtime_anomaly_events"][0]["advisory_only"],
        Value::Bool(true)
    );
    assert_eq!(
        active["runtime_anomaly_events"][0]["within_timeout"],
        Value::Bool(true)
    );
    assert_eq!(active["runtime_anomaly_events"][0]["severity"], "warning");
    assert_eq!(active["record"]["status"]["state"], "Running");

    // 2. Verify /api/jobs
    let res = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/jobs")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let list_json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(list_json["total"], 1);
    assert_eq!(list_json["jobs"][0]["runtime_anomaly_advisory"], true);
    assert!(
        list_json["jobs"][0]["stage_conformal_etas"]["build-check"]["upper_bound_secs"]
            .as_f64()
            .unwrap()
            .is_finite()
    );

    // 3. Verify /api/jobs/{id}
    let res = app
        .oneshot(
            Request::builder()
                .uri("/api/jobs/job-conformal-1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .unwrap();
    let job_json: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(job_json["runtime_anomaly_advisory"], true);
    assert_eq!(job_json["status"]["state"], "Running");
    assert_eq!(
        job_json["stages"][0]["status"]["state"], "Running",
        "conformal advisory must never interrupt or kill an active stage below timeout_seconds"
    );
    assert_eq!(
        job_json["runtime_anomaly_events"][0]["timeout_seconds"],
        900
    );
}

#[tokio::test]
async fn cluster_candidates_enforce_single_slot_across_multi_arch_pools() {
    let cluster = ClusterRegistry::new();
    let (tx1, _rx1) = mpsc::channel(4);
    let (tx2, _rx2) = mpsc::channel(4);
    cluster
        .register(
            WorkerRegistration {
                node_id: "worker-x86-a".to_string(),
                arch: "x86_64".to_string(),
                tags: vec!["build".to_string(), "x86_64".to_string()],
                max_slots: 4, // Deliberately > 1
                ram_total_mb: 16384,
                btrfs_enabled: false,
                toolchains: vec!["stable".to_string()],
                rust_semver: Some("1.85.0".to_string()),
            },
            tx1,
        )
        .await;
    cluster
        .register(
            WorkerRegistration {
                node_id: "worker-riscv64-a".to_string(),
                arch: "riscv64".to_string(),
                tags: vec![
                    "build".to_string(),
                    "riscv64".to_string(),
                    "x100".to_string(),
                ],
                max_slots: 2,
                ram_total_mb: 32768,
                btrfs_enabled: false,
                toolchains: vec!["stable".to_string()],
                rust_semver: Some("1.85.0".to_string()),
            },
            tx2,
        )
        .await;

    let candidates = cluster.list_worker_slot_candidates().await;
    let stages = vec![
        DagStageNode {
            stage_id: "s-x86".to_string(),
            fifo_index: 0,
            tags: vec!["build".to_string(), "x86_64".to_string()],
            toolchain: None,
            depends_on: vec![],
            estimated_duration_secs: 60.0,
            wait_secs: 0,
            exclusive: false,
            tag_priority: compute_default_tag_priority(&["build".into(), "x86_64".into()], false),
            preferred_arch: Some("x86_64".to_string()),
            preferred_cluster: None,
            affinity_mask: None,
        },
        DagStageNode {
            stage_id: "s-rv".to_string(),
            fifo_index: 1,
            tags: vec!["build".to_string(), "riscv64".to_string()],
            toolchain: None,
            depends_on: vec![],
            estimated_duration_secs: 90.0,
            wait_secs: 0,
            exclusive: false,
            tag_priority: compute_default_tag_priority(&["build".into(), "riscv64".into()], false),
            preferred_arch: Some("riscv64".to_string()),
            preferred_cluster: Some(CpuCluster::X100),
            affinity_mask: Some(0x00FF),
        },
        DagStageNode {
            stage_id: "s-extra".to_string(),
            fifo_index: 2,
            tags: vec!["build".to_string()],
            toolchain: None,
            depends_on: vec![],
            estimated_duration_secs: 30.0,
            wait_secs: 0,
            exclusive: false,
            tag_priority: compute_default_tag_priority(&["build".into()], false),
            preferred_arch: None,
            preferred_cluster: None,
            affinity_mask: None,
        },
    ];
    let ready: Vec<String> = stages.iter().map(|s| s.stage_id.clone()).collect();
    let (assignments, plan) = assign_ready_stages_single_slot(
        &stages,
        &ready,
        &candidates,
        None,
        &SchedulerPolicyConfig::default(),
    );
    assert_eq!(
        plan.enforced_max_slots_per_node,
        ENFORCED_MAX_SLOTS_PER_NODE
    );
    assert_eq!(assignments.len(), 2);
    assert!(assignments
        .iter()
        .any(|a| a.stage_id == "s-x86" && a.node_id == "worker-x86-a"));
    assert!(assignments
        .iter()
        .any(|a| a.stage_id == "s-rv" && a.node_id == "worker-riscv64-a"));
    assert!(assignments.iter().all(|a| a.slot_index == 0));
}
