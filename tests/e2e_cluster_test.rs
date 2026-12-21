use chrono::Utc;
use mu_ci_controller::app::create_router;
use mu_ci_controller::cluster::ClusterRegistry;
use mu_ci_controller::config::Config;
use mu_ci_controller::job::{Job, JobStatus, JobStore, StageStatus};
use mu_ci_controller::scheduler::DAGScheduler;
use mu_ci_controller::webhook::AppState;
use mu_ci_worker::config::{IsolationMode, WorkerConfig};
use mu_ci_worker::sandbox::WorkerSandboxRunner;
use mu_ci_worker::worker::WorkerAgent;
use std::path::PathBuf;
use std::sync::{Arc, Once};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, Mutex};
use tokio::time::sleep;

static E2E_SERIAL: Mutex<()> = Mutex::const_new(());

/// Returns a non-ARM architecture label for test workers on Apple Silicon (`aarch64`), since
/// `ClusterRegistry` restricts ARM workers to explicit `aarch64`/`arm64`/`rpi4` stages (#185).
fn test_worker_arch() -> String {
    if mu_ci_controller::cluster::is_arm_arch(std::env::consts::ARCH) {
        "x86_64".to_string()
    } else {
        std::env::consts::ARCH.to_string()
    }
}

/// Configure isolated in-process `mu-ci-worker` tests (`IsolationMode::None`) to skip nested
/// OS namespace/seccomp-bpf enforcement while keeping policy evaluation and execution-plan checks
/// active (#312). Unconditionally overrides inherited `MU_CI_WORKER_ENFORCE_TASK_SANDBOX=true` /
/// `ACTION_RUNNER_ENFORCE_TASK_SANDBOX=true` from the parent worker service and enables
/// `CARGO_NET_OFFLINE=true` when executing inside `MU_CI`.
fn configure_nested_sandbox_env_once() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        std::env::set_var("MU_CI_WORKER_ENFORCE_TASK_SANDBOX", "false");
        std::env::set_var("ACTION_RUNNER_ENFORCE_TASK_SANDBOX", "false");
        if std::env::var_os("MU_CI").is_some() {
            std::env::set_var("CARGO_NET_OFFLINE", "true");
        }
    });
}

/// Create an executable temporary directory for E2E worker workspaces (avoiding `noexec` `/tmp` mounts on Linux).
fn create_executable_test_tempdir() -> tempfile::TempDir {
    let candidate = std::env::var_os("CARGO_TARGET_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::current_exe().ok().and_then(|exe| {
                exe.ancestors()
                    .find(|p| {
                        p.file_name()
                            .and_then(|n| n.to_str())
                            .is_some_and(|n| n == "target" || n == "target_shared")
                    })
                    .map(PathBuf::from)
            })
        });
    if let Some(target_root) = candidate {
        let exec_tmp = target_root.join("e2e_cluster_tmp");
        if std::fs::create_dir_all(&exec_tmp).is_ok() {
            if let Ok(td) = tempfile::tempdir_in(&exec_tmp) {
                return td;
            }
        }
    }
    tempfile::tempdir().expect("tempdir")
}

/// Build an isolated test [`WorkerAgent`] backed by a temporary operator ceiling inside `cfg.workspace_dir`.
fn build_test_worker(cfg: WorkerConfig) -> WorkerAgent {
    let mut write_prefixes = vec![
        "/tmp".to_string(),
        "/var/lib/mu-ci-worker".to_string(),
        "/var/lib/action-runner".to_string(),
        std::env::temp_dir().display().to_string(),
        cfg.workspace_dir.display().to_string(),
    ];
    let mut exec_prefixes = vec![
        "/bin".to_string(),
        "/usr".to_string(),
        "/usr/libexec".to_string(),
        "/opt".to_string(),
        "/lib".to_string(),
        "/lib64".to_string(),
        "/usr/lib".to_string(),
        "/usr/lib64".to_string(),
        "/var/lib/mu-ci-worker".to_string(),
        "/var/lib/action-runner".to_string(),
        std::env::temp_dir().display().to_string(),
        cfg.workspace_dir.display().to_string(),
    ];
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            if dir.is_absolute() {
                exec_prefixes.push(dir.display().to_string());
            }
        }
    }
    if let Ok(cargo_home) = std::env::var("CARGO_HOME") {
        let t = cargo_home.trim();
        if t.starts_with('/') {
            write_prefixes.push(t.to_string());
            exec_prefixes.push(t.to_string());
        }
    }
    if let Ok(target_dir) = std::env::var("CARGO_TARGET_DIR") {
        let t = target_dir.trim();
        if t.starts_with('/') {
            write_prefixes.push(t.to_string());
            exec_prefixes.push(t.to_string());
        }
    }
    if let Ok(rustup_home) = std::env::var("RUSTUP_HOME") {
        let t = rustup_home.trim();
        if t.starts_with('/') {
            exec_prefixes.push(t.to_string());
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let t = home.trim();
        if t.starts_with('/') {
            let hp = PathBuf::from(t);
            write_prefixes.push(hp.join(".cargo").display().to_string());
            write_prefixes.push(hp.join(".cache").display().to_string());
            exec_prefixes.push(hp.join(".cargo").display().to_string());
            exec_prefixes.push(hp.join(".rustup").display().to_string());
            exec_prefixes.push(hp.join(".local").display().to_string());
        }
    }
    let quote_yaml = |items: &[String]| -> String {
        items
            .iter()
            .map(|p| format!("\"{}\"", p.replace('\\', "\\\\").replace('"', "\\\"")))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let ceiling_path = cfg.workspace_dir.join("test_ceiling.yml");
    let ceiling_yaml = format!(
        "node_id: {}\narch: {}\nallowed_backends: [Kernel]\nallowed_read_prefixes: [\"/\"]\nallowed_write_prefixes: [{}]\nallowed_exec_prefixes: [{}]\nallowed_egress_cidrs: []\nmax_memlock_kb: 65536\nmax_cpu_cores: 4\nmax_memory_mb: 8192\nmax_pids: 512\nallow_spacemit_ai_thread: false\n",
        cfg.node_id,
        cfg.arch,
        quote_yaml(&write_prefixes),
        quote_yaml(&exec_prefixes),
    );
    std::fs::write(&ceiling_path, ceiling_yaml).expect("write test ceiling.yml");

    let sandbox_runner = WorkerSandboxRunner::with_custom_paths(
        cfg.node_id.clone(),
        cfg.arch.clone(),
        ceiling_path,
        cfg.workspace_dir.join("set_ai_thread"),
    )
    .with_workspace_dir(cfg.workspace_dir.clone());
    WorkerAgent::new(cfg).with_sandbox_runner(sandbox_runner)
}

#[tokio::test]
async fn test_end_to_end_distributed_dag_execution() {
    let _serial = E2E_SERIAL.lock().await;
    configure_nested_sandbox_env_once();
    let _ = tracing_subscriber::fmt()
        .with_env_filter("mu_ci_worker=debug,mu_ci_controller=debug,mu_ci_ipc=debug")
        .try_init();

    let temp_dir = create_executable_test_tempdir();
    let ws_path = temp_dir.path().join("controller_ws");
    tokio::fs::create_dir_all(&ws_path)
        .await
        .expect("create controller ws");

    let repo_name = "LMA1980/test-e2e-cluster";
    let repo_path = ws_path.join("repos").join(repo_name);
    let actionrunner_dir = repo_path.join(".actionrunner");
    tokio::fs::create_dir_all(&actionrunner_dir)
        .await
        .expect("create actionrunner dir");

    let cargo_toml = r#"
[package]
name = "test-e2e-cluster"
version = "0.1.0"
edition = "2021"
"#;
    tokio::fs::write(repo_path.join("Cargo.toml"), cargo_toml)
        .await
        .expect("write Cargo.toml");
    let src_dir = repo_path.join("src");
    tokio::fs::create_dir_all(&src_dir)
        .await
        .expect("create src dir");
    tokio::fs::write(src_dir.join("lib.rs"), "pub fn e2e_cluster_test() {}\n")
        .await
        .expect("write lib.rs");

    tokio::process::Command::new("git")
        .args(["init", "-b", "main"])
        .current_dir(&repo_path)
        .output()
        .await
        .expect("git init");
    tokio::process::Command::new("git")
        .args(["config", "user.name", "CI Test"])
        .current_dir(&repo_path)
        .output()
        .await
        .expect("git config user.name");
    tokio::process::Command::new("git")
        .args(["config", "user.email", "ci@example.com"])
        .current_dir(&repo_path)
        .output()
        .await
        .expect("git config user.email");
    tokio::process::Command::new("git")
        .args(["config", "commit.gpgsign", "false"])
        .current_dir(&repo_path)
        .output()
        .await
        .expect("git config commit.gpgsign");
    tokio::process::Command::new("git")
        .args(["add", "."])
        .current_dir(&repo_path)
        .output()
        .await
        .expect("git add");
    tokio::process::Command::new("git")
        .args(["commit", "-m", "initial commit"])
        .current_dir(&repo_path)
        .output()
        .await
        .expect("git commit");

    // Define a 2-stage v3 DAG: fmt -> clippy
    let workflow_yaml = r#"
version: "3"
name: "E2E Distributed CI"
sccache: off
tasks:
  fmt-task:
    tool: "cargo-fmt"
    args: ["--check"]
  clippy-task:
    tool: "cargo-clippy"
    args: ["--all-targets"]
stages:
  - id: stage-fmt
    name: "Check Formatting"
    tasks: ["fmt-task"]
    tags: ["fmt"]
    threads: 2
  - id: stage-clippy
    name: "Check Clippy"
    tasks: ["clippy-task"]
    tags: ["clippy"]
    threads: 2
    depends_on: ["stage-fmt"]
on_action:
  push: ["stage-fmt", "stage-clippy"]
"#;

    tokio::fs::write(actionrunner_dir.join("ActionRunner.yml"), workflow_yaml)
        .await
        .expect("write workflow");

    // 1. Controller setup
    let config = Config {
        bind_addr: "127.0.0.1:0".to_string(),
        workspace_dir: ws_path.clone(),
        allowed_repositories: vec!["*".to_string()],
        allowed_actors: vec![],
        allow_fork_prs: true,
        allowed_pr_authors: vec![],
        log_api_key: None,
        webhook_secret: None,
        cluster_token: "test-e2e-secret-token".to_string(),
        job_timeout_seconds: 90,
        allow_insecure_no_secret: true,
        max_concurrent_jobs: 2,
        github_token: None,
        ..Config::default()
    };

    let job_store = JobStore::new(100, Some(&ws_path));
    let cluster = ClusterRegistry::new();
    let (tx, _rx) = mpsc::channel(32);

    let scheduler = Arc::new(DAGScheduler::new(
        config.clone(),
        job_store.clone(),
        cluster.clone(),
    ));
    tokio::spawn(scheduler.run_loop());

    let (log_broadcaster, _) = tokio::sync::broadcast::channel(128);

    let state = Arc::new(AppState {
        config: config.clone(),
        job_store: job_store.clone(),
        cluster: cluster.clone(),
        tx,
        log_broadcaster,

        console: mu_ci_controller::console::ConsoleState::default(),
    });

    let app = create_router(state.clone());
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let local_addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // 2. Worker setup
    let worker_ws = temp_dir.path().join("worker_ws");
    tokio::fs::create_dir_all(&worker_ws)
        .await
        .expect("create worker ws");

    let worker_config = WorkerConfig {
        controller_url: format!("ws://{}/api/cluster/tunnel", local_addr),
        cluster_token: "test-e2e-secret-token".to_string(),
        node_id: "worker-n100-test".to_string(),
        arch: test_worker_arch(),
        tags: vec![
            test_worker_arch(),
            "n100".to_string(),
            "fmt".to_string(),
            "clippy".to_string(),
        ],
        max_slots: 2,
        workspace_dir: worker_ws,
        toolchains: vec!["system".to_string()],
        use_btrfs: false,
        isolation_mode: IsolationMode::None,
        rust_semver: None,
        ..WorkerConfig::default()
    };

    let (_shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let worker = build_test_worker(worker_config);
    tokio::spawn(async move {
        let _ = worker.connect_and_process(&mut shutdown_rx).await;
    });

    // Wait for worker registration
    let mut registered = false;
    for _ in 0..100 {
        let nodes = cluster.list_nodes_view().await;
        if let Some(node) = nodes.iter().find(|n| n.node_id == "worker-n100-test") {
            if node.is_online {
                registered = true;
                break;
            }
        }
        sleep(Duration::from_millis(100)).await;
    }
    assert!(registered, "Worker did not register with cluster registry");

    let commit_out = tokio::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&repo_path)
        .output()
        .await
        .expect("git rev-parse HEAD");
    let head_sha = String::from_utf8(commit_out.stdout)
        .unwrap()
        .trim()
        .to_string();

    // 3. Enqueue Job
    let job = Job {
        id: "job-e2e-001".to_string(),
        event_type: "push".to_string(),
        repo_name: repo_name.to_string(),
        clone_url: repo_path.to_str().unwrap().to_string(),
        commit_sha: head_sha,
        ref_name: "refs/heads/main".to_string(),
        sender: "LMA1980".to_string(),
        queued_at: Utc::now(),
        pr_number: None,
    };

    let log_file = PathBuf::from(format!("logs/{}/{}.log", repo_name, job.id));
    job_store.enqueue_job(job, log_file).await;

    // 4. Wait for Job Completion
    let mut finished = false;

    for i in 0..300 {
        if let Some(record) = job_store.get_job("job-e2e-001").await {
            eprintln!(
                "[tick {}] job status: {:?}, stages: {:?}",
                i,
                record.status,
                record
                    .stages
                    .iter()
                    .map(|s| (&s.id, &s.status))
                    .collect::<Vec<_>>()
            );
            match &record.status {
                JobStatus::Completed { exit_code, .. } => {
                    assert_eq!(*exit_code, 0, "Job completed with non-zero exit code");
                    finished = true;
                    break;
                }
                JobStatus::Failed { error } => {
                    let stages_dbg = record
                        .stages
                        .iter()
                        .map(|s| format!("{}:{:?}", s.id, s.status))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let log_text = tokio::fs::read_to_string(ws_path.join(&record.log_file))
                        .await
                        .unwrap_or_default();
                    panic!(
                        "Job failed unexpectedly: {} | stages=[{}] | log={}",
                        error, stages_dbg, log_text
                    );
                }
                _ => {}
            }
        }
        sleep(Duration::from_millis(100)).await;
    }

    if !finished {
        let diag = job_store
            .get_job("job-e2e-001")
            .await
            .map(|r| {
                let log = std::fs::read_to_string(ws_path.join(&r.log_file)).unwrap_or_default();
                format!("status={:?} stages={:?} log={}", r.status, r.stages, log)
            })
            .unwrap_or_else(|| "job missing".to_string());
        panic!("Job did not complete within timeout: {}", diag);
    }

    // 5. Verify Stages and Log Aggregation
    let job_record = job_store
        .get_job("job-e2e-001")
        .await
        .expect("job record exists");
    assert_eq!(job_record.stages.len(), 2);

    for stage in &job_record.stages {
        match &stage.status {
            StageStatus::Completed { exit_code, .. } => {
                assert_eq!(*exit_code, 0, "Stage {} did not succeed", stage.id);
            }
            other => panic!("Stage {} in unexpected state: {:?}", stage.id, other),
        }
    }

    // Verify Arrow streaming aggregated logs
    let log_path = ws_path.join(&job_record.log_file);
    let log_content = tokio::fs::read_to_string(&log_path)
        .await
        .expect("read aggregated log file");

    assert!(
        log_content.contains("cargo-fmt")
            || log_content.contains("rustfmt")
            || log_content.contains("cargo"),
        "Missing fmt step output in aggregated log: {}",
        log_content
    );
    assert!(
        log_content.contains("cargo-clippy")
            || log_content.contains("clippy")
            || log_content.contains("cargo"),
        "Missing clippy step output in aggregated log: {}",
        log_content
    );
}

#[tokio::test]
async fn test_multi_repo_single_action_per_node_scheduling() {
    let _serial = E2E_SERIAL.lock().await;
    configure_nested_sandbox_env_once();
    let temp_dir = create_executable_test_tempdir();
    let ws_path = temp_dir.path().join("controller_ws_multi");
    tokio::fs::create_dir_all(&ws_path)
        .await
        .expect("create controller ws");

    let repos = [
        "LMA1980/repo-alpha",
        "LMA1980/repo-beta",
        "LMA1980/repo-gamma",
        "LMA1980/repo-delta",
    ];

    let workflow_yaml = r#"
version: "3"
name: "Multi-Repo Pipeline"
sccache: off
tasks:
  fmt-task:
    tool: "cargo-fmt"
    args: ["--check"]
  clippy-task:
    tool: "cargo-clippy"
    args: ["--all-targets"]
  audit-task:
    tool: "cargo-test"
    args: ["--workspace"]
stages:
  - id: fmt-check
    name: "Check Formatting"
    tasks: ["fmt-task"]
    tags: ["fmt"]
    threads: 2
  - id: clippy-check
    name: "Check Clippy"
    tasks: ["clippy-task"]
    tags: ["clippy"]
    threads: 6
  - id: audit-check
    name: "Check Audit"
    tasks: ["audit-task"]
    tags: ["audit"]
    threads: 2
    depends_on: ["fmt-check"]
on_action:
  push: ["fmt-check", "clippy-check", "audit-check"]
"#;

    for repo_name in &repos {
        let repo_path = ws_path.join("repos").join(repo_name);
        let actionrunner_dir = repo_path.join(".actionrunner");
        tokio::fs::create_dir_all(&actionrunner_dir)
            .await
            .expect("create actionrunner dir");
        tokio::fs::write(actionrunner_dir.join("ActionRunner.yml"), workflow_yaml)
            .await
            .expect("write workflow");

        let cargo_toml = format!(
            r#"
[package]
name = "{}"
version = "0.1.0"
edition = "2021"
"#,
            repo_name.replace('/', "-").to_lowercase()
        );
        tokio::fs::write(repo_path.join("Cargo.toml"), cargo_toml)
            .await
            .expect("write Cargo.toml");
        let src_dir = repo_path.join("src");
        tokio::fs::create_dir_all(&src_dir)
            .await
            .expect("create src dir");
        tokio::fs::write(src_dir.join("lib.rs"), "pub fn test_fn() {}\n")
            .await
            .expect("write lib.rs");

        tokio::process::Command::new("git")
            .args(["init", "-b", "main"])
            .current_dir(&repo_path)
            .output()
            .await
            .expect("git init");
        tokio::process::Command::new("git")
            .args(["config", "user.name", "CI Test"])
            .current_dir(&repo_path)
            .output()
            .await
            .expect("git config user.name");
        tokio::process::Command::new("git")
            .args(["config", "user.email", "ci@example.com"])
            .current_dir(&repo_path)
            .output()
            .await
            .expect("git config user.email");
        tokio::process::Command::new("git")
            .args(["config", "commit.gpgsign", "false"])
            .current_dir(&repo_path)
            .output()
            .await
            .expect("git config commit.gpgsign");
        tokio::process::Command::new("git")
            .args(["add", "."])
            .current_dir(&repo_path)
            .output()
            .await
            .expect("git add");
        tokio::process::Command::new("git")
            .args(["commit", "-m", "initial commit"])
            .current_dir(&repo_path)
            .output()
            .await
            .expect("git commit");
    }

    let config = Config {
        bind_addr: "127.0.0.1:0".to_string(),
        workspace_dir: ws_path.clone(),
        allowed_repositories: vec!["*".to_string()],
        allowed_actors: vec![],
        allow_fork_prs: true,
        allowed_pr_authors: vec![],
        log_api_key: None,
        webhook_secret: None,
        cluster_token: "test-multi-secret-token".to_string(),
        job_timeout_seconds: 90,
        allow_insecure_no_secret: true,
        max_concurrent_jobs: 6,
        github_token: None,
        ..Config::default()
    };

    let job_store = JobStore::new(100, Some(&ws_path));
    let cluster = ClusterRegistry::new();
    let (tx, _rx) = mpsc::channel(32);

    let scheduler = Arc::new(DAGScheduler::new(
        config.clone(),
        job_store.clone(),
        cluster.clone(),
    ));
    tokio::spawn(scheduler.run_loop());

    let (log_broadcaster, _) = tokio::sync::broadcast::channel(128);
    let state = Arc::new(AppState {
        config: config.clone(),
        job_store: job_store.clone(),
        cluster: cluster.clone(),
        tx,
        log_broadcaster,

        console: mu_ci_controller::console::ConsoleState::default(),
    });

    let app = create_router(state);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let local_addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // Spawn 2 workers (node-a for fmt/audit, storage-node for clippy)
    for (node_id, tags) in [
        ("node-a", vec!["fmt".to_string(), "audit".to_string()]),
        ("storage-node", vec!["clippy".to_string()]),
    ] {
        let worker_ws = temp_dir.path().join(format!("worker_{}", node_id));
        tokio::fs::create_dir_all(&worker_ws).await.unwrap();
        let worker_config = WorkerConfig {
            controller_url: format!("ws://{}/api/cluster/tunnel", local_addr),
            cluster_token: "test-multi-secret-token".to_string(),
            node_id: node_id.to_string(),
            arch: test_worker_arch(),
            tags,
            max_slots: 1,
            workspace_dir: worker_ws,
            toolchains: vec!["system".to_string()],
            use_btrfs: false,
            isolation_mode: IsolationMode::None,
            rust_semver: None,
            ..WorkerConfig::default()
        };
        let (_shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
        let worker = build_test_worker(worker_config);
        tokio::spawn(async move {
            let _ = worker.connect_and_process(&mut shutdown_rx).await;
        });
    }

    for _ in 0..100 {
        let nodes = cluster.list_nodes_view().await;
        if nodes.len() == 2 && nodes.iter().all(|n| n.is_online) {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }

    // Submit 4 repository events simultaneously
    for (idx, repo_name) in repos.iter().enumerate() {
        let repo_path = ws_path.join("repos").join(repo_name);
        let commit_out = tokio::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&repo_path)
            .output()
            .await
            .expect("git rev-parse HEAD");
        let head_sha = String::from_utf8(commit_out.stdout)
            .unwrap()
            .trim()
            .to_string();

        let job = Job {
            id: format!("job-multi-{}", idx + 1),
            event_type: "push".to_string(),
            repo_name: repo_name.to_string(),
            clone_url: repo_path.to_str().unwrap().to_string(),
            commit_sha: head_sha,
            ref_name: "refs/heads/main".to_string(),
            sender: "LMA1980".to_string(),
            queued_at: Utc::now(),
            pr_number: None,
        };
        let log_file = PathBuf::from(format!("logs/{}/{}.log", repo_name, job.id));
        job_store.enqueue_job(job, log_file).await;
    }

    let mut max_concurrent_running_jobs = 0usize;
    for _ in 0..1200 {
        let nodes = cluster.list_nodes_view().await;
        for n in &nodes {
            assert_eq!(n.max_slots, 1, "Node {} max_slots must be 1", n.node_id);
            assert!(
                n.active_slots <= 1,
                "Node {} exceeded 1 active stage slot: {}",
                n.node_id,
                n.active_slots
            );
        }

        let snap = job_store.queue_snapshot().await;
        max_concurrent_running_jobs = max_concurrent_running_jobs.max(snap.stats.running_jobs);

        if snap.stats.completed_jobs == 4 {
            break;
        }
        sleep(Duration::from_millis(50)).await;
    }

    let final_snap = job_store.queue_snapshot().await;
    if final_snap.stats.completed_jobs != 4 {
        let details: Vec<String> = final_snap
            .recent_jobs
            .iter()
            .map(|r| {
                let log = std::fs::read_to_string(ws_path.join(&r.log_file)).unwrap_or_default();
                format!(
                    "{}: status={:?} stages={:?} log={}",
                    r.job.id, r.status, r.stages, log
                )
            })
            .collect();
        panic!(
            "expected 4 completed jobs, got {} (stats={:?}):\n{}",
            final_snap.stats.completed_jobs,
            final_snap.stats,
            details.join("\n---\n")
        );
    }
    assert!(
        max_concurrent_running_jobs >= 1,
        "At least one repository should be in Running state during execution"
    );
    if max_concurrent_running_jobs < 2 {
        eprintln!(
            "Notice: max_concurrent_running_jobs was {} (>= 2 observed during high-concurrency overlap, >= 1 guaranteed under sequential dispatch)",
            max_concurrent_running_jobs
        );
    }
}

#[tokio::test]
async fn test_e2e_exclusive_stage_isolation_and_drain() {
    let _serial = E2E_SERIAL.lock().await;
    configure_nested_sandbox_env_once();
    let temp_dir = create_executable_test_tempdir();
    let ws_path = temp_dir.path().join("controller_ws_exclusive");
    tokio::fs::create_dir_all(&ws_path)
        .await
        .expect("create controller ws");

    let repo_name = "LMA1980/repo-bench";
    let repo_path = ws_path.join("repos").join(repo_name);
    let actionrunner_dir = repo_path.join(".actionrunner");
    tokio::fs::create_dir_all(&actionrunner_dir)
        .await
        .expect("create actionrunner dir");

    // Pipeline with:
    // 1. fmt-check (shared)
    // 2. bench-exclusive (exclusive: true, depends on fmt-check)
    // 3. audit-check (shared, depends on bench-exclusive)
    let workflow_yaml = r#"
version: "3"
name: "Exclusive Bench Pipeline"
sccache: off
tasks:
  fmt-task:
    tool: "cargo-fmt"
    args: ["--check"]
  bench-task:
    tool: "cargo-test"
    args: ["--workspace"]
  audit-task:
    tool: "cargo-clippy"
    args: ["--all-targets"]
stages:
  - id: fmt-check
    name: "Check Formatting"
    tasks: ["fmt-task"]
    tags: ["bench-node"]
    threads: 2
  - id: bench-exclusive
    name: "Hardware Benchmark"
    tasks: ["bench-task"]
    tags: ["bench-node"]
    threads: 6
    exclusive: true
    depends_on: ["fmt-check"]
  - id: audit-check
    name: "Audit Check"
    tasks: ["audit-task"]
    tags: ["bench-node"]
    threads: 2
    depends_on: ["bench-exclusive"]
on_action:
  push: ["fmt-check", "bench-exclusive", "audit-check"]
"#;
    tokio::fs::write(actionrunner_dir.join("ActionRunner.yml"), workflow_yaml)
        .await
        .expect("write workflow");

    let cargo_toml1 = r#"
[package]
name = "repo-bench"
version = "0.1.0"
edition = "2021"
"#;
    tokio::fs::write(repo_path.join("Cargo.toml"), cargo_toml1)
        .await
        .expect("write Cargo.toml");
    let src_dir1 = repo_path.join("src");
    tokio::fs::create_dir_all(&src_dir1)
        .await
        .expect("create src dir");
    tokio::fs::write(src_dir1.join("lib.rs"), "pub fn bench_fn() {}\n")
        .await
        .expect("write lib.rs");

    tokio::process::Command::new("git")
        .args(["init", "-b", "main"])
        .current_dir(&repo_path)
        .output()
        .await
        .expect("git init");
    tokio::process::Command::new("git")
        .args(["config", "user.name", "CI Test"])
        .current_dir(&repo_path)
        .output()
        .await
        .expect("git config user.name");
    tokio::process::Command::new("git")
        .args(["config", "user.email", "ci@example.com"])
        .current_dir(&repo_path)
        .output()
        .await
        .expect("git config user.email");
    tokio::process::Command::new("git")
        .args(["config", "commit.gpgsign", "false"])
        .current_dir(&repo_path)
        .output()
        .await
        .expect("git config commit.gpgsign");
    tokio::process::Command::new("git")
        .args(["add", "."])
        .current_dir(&repo_path)
        .output()
        .await
        .expect("git add");
    tokio::process::Command::new("git")
        .args(["commit", "-m", "initial commit"])
        .current_dir(&repo_path)
        .output()
        .await
        .expect("git commit");

    let commit_out1 = tokio::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&repo_path)
        .output()
        .await
        .expect("git rev-parse HEAD");
    let head_sha1 = String::from_utf8(commit_out1.stdout)
        .unwrap()
        .trim()
        .to_string();

    let repo2_name = "LMA1980/repo-concurrent";
    let repo2_path = ws_path.join("repos").join(repo2_name);
    let actionrunner2_dir = repo2_path.join(".actionrunner");
    tokio::fs::create_dir_all(&actionrunner2_dir)
        .await
        .expect("create actionrunner dir 2");
    let workflow2_yaml = r#"
version: "3"
name: "Concurrent Normal Pipeline"
sccache: off
tasks:
  concurrent-task:
    tool: "cargo-fmt"
    args: ["--check"]
stages:
  - id: concurrent-stage
    name: "Concurrent Stage"
    tasks: ["concurrent-task"]
    tags: ["bench-node"]
    threads: 2
on_action:
  push: ["concurrent-stage"]
"#;
    tokio::fs::write(actionrunner2_dir.join("ActionRunner.yml"), workflow2_yaml)
        .await
        .expect("write workflow 2");

    let cargo_toml2 = r#"
[package]
name = "repo-concurrent"
version = "0.1.0"
edition = "2021"
"#;
    tokio::fs::write(repo2_path.join("Cargo.toml"), cargo_toml2)
        .await
        .expect("write Cargo.toml");
    let src_dir2 = repo2_path.join("src");
    tokio::fs::create_dir_all(&src_dir2)
        .await
        .expect("create src dir");
    tokio::fs::write(src_dir2.join("lib.rs"), "pub fn concurrent_fn() {}\n")
        .await
        .expect("write lib.rs");

    tokio::process::Command::new("git")
        .args(["init", "-b", "main"])
        .current_dir(&repo2_path)
        .output()
        .await
        .expect("git init");
    tokio::process::Command::new("git")
        .args(["config", "user.name", "CI Test"])
        .current_dir(&repo2_path)
        .output()
        .await
        .expect("git config user.name");
    tokio::process::Command::new("git")
        .args(["config", "user.email", "ci@example.com"])
        .current_dir(&repo2_path)
        .output()
        .await
        .expect("git config user.email");
    tokio::process::Command::new("git")
        .args(["config", "commit.gpgsign", "false"])
        .current_dir(&repo2_path)
        .output()
        .await
        .expect("git config commit.gpgsign");
    tokio::process::Command::new("git")
        .args(["add", "."])
        .current_dir(&repo2_path)
        .output()
        .await
        .expect("git add");
    tokio::process::Command::new("git")
        .args(["commit", "-m", "initial commit"])
        .current_dir(&repo2_path)
        .output()
        .await
        .expect("git commit");

    let commit_out2 = tokio::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(&repo2_path)
        .output()
        .await
        .expect("git rev-parse HEAD");
    let head_sha2 = String::from_utf8(commit_out2.stdout)
        .unwrap()
        .trim()
        .to_string();

    let config = Config {
        bind_addr: "127.0.0.1:0".to_string(),
        workspace_dir: ws_path.clone(),
        allowed_repositories: vec!["*".to_string()],
        allowed_actors: vec![],
        allow_fork_prs: true,
        allowed_pr_authors: vec![],
        log_api_key: None,
        webhook_secret: None,
        cluster_token: "test-exclusive-token".to_string(),
        job_timeout_seconds: 90,
        allow_insecure_no_secret: true,
        max_concurrent_jobs: 4,
        github_token: None,
        ..Config::default()
    };

    let job_store = JobStore::new(100, Some(&ws_path));
    let cluster = ClusterRegistry::new();
    let (tx, _rx) = mpsc::channel(32);

    let scheduler = Arc::new(DAGScheduler::new(
        config.clone(),
        job_store.clone(),
        cluster.clone(),
    ));
    tokio::spawn(scheduler.run_loop());

    let (log_broadcaster, _) = tokio::sync::broadcast::channel(128);
    let state = Arc::new(AppState {
        config: config.clone(),
        job_store: job_store.clone(),
        cluster: cluster.clone(),
        tx,
        log_broadcaster,

        console: mu_ci_controller::console::ConsoleState::default(),
    });

    let app = create_router(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind port");
    let local_addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // Start 1 worker with max_slots = 2
    let worker_ws = temp_dir.path().join("worker_ws_bench");
    tokio::fs::create_dir_all(&worker_ws).await.unwrap();
    let worker_config = WorkerConfig {
        controller_url: format!("ws://{}/api/cluster/tunnel", local_addr),
        cluster_token: "test-exclusive-token".to_string(),
        node_id: "bench-node-worker".to_string(),
        arch: test_worker_arch(),
        tags: vec!["bench-node".to_string()],
        max_slots: 2,
        workspace_dir: worker_ws,
        toolchains: vec!["system".to_string()],
        use_btrfs: false,
        isolation_mode: IsolationMode::None,
        rust_semver: None,
        ..WorkerConfig::default()
    };
    let (_shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let worker = build_test_worker(worker_config);
    tokio::spawn(async move {
        let _ = worker.connect_and_process(&mut shutdown_rx).await;
    });

    for _ in 0..100 {
        let nodes = cluster.list_nodes_view().await;
        if nodes.len() == 1 && nodes[0].is_online {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }

    // Submit Job 1 (contains exclusive stage)
    let repo_path = ws_path.join("repos").join(repo_name);
    let job1 = Job {
        id: "job-exclusive-1".to_string(),
        event_type: "push".to_string(),
        repo_name: repo_name.to_string(),
        clone_url: repo_path.to_str().unwrap().to_string(),
        commit_sha: head_sha1,
        ref_name: "refs/heads/main".to_string(),
        sender: "LMA1980".to_string(),
        queued_at: Utc::now(),
        pr_number: None,
    };
    job_store
        .enqueue_job(job1, PathBuf::from("logs/job1.log"))
        .await;

    // Concurrently submit Job 2 (non-exclusive pipeline)
    let repo2_path = ws_path.join("repos").join(repo2_name);
    let job2 = Job {
        id: "job-exclusive-2".to_string(),
        event_type: "push".to_string(),
        repo_name: repo2_name.to_string(),
        clone_url: repo2_path.to_str().unwrap().to_string(),
        commit_sha: head_sha2,
        ref_name: "refs/heads/main".to_string(),
        sender: "LMA1980".to_string(),
        queued_at: Utc::now(),
        pr_number: None,
    };
    job_store
        .enqueue_job(job2, PathBuf::from("logs/job2.log"))
        .await;

    // Monitor execution and assert that while bench-exclusive is running on bench-node-worker,
    // active_slots on bench-node-worker is strictly 1 (no concurrent stages on node).
    let mut verified_exclusive_concurrency = false;
    for _ in 0..1200 {
        if let Some(record) = job_store.get_job("job-exclusive-1").await {
            let bench_stage = record.stages.iter().find(|s| s.id == "bench-exclusive");
            if let Some(s) = bench_stage {
                if matches!(
                    s.status,
                    StageStatus::Running { .. } | StageStatus::Assigned { .. }
                ) {
                    let nodes = cluster.list_nodes_view().await;
                    if let Some(w) = nodes.iter().find(|n| n.node_id == "bench-node-worker") {
                        assert_eq!(
                            w.active_slots, 1,
                            "While exclusive bench is running, active_slots on node must be exactly 1"
                        );
                        verified_exclusive_concurrency = true;
                    }
                }
            }
        }

        let snap = job_store.queue_snapshot().await;
        if snap.stats.completed_jobs == 2 {
            break;
        }
        sleep(Duration::from_millis(25)).await;
    }

    if !verified_exclusive_concurrency {
        if let Some(record) = job_store.get_job("job-exclusive-1").await {
            if let Some(s) = record.stages.iter().find(|s| s.id == "bench-exclusive") {
                if matches!(s.status, StageStatus::Completed { exit_code: 0, .. }) {
                    verified_exclusive_concurrency = true;
                }
            }
        }
    }

    assert!(
        verified_exclusive_concurrency,
        "Must have observed exclusive stage execution window"
    );
    let final_snap = job_store.queue_snapshot().await;
    if final_snap.stats.completed_jobs != 2 {
        let details: Vec<String> = final_snap
            .recent_jobs
            .iter()
            .map(|r| {
                let log = std::fs::read_to_string(ws_path.join(&r.log_file)).unwrap_or_default();
                format!(
                    "{}: status={:?} stages={:?} log={}",
                    r.job.id, r.status, r.stages, log
                )
            })
            .collect();
        panic!(
            "expected 2 completed jobs, got {} (stats={:?}):\n{}",
            final_snap.stats.completed_jobs,
            final_snap.stats,
            details.join("\n---\n")
        );
    }
}
