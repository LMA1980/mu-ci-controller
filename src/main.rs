use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::{error, info, warn};

use mu_ci_controller::app::create_router;
use mu_ci_controller::cluster::ClusterRegistry;
use mu_ci_controller::config::Config;
use mu_ci_controller::console::{spawn_reconciler, ConsoleConfig, ConsoleState};
use mu_ci_controller::job::JobStore;
use mu_ci_controller::scheduler::DAGScheduler;
use mu_ci_controller::webhook::AppState;
use mu_ci_isolation::{apply_daemon_self_sandbox, DaemonSandboxSpec};

const DEFAULT_CONTROLLER_MEMLOCK_KB: u64 = 65_536;

fn current_hard_memlock_kb() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        // Query via /proc/self/limits to avoid needing direct libc dependency in controller.
        let limits = std::fs::read_to_string("/proc/self/limits").ok()?;
        for line in limits.lines() {
            if let Some(rest) = line.strip_prefix("Max locked memory") {
                let mut cols = rest.split_whitespace();
                let _soft = cols.next()?;
                let hard = cols.next()?;
                if hard.eq_ignore_ascii_case("unlimited") {
                    return None;
                }
                if let Ok(bytes) = hard.parse::<u64>() {
                    return Some((bytes / 1024).max(1));
                }
            }
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn push_unique_abs(paths: &mut Vec<PathBuf>, candidate: PathBuf) {
    if candidate.is_absolute() && !paths.iter().any(|p| p == &candidate) {
        paths.push(candidate);
    }
}

fn push_state_dir(
    read_paths: &mut Vec<PathBuf>,
    write_paths: &mut Vec<PathBuf>,
    exec_paths: &mut Vec<PathBuf>,
    root: &Path,
) {
    push_unique_abs(read_paths, root.to_path_buf());
    push_unique_abs(write_paths, root.to_path_buf());
    push_unique_abs(exec_paths, root.to_path_buf());
    for sub in [".cargo/bin", ".rustup", ".local/bin"] {
        push_unique_abs(exec_paths, root.join(sub));
    }
}

/// Build the startup [`DaemonSandboxSpec`] for `mu-ci-controller`.
pub fn build_controller_daemon_sandbox_spec(
    config: &Config,
    enforce_landlock: bool,
) -> DaemonSandboxSpec {
    let memlock_limit_kb = match current_hard_memlock_kb() {
        Some(hard_kb) => DEFAULT_CONTROLLER_MEMLOCK_KB.min(hard_kb).max(1),
        None => DEFAULT_CONTROLLER_MEMLOCK_KB,
    };

    let mut read_paths = [
        "/usr", "/bin", "/lib", "/lib64", "/etc", "/opt", "/proc", "/sys", "/dev", "/run", "/tmp",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect::<Vec<_>>();
    push_unique_abs(&mut read_paths, std::env::temp_dir());
    push_unique_abs(&mut read_paths, config.workspace_dir.clone());

    let mut write_paths = vec![PathBuf::from("/tmp"), PathBuf::from("/dev/null")];
    push_unique_abs(&mut write_paths, std::env::temp_dir());
    push_unique_abs(&mut write_paths, config.workspace_dir.clone());

    let mut exec_paths = vec![
        PathBuf::from("/usr/bin"),
        PathBuf::from("/usr/local/bin"),
        PathBuf::from("/bin"),
        PathBuf::from("/opt"),
        PathBuf::from("/lib"),
        PathBuf::from("/lib64"),
        PathBuf::from("/usr/lib"),
        PathBuf::from("/usr/lib64"),
        PathBuf::from("/usr/libexec"),
    ];
    push_unique_abs(&mut exec_paths, config.workspace_dir.clone());

    for root in ["/var/lib/mu-ci-controller", "/var/lib/action-runner"] {
        push_state_dir(
            &mut read_paths,
            &mut write_paths,
            &mut exec_paths,
            Path::new(root),
        );
    }
    if config.workspace_dir.file_name().and_then(|n| n.to_str()) == Some("workspace") {
        if let Some(parent) = config.workspace_dir.parent() {
            push_state_dir(&mut read_paths, &mut write_paths, &mut exec_paths, parent);
        }
    }

    for opt_path in [
        &config.tls_cert_path,
        &config.tls_key_path,
        &config.tls_ca_path,
        &config.auth_state_file,
    ]
    .into_iter()
    .flatten()
    {
        if let Some(parent) = opt_path.parent() {
            push_unique_abs(&mut read_paths, parent.to_path_buf());
        }
    }
    if let Some(ref auth_file) = config.auth_state_file {
        if let Some(parent) = auth_file.parent() {
            push_unique_abs(&mut write_paths, parent.to_path_buf());
        }
    }

    for env_key in [
        "HOME",
        "CARGO_HOME",
        "RUSTUP_HOME",
        "MU_CI_CONTROLLER_DB_PATH",
        "MU_CI_CONTROLLER_STORAGE_DIR",
    ] {
        if let Ok(val) = std::env::var(env_key) {
            let p = PathBuf::from(val.trim());
            if p.is_absolute() {
                push_unique_abs(&mut read_paths, p.clone());
                if env_key == "MU_CI_CONTROLLER_DB_PATH" {
                    if let Some(parent) = p.parent() {
                        push_unique_abs(&mut read_paths, parent.to_path_buf());
                        push_unique_abs(&mut write_paths, parent.to_path_buf());
                    }
                } else if env_key != "RUSTUP_HOME" {
                    push_unique_abs(&mut write_paths, p.clone());
                    push_unique_abs(&mut exec_paths, p.join("bin"));
                } else {
                    push_unique_abs(&mut exec_paths, p);
                }
            }
        }
    }

    let require_selinux = std::env::var("MU_CI_CONTROLLER_REQUIRE_SELINUX")
        .ok()
        .map(|v| v.trim().eq_ignore_ascii_case("true") || v.trim() == "1")
        .unwrap_or(false);
    let require_apparmor = std::env::var("MU_CI_CONTROLLER_REQUIRE_APPARMOR")
        .ok()
        .map(|v| v.trim().eq_ignore_ascii_case("true") || v.trim() == "1")
        .unwrap_or(false);

    DaemonSandboxSpec {
        service_name: "mu-ci-controller".to_string(),
        memlock_limit_kb,
        enforce_landlock,
        set_no_new_privs: true,
        require_selinux,
        require_apparmor,
        read_paths,
        write_paths,
        exec_paths,
        bind_tcp_ports: Vec::new(),
        connect_tcp_ports: Vec::new(),
        scope_abstract_unix: false,
        scope_signal: false,
    }
}

fn enforce_landlock_from_env() -> bool {
    std::env::var("MU_CI_CONTROLLER_ENFORCE_LANDLOCK")
        .or_else(|_| std::env::var("ACTION_RUNNER_ENFORCE_LANDLOCK"))
        .ok()
        .map(|v| {
            let t = v.trim();
            t.eq_ignore_ascii_case("true") || t == "1"
        })
        .unwrap_or(cfg!(target_os = "linux"))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli_args: Vec<String> = std::env::args().collect();
    if let Some(res) = mu_ci_controller::auth::execute_reset_passkeys_cli(&cli_args) {
        match res {
            Ok(out) => {
                println!("{out}");
                return Ok(());
            }
            Err(err) => {
                eprintln!("{err}");
                std::process::exit(1);
            }
        }
    }

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "mu_ci_controller=info,tower_http=info".into()),
        )
        .init();

    let config = Config::load();
    let bind_addr: SocketAddr = config.bind_addr.parse()?;

    // Bind primary HTTP/mTLS TCP listeners before applying startup self-sandbox, then confine
    // the single-threaded process before Tokio spawns its worker thread pool so every worker thread
    // inherits Landlock, PR_SET_NO_NEW_PRIVS, and bounded RLIMIT_MEMLOCK.
    let std_http_listener = std::net::TcpListener::bind(bind_addr)?;
    std_http_listener.set_nonblocking(true)?;

    let std_mtls_listener = if let Some(ref mtls_bind) = config.mtls_bind_addr {
        match mtls_bind.parse::<SocketAddr>() {
            Ok(mtls_addr) => match std::net::TcpListener::bind(mtls_addr) {
                Ok(l) => {
                    l.set_nonblocking(true)?;
                    Some((mtls_addr, l))
                }
                Err(e) => {
                    warn!("Failed to bind mTLS listener on '{mtls_addr}': {e}");
                    None
                }
            },
            Err(e) => {
                warn!("Invalid mTLS bind address '{mtls_bind}': {e}");
                None
            }
        }
    } else {
        None
    };

    let enforce_landlock = enforce_landlock_from_env();
    let sandbox_spec = build_controller_daemon_sandbox_spec(&config, enforce_landlock);
    let sandbox_report = match apply_daemon_self_sandbox(&sandbox_spec) {
        Ok(report) => report,
        Err(err) => {
            error!(error = %err, "Failed to apply mu-ci-controller daemon startup self-sandbox; aborting fail-closed");
            return Err(err.into());
        }
    };
    info!(
        service = %sandbox_report.service_name,
        memlock_bytes = sandbox_report.memlock_bytes,
        no_new_privs = sandbox_report.no_new_privs,
        landlock_enforced = sandbox_report.landlock.as_ref().map(|l| l.enforced),
        landlock_status = ?sandbox_report.landlock.as_ref().map(|l| l.status.as_str()),
        landlock_abi = ?sandbox_report.landlock.as_ref().and_then(|l| l.effective_abi),
        selinux_enforcing = sandbox_report.mac_posture.selinux_enforcing,
        apparmor_active = sandbox_report.mac_posture.apparmor_active,
        "Applied mu-ci-controller daemon startup self-sandbox"
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    rt.block_on(run_controller(
        config,
        bind_addr,
        std_http_listener,
        std_mtls_listener,
    ))
}

async fn run_controller(
    config: Config,
    bind_addr: SocketAddr,
    std_http_listener: std::net::TcpListener,
    std_mtls_listener: Option<(SocketAddr, std::net::TcpListener)>,
) -> Result<(), Box<dyn std::error::Error>> {
    info!("Starting mu-ci-controller on {}", bind_addr);
    info!("Allowed repositories: {:?}", config.allowed_repositories);
    info!("Workspace directory:  {}", config.workspace_dir.display());

    if config.webhook_secret.is_some() {
        info!("GitHub Webhook HMAC signature verification: ACTIVE");
    } else if config.allow_insecure_no_secret {
        warn!("GitHub Webhook HMAC signature verification: INSECURE DEV MODE (unverified payloads accepted)");
    } else {
        warn!("GitHub Webhook HMAC signature verification: STRICT (incoming webhooks will be rejected until GITHUB_WEBHOOK_SECRET is set)");
    }

    if config.readonly_api_token.is_some() {
        info!("Dedicated read-only service bearer token slot: ACTIVE");
    }
    if let (Some(admin), Some(ro)) = (&config.log_api_key, &config.readonly_api_token) {
        if mu_ci_controller::console::platform_auth::constant_time_eq(
            admin.as_bytes(),
            ro.as_bytes(),
        ) {
            warn!(
                "Read-only service token matches admin log API key; configure distinct secrets for least-privilege isolation"
            );
        }
    }

    let job_store = JobStore::from_config(100, &config);
    info!(
        node_id = %config.node_id,
        ha_policy = %config.ha_role.as_str(),
        initial_role = %job_store.ha_role().as_str(),
        "Initialized JobStore HA role"
    );
    let cluster = ClusterRegistry::new();
    let (tx, _rx) = mpsc::channel(32);

    let scheduler = Arc::new(DAGScheduler::new(
        config.clone(),
        job_store.clone(),
        cluster.clone(),
    ));
    tokio::spawn(scheduler.run_loop());

    let (log_broadcaster, _) = tokio::sync::broadcast::channel(4096);

    let console = ConsoleState::new(ConsoleConfig::from_config(&config));
    spawn_reconciler(console.clone(), job_store.clone(), cluster.clone());

    let state = Arc::new(AppState {
        config,
        job_store,
        cluster,
        tx,
        log_broadcaster,
        console,
    });
    mu_ci_controller::webhook::spawn_ha_coordinator(state.clone());

    let app = create_router(state.clone());

    if let (Some(quic_bind), Some(cert_path), Some(key_path), Some(ca_path)) = (
        &state.config.quic_bind_addr,
        &state.config.tls_cert_path,
        &state.config.tls_key_path,
        &state.config.tls_ca_path,
    ) {
        match mu_ci_controller::tls::build_server_config_from_files(cert_path, key_path, ca_path) {
            Ok(server_tls_cfg) => {
                match mu_ci_controller::quic::make_quic_server_config(server_tls_cfg) {
                    Ok(quic_cfg) => match quic_bind.parse::<SocketAddr>() {
                        Ok(quic_addr) => {
                            match mu_ci_controller::quic::bind_quic_endpoint(quic_addr, quic_cfg) {
                                Ok(endpoint) => {
                                    info!(
                                        "Bound dual-stack UDP QUIC endpoint (ALPN h3) on {}",
                                        quic_addr
                                    );
                                    tokio::spawn(mu_ci_controller::quic::run_quic_server(
                                        endpoint,
                                        app.clone(),
                                    ));
                                }
                                Err(e) => {
                                    warn!("Failed to bind QUIC endpoint: {e}");
                                }
                            }
                        }
                        Err(e) => {
                            warn!("Invalid QUIC bind address '{quic_bind}': {e}");
                        }
                    },
                    Err(e) => {
                        warn!("Failed to configure QUIC transport crypto: {e}");
                    }
                }
            }
            Err(e) => {
                warn!("Failed to load mTLS certificates for QUIC: {e}");
            }
        }
    }

    let _mtls_watcher_guard: Option<Arc<mu_ci_controller::tls::CertReloadWatcher>> = if let (
        Some((mtls_addr, std_mtls)),
        Some(cert_path),
        Some(key_path),
        Some(ca_path),
    ) = (
        std_mtls_listener,
        &state.config.tls_cert_path,
        &state.config.tls_key_path,
        &state.config.tls_ca_path,
    ) {
        match mu_ci_controller::tls::CertReloadWatcher::new_with_alpn(
            cert_path.clone(),
            key_path.clone(),
            ca_path.clone(),
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        ) {
            Ok(watcher) => match tokio::net::TcpListener::from_std(std_mtls) {
                Ok(mtls_listener) => {
                    let watcher_arc = Arc::new(watcher);
                    info!(
                            "Bound step-ca mTLS internal control-plane listener (hot-reload + WS upgrades) on {}",
                            mtls_addr
                        );
                    tokio::spawn(mu_ci_controller::tls::run_mtls_http_server_with_reload(
                        mtls_listener,
                        Arc::clone(&watcher_arc),
                        app.clone(),
                    ));
                    Some(watcher_arc)
                }
                Err(e) => {
                    warn!("Failed to convert mTLS listener on '{mtls_addr}': {e}");
                    None
                }
            },
            Err(e) => {
                warn!("Failed to load step-ca mTLS certificates for internal listener: {e}");
                None
            }
        }
    } else {
        None
    };

    let listener = tokio::net::TcpListener::from_std(std_http_listener)?;
    let _ = state
        .job_store
        .spawn_background_log_backfill(state.config.workspace_dir.clone());
    axum::serve(listener, app).await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_controller_daemon_sandbox_spec_defaults() {
        let cfg = Config::default();
        let spec = build_controller_daemon_sandbox_spec(&cfg, true);
        assert_eq!(spec.service_name, "mu-ci-controller");
        assert!(spec.set_no_new_privs);
        assert!(spec.enforce_landlock);
        assert!(
            spec.memlock_limit_kb > 0 && spec.memlock_limit_kb <= DEFAULT_CONTROLLER_MEMLOCK_KB
        );
        assert!(spec.read_paths.contains(&PathBuf::from("/usr")));
        assert!(spec
            .read_paths
            .contains(&PathBuf::from("/var/lib/mu-ci-controller")));
        assert!(spec
            .write_paths
            .contains(&PathBuf::from("/var/lib/mu-ci-controller")));
        assert!(spec
            .write_paths
            .contains(&PathBuf::from("/var/lib/action-runner")));
        assert!(spec.exec_paths.contains(&PathBuf::from("/usr/bin")));
        assert!(spec.exec_paths.contains(&PathBuf::from("/usr/lib")));
    }
}
