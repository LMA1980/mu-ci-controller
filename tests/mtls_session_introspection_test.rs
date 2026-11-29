// SPDX-License-Identifier: AGPL-3.0-only
#![deny(unsafe_code)]

//! End-to-end integration tests for:
//! - `#279`: `GET /internal/auth/v1/sessions/{login}` and SSE `GET /internal/auth/v1/events`
//!   over `step-ca` mTLS with peer SAN allowlisting and fail-closed HTTP/unallowlisted rejection.
//! - `#280`: `ci:unredacted.read` / `system:unredacted.read` policy gating across
//!   `/health`, `/api/queue`, `/api/cluster/*`, `/api/ha/status`, `/api/jobs*`, and `/api/events`,
//!   with unconditional secret/token scrubbing.

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use chrono::Utc;
use futures_util::StreamExt;
use mu_auth::{
    FolioId, FolioOrigin, PolicyFolio, PolicyId, RoleId, RoleSpec, SessionIntrospectionResponse,
    SessionInvalidationEvent, StepUpRequirement, POLICY_CI_UNREDACTED_READ,
    POLICY_SYSTEM_UNREDACTED_READ,
};
use mu_ci_controller::app::create_router;
use mu_ci_controller::auth::{
    activate_server_role_lease, current_epoch_ms, PlatformAuthState, StoredPasskeyRecord,
    BASELINE_ROLE_ID, ELECTIVE_CI_ROLE_ID, SUPER_OPERATOR_ROLE_ID,
};
use mu_ci_controller::cluster::ClusterRegistry;
use mu_ci_controller::config::{Config, HaRoleConfig};
use mu_ci_controller::console::{ConsoleConfig, ConsoleState};
use mu_ci_controller::job::{Job, JobStore, StageRecord, StageStatus};
use mu_ci_controller::tls::{build_mtls_server_config, spawn_mtls_http_test_server};
use mu_ci_controller::webhook::AppState;
use mu_ci_ipc::WorkerRegistration;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::RootCertStore;
use serde_json::Value;
use tempfile::tempdir;
use tokio::sync::{broadcast, mpsc};
use tower::ServiceExt;

const PROXY_SECRET: &str = "test-edge-proxy-secret-v1";

struct SyntheticPki {
    ca_pem: Vec<u8>,
    ca_der: Vec<u8>,
    server_cert_der: Vec<u8>,
    server_key_der: Vec<u8>,
    allowed_client_pem: Vec<u8>,
    disallowed_client_pem: Vec<u8>,
}

fn generate_synthetic_pki() -> SyntheticPki {
    let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca_params = CertificateParams::new(vec!["ca.example.invalid".to_string()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "Synthetic Root CA");
    ca_params.distinguished_name = ca_dn;
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca_params, &ca_key);

    let srv_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut srv_params = CertificateParams::new(vec![
        "127.0.0.1".to_string(),
        "controller.example.invalid".to_string(),
    ])
    .unwrap();
    let mut srv_dn = DistinguishedName::new();
    srv_dn.push(DnType::CommonName, "127.0.0.1");
    srv_params.distinguished_name = srv_dn;
    let srv_cert = srv_params.signed_by(&srv_key, &issuer).unwrap();

    let allowed_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut allowed_params =
        CertificateParams::new(vec!["node-a.example.invalid".to_string()]).unwrap();
    let mut allowed_dn = DistinguishedName::new();
    allowed_dn.push(DnType::CommonName, "node-a.example.invalid");
    allowed_params.distinguished_name = allowed_dn;
    let allowed_cert = allowed_params.signed_by(&allowed_key, &issuer).unwrap();
    let mut allowed_pem = allowed_cert.pem().into_bytes();
    allowed_pem.extend_from_slice(allowed_key.serialize_pem().as_bytes());

    let rogue_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut rogue_params = CertificateParams::new(vec!["rogue.other.invalid".to_string()]).unwrap();
    let mut rogue_dn = DistinguishedName::new();
    rogue_dn.push(DnType::CommonName, "rogue.other.invalid");
    rogue_params.distinguished_name = rogue_dn;
    let rogue_cert = rogue_params.signed_by(&rogue_key, &issuer).unwrap();
    let mut rogue_pem = rogue_cert.pem().into_bytes();
    rogue_pem.extend_from_slice(rogue_key.serialize_pem().as_bytes());

    SyntheticPki {
        ca_pem: ca_cert.pem().into_bytes(),
        ca_der: ca_cert.der().to_vec(),
        server_cert_der: srv_cert.der().to_vec(),
        server_key_der: srv_key.serialize_der(),
        allowed_client_pem: allowed_pem,
        disallowed_client_pem: rogue_pem,
    }
}

fn build_mtls_reqwest_client(ca_pem: &[u8], client_identity_pem: &[u8]) -> reqwest::Client {
    let ca_cert = reqwest::Certificate::from_pem(ca_pem).unwrap();
    let identity = reqwest::Identity::from_pem(client_identity_pem).unwrap();
    reqwest::Client::builder()
        .add_root_certificate(ca_cert)
        .identity(identity)
        .use_rustls_tls()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap()
}

fn dummy_passkey(id: &str) -> StoredPasskeyRecord {
    use mu_auth::PasskeyRecord;
    use webauthn_rs_core::proto::{
        AttestationFormat, COSEAlgorithm, COSEEC2Key, COSEKey, COSEKeyType, Credential, ECDSACurve,
        ParsedAttestation, RegisteredExtensions, UserVerificationPolicy,
    };
    let extensions: RegisteredExtensions = serde_json::from_str("{}").unwrap();
    let cred = Credential {
        cred_id: id.as_bytes().to_vec(),
        cred: COSEKey {
            type_: COSEAlgorithm::ES256,
            key: COSEKeyType::EC_EC2(COSEEC2Key {
                curve: ECDSACurve::SECP256R1,
                x: vec![1; 32],
                y: vec![2; 32],
            }),
        },
        counter: 0,
        transports: None,
        user_verified: true,
        backup_eligible: true,
        backup_state: true,
        registration_policy: UserVerificationPolicy::Preferred,
        extensions,
        attestation: ParsedAttestation::default(),
        attestation_format: AttestationFormat::None,
    };
    StoredPasskeyRecord {
        credential_id: id.to_string(),
        record: PasskeyRecord {
            credential_id: id.as_bytes().to_vec(),
            label: Some("Test".to_string()),
            credential: cred,
            sign_count: 0,
            created_at_ms: 1_000,
            last_used_at_ms: None,
        },
        label: Some("Test".to_string()),
        created_at_ms: 1_000,
        last_used_at_ms: None,
    }
}

fn enroll_passkey_and_bind(st: &mut PlatformAuthState, login: &str, roles: &[&str], pk_id: &str) {
    let key = login.to_ascii_lowercase();
    st.bind_baseline_user(login, "admin", None, Utc::now());
    let role_set: BTreeSet<RoleId> = roles
        .iter()
        .map(|r| RoleId::new(*r).expect("valid role id"))
        .collect();
    st.user_roles.insert(key.clone(), role_set);
    st.passkeys.insert(key, vec![dummy_passkey(pk_id)]);
}

fn build_test_state(
    workspace: PathBuf,
    node_id: &str,
    mtls_allowed_sans: Vec<String>,
) -> Arc<AppState> {
    let mut env_map = HashMap::new();
    env_map.insert("MU_CI_CONTROLLER_BIND", "127.0.0.1:0".to_string());
    env_map.insert(
        "MU_CI_CONTROLLER_WORKSPACE",
        workspace.to_string_lossy().into_owned(),
    );
    env_map.insert("MU_CI_CONTROLLER_NODE_ID", node_id.to_string());
    env_map.insert("MU_CI_CONTROLLER_HA_ROLE", "leader".to_string());
    env_map.insert("MU_CI_CONTROLLER_PROXY_SECRET", PROXY_SECRET.to_string());
    env_map.insert(
        "MU_CI_CONTROLLER_INVITE_SIGNING_KEY",
        "invite-key-mtls-test".to_string(),
    );
    env_map.insert("MU_CI_CONTROLLER_BOOTSTRAP_ADMINS", "alice".to_string());

    let mut config = Config::load_with_env(|k| env_map.get(k).cloned());
    config.ha_role = HaRoleConfig::Leader;
    config.auth_state_file = Some(workspace.join("logs").join("platform_auth.json"));
    config.mtls_allowed_sans = mtls_allowed_sans;

    let job_store = JobStore::from_config(50, &config);
    let cluster = ClusterRegistry::new();
    let (tx, _rx) = mpsc::channel(16);
    let (log_broadcaster, _) = broadcast::channel(64);
    let console = ConsoleState::new(ConsoleConfig::default());

    Arc::new(AppState {
        config,
        job_store,
        cluster,
        tx,
        log_broadcaster,
        console,
    })
}

#[tokio::test]
async fn test_mtls_session_introspection_and_sse_invalidation_end_to_end() {
    let pki = generate_synthetic_pki();
    let tmp = tempdir().unwrap();
    let state = build_test_state(
        tmp.path().to_path_buf(),
        "node-a",
        vec!["node-a.example.invalid".to_string()],
    );
    let app = create_router(state.clone());

    // 1. Plain HTTP must fail closed with 403 Forbidden on /internal/auth/v1/*
    let plain_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let plain_addr = plain_listener.local_addr().unwrap();
    let plain_app = app.clone();
    let plain_srv = tokio::spawn(async move {
        axum::serve(plain_listener, plain_app).await.unwrap();
    });

    let plain_client = reqwest::Client::new();
    let plain_sess = plain_client
        .get(format!(
            "http://{plain_addr}/internal/auth/v1/sessions/alice"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(plain_sess.status(), reqwest::StatusCode::FORBIDDEN);
    let plain_sse = plain_client
        .get(format!("http://{plain_addr}/internal/auth/v1/events"))
        .send()
        .await
        .unwrap();
    assert_eq!(plain_sse.status(), reqwest::StatusCode::FORBIDDEN);

    // 2. Start mTLS server with synthetic Root CA
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(pki.ca_der.clone())).unwrap();
    let mut tls_cfg = build_mtls_server_config(
        vec![CertificateDer::from(pki.server_cert_der.clone())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.server_key_der.clone())),
        roots,
    )
    .unwrap();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let (mtls_addr, mtls_handle) = spawn_mtls_http_test_server(Arc::new(tls_cfg), app.clone())
        .await
        .unwrap();
    let mtls_base = format!("https://127.0.0.1:{}", mtls_addr.port());

    // 3. Disallowed SAN client cert signed by same CA must fail closed with 403
    let rogue_client = build_mtls_reqwest_client(&pki.ca_pem, &pki.disallowed_client_pem);
    let rogue_resp = rogue_client
        .get(format!("{mtls_base}/internal/auth/v1/sessions/alice"))
        .send()
        .await
        .unwrap();
    assert_eq!(rogue_resp.status(), reqwest::StatusCode::FORBIDDEN);

    let rogue_sse = rogue_client
        .get(format!("{mtls_base}/internal/auth/v1/events"))
        .send()
        .await
        .unwrap();
    assert_eq!(rogue_sse.status(), reqwest::StatusCode::FORBIDDEN);

    // 4. Allowed SAN (`node-a.example.invalid`) receives live introspection
    let allowed_client = build_mtls_reqwest_client(&pki.ca_pem, &pki.allowed_client_pem);

    // Unknown user -> revoked: true
    let unknown: SessionIntrospectionResponse = allowed_client
        .get(format!(
            "{mtls_base}/internal/auth/v1/sessions/unknown-user"
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(unknown.revoked);
    assert!(unknown.active_roles.is_empty());
    assert!(unknown.active_policies.is_empty());

    // Alice has 0 passkeys initially -> revoked: true
    let zero_pk: SessionIntrospectionResponse = allowed_client
        .get(format!("{mtls_base}/internal/auth/v1/sessions/alice"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(zero_pk.revoked);
    assert_eq!(zero_pk.principal, "alice");

    // Enroll passkey for alice and bind elective ci-operator + bob (baseline)
    state.job_store.mutate_platform_auth(|st| {
        enroll_passkey_and_bind(
            st,
            "alice",
            &[
                BASELINE_ROLE_ID,
                ELECTIVE_CI_ROLE_ID,
                SUPER_OPERATOR_ROLE_ID,
            ],
            "pk-alice-1",
        );
        enroll_passkey_and_bind(st, "bob", &[BASELINE_ROLE_ID], "pk-bob-1");
    });

    let baseline: SessionIntrospectionResponse = allowed_client
        .get(format!("{mtls_base}/internal/auth/v1/sessions/alice"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!baseline.revoked);
    assert!(baseline.active_roles.contains(BASELINE_ROLE_ID));
    assert!(!baseline.active_policies.contains("ci:jobs.resume"));
    assert!(!baseline.has_unredacted_read(POLICY_CI_UNREDACTED_READ));

    // 5. Subscribe to SSE `/internal/auth/v1/events` over mTLS
    let mut sse_resp = allowed_client
        .get(format!("{mtls_base}/internal/auth/v1/events"))
        .send()
        .await
        .unwrap();
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);

    // Trigger elective role enable via HTTP API (without cookie)
    let enable_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/roles/ci-operator/enable")
                .header("X-Proxy-Secret", PROXY_SECRET)
                .header("X-Forwarded-User", "alice")
                .header("Content-Type", "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(enable_resp.status(), StatusCode::OK);

    // Wait for `session_invalidation` SSE event
    let first_ev = tokio::time::timeout(Duration::from_secs(5), async {
        let mut buf = String::new();
        while let Some(bytes) = sse_resp.chunk().await.unwrap() {
            buf.push_str(&String::from_utf8_lossy(&bytes));
            if buf.contains("event: session_invalidation") && buf.contains("\n\n") {
                return buf;
            }
        }
        panic!("SSE stream ended unexpectedly");
    })
    .await
    .expect("expected session_invalidation SSE frame on role enable");
    assert!(first_ev.contains("\"reason\":\"role_enabled\""));
    assert!(first_ev.contains("\"login\":\"alice\""));

    // Introspect alice without any browser cookie -> reflects enabled elective role
    let after_enable: SessionIntrospectionResponse = allowed_client
        .get(format!("{mtls_base}/internal/auth/v1/sessions/alice"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!after_enable.revoked);
    assert!(after_enable.active_roles.contains(ELECTIVE_CI_ROLE_ID));
    assert!(after_enable.active_policies.contains("ci:jobs.resume"));
    assert!(!after_enable.has_unredacted_read(POLICY_CI_UNREDACTED_READ));

    // Activate server-side `super-operator` timed lease -> introspection exposes ci:unredacted.read + expires_at_ms
    let now_ms = current_epoch_ms();
    state.job_store.mutate_platform_auth(|st| {
        let rid = RoleId::new(SUPER_OPERATOR_ROLE_ID).unwrap();
        activate_server_role_lease(st, "alice", &rid, true, now_ms).unwrap();
    });
    let elevated: SessionIntrospectionResponse = allowed_client
        .get(format!("{mtls_base}/internal/auth/v1/sessions/alice"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!elevated.revoked);
    assert!(elevated.active_roles.contains(SUPER_OPERATOR_ROLE_ID));
    assert!(elevated.has_unredacted_read(POLICY_CI_UNREDACTED_READ));
    assert!(elevated.has_unredacted_read(POLICY_SYSTEM_UNREDACTED_READ));
    assert!(elevated.expires_at_ms.is_some());

    // Force alice's timed lease expiration -> SSE background tick emits `lease_expired`
    state.job_store.mutate_platform_auth(|st| {
        let rid = RoleId::new(SUPER_OPERATOR_ROLE_ID).unwrap();
        if let Some(leases) = st.role_leases.get_mut("alice") {
            if let Some(lease) = leases.timed_leases.get_mut(&rid) {
                lease.hard_expires_at_ms = now_ms.saturating_sub(1_000);
                lease.idle_expires_at_ms = now_ms.saturating_sub(1_000);
            }
        }
    });
    let expired_ev = tokio::time::timeout(Duration::from_secs(5), async {
        let mut buf = String::new();
        while let Some(bytes) = sse_resp.chunk().await.unwrap() {
            buf.push_str(&String::from_utf8_lossy(&bytes));
            if buf.contains("\"reason\":\"lease_expired\"") && buf.contains("\n\n") {
                return buf;
            }
        }
        panic!("SSE stream ended before lease_expired");
    })
    .await
    .expect("expected lease_expired SSE frame");
    assert!(expired_ev.contains("\"login\":\"alice\""));

    // Admin passkey reset on bob via API -> emits `passkeys_reset` and introspect returns revoked: true
    // Re-activate super-operator for alice so alice has platform:users.write with a valid cookie
    let reset_now = current_epoch_ms();
    let alice_epoch = state
        .job_store
        .mutate_platform_auth(|st| {
            let rid = RoleId::new(SUPER_OPERATOR_ROLE_ID).unwrap();
            activate_server_role_lease(st, "alice", &rid, true, reset_now).unwrap();
            st.users.get("alice").unwrap().elevation_epoch
        })
        .unwrap();
    let elev_cookie_tok = mu_ci_controller::auth::sign_elevated_cookie(
        &state.config.elevation_signing_key(),
        &mu_ci_controller::auth::ElevatedCookieClaims {
            login_key: "alice".to_string(),
            epoch: alice_epoch,
            issued_at_ms: reset_now,
            expires_at_ms: reset_now + 60_000,
        },
    )
    .unwrap();
    let reset_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/users/bob/passkeys/reset")
                .header("X-Proxy-Secret", PROXY_SECRET)
                .header("X-Forwarded-User", "alice")
                .header(
                    "Cookie",
                    format!(
                        "{}={}",
                        mu_ci_controller::auth::ELEVATED_COOKIE_NAME,
                        elev_cookie_tok
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reset_resp.status(), StatusCode::OK);

    let reset_ev = tokio::time::timeout(Duration::from_secs(5), async {
        let mut buf = String::new();
        while let Some(bytes) = sse_resp.chunk().await.unwrap() {
            buf.push_str(&String::from_utf8_lossy(&bytes));
            if buf.contains("\"reason\":\"passkeys_reset\"") && buf.contains("\n\n") {
                return buf;
            }
        }
        panic!("SSE stream ended before passkeys_reset");
    })
    .await
    .expect("expected passkeys_reset SSE frame");
    let data_line = reset_ev
        .lines()
        .find(|l| l.starts_with("data:"))
        .unwrap()
        .trim_start_matches("data:")
        .trim();
    let parsed_ev: SessionInvalidationEvent = serde_json::from_str(data_line).unwrap();
    assert_eq!(parsed_ev.login, "bob");
    assert_eq!(parsed_ev.reason, "passkeys_reset");

    let bob_after: SessionIntrospectionResponse = allowed_client
        .get(format!("{mtls_base}/internal/auth/v1/sessions/bob"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(bob_after.revoked);

    mtls_handle.abort();
    plain_srv.abort();
}

#[tokio::test]
async fn test_ci_unredacted_read_gating_and_unconditional_secret_scrubbing() {
    let tmp = tempdir().unwrap();
    let ctrl_host = "ctrl-host.corp.internal";
    let worker_host = "worker-node.corp.internal";
    let state = build_test_state(tmp.path().to_path_buf(), ctrl_host, vec![]);

    let (cmd_tx, _cmd_rx) = mpsc::channel(4);
    state
        .cluster
        .register(
            WorkerRegistration {
                node_id: worker_host.to_string(),
                arch: "x86_64".to_string(),
                max_slots: 1,
                tags: vec![worker_host.to_string()],
                toolchains: vec!["system".to_string()],
                ram_total_mb: 16384,
                btrfs_enabled: false,
                rust_semver: None,
            },
            cmd_tx,
        )
        .await;

    let job_id = "job-unredacted-gate-1";
    let rel_log = PathBuf::from("logs/LMA1980/demo/job-unredacted-gate-1.log");
    let full_log = tmp.path().join(&rel_log);
    std::fs::create_dir_all(full_log.parent().unwrap()).unwrap();
    let raw_log = format!(
        "step built /var/lib/mu-ci-controller/workspace/demo on {worker_host} (192.0.2.42) Bearer jwt-secret-value token ghp_testSecretValue123\n"
    );
    std::fs::write(&full_log, &raw_log).unwrap();

    let job = Job {
        id: job_id.to_string(),
        event_type: "push".to_string(),
        repo_name: "LMA1980/demo".to_string(),
        clone_url: "https://github.com/LMA1980/demo.git".to_string(),
        commit_sha: "abcdef1234567890abcdef1234567890abcdef12".to_string(),
        ref_name: "refs/heads/main".to_string(),
        sender: "LMA1980".to_string(),
        queued_at: Utc::now(),
        pr_number: None,
    };
    let _ = state.job_store.enqueue_job(job, rel_log).await;
    state
        .job_store
        .set_stages(
            job_id,
            vec![StageRecord {
                id: "stage-1".to_string(),
                name: "build".to_string(),
                tags: vec![worker_host.to_string()],
                threads: 2,
                toolchain: None,
                depends_on: vec![],
                status: StageStatus::Running {
                    node_id: worker_host.to_string(),
                    started_at: Utc::now(),
                    pid: Some(1234),
                },
                assigned_node: Some(worker_host.to_string()),
                exclusive: false,
                skip_if_unavailable: false,
                skip_reason_code: None,
                skip_capability: None,
            }],
        )
        .await;

    // Bind baseline user (ci:jobs.read + ci:jobs.logs.read ONLY) and ci-diag user (folio:ci:unredacted)
    state.job_store.mutate_platform_auth(|st| {
        let diag_folio = FolioId::new("folio:custom:ci-diag").unwrap();
        let mut diag_policies = BTreeSet::new();
        diag_policies.insert(PolicyId::new("ci:queue.read").unwrap());
        diag_policies.insert(PolicyId::new("ci:nodes.read").unwrap());
        diag_policies.insert(PolicyId::new("ci:ha.read").unwrap());
        diag_policies.insert(PolicyId::new("ci:jobs.read").unwrap());
        diag_policies.insert(PolicyId::new("ci:jobs.logs.read").unwrap());
        diag_policies.insert(PolicyId::new(POLICY_CI_UNREDACTED_READ).unwrap());
        st.folio_catalog
            .upsert_operator_folio(PolicyFolio {
                id: diag_folio.clone(),
                origin: FolioOrigin::Operator,
                display_name: "CI Diag".to_string(),
                description: "CI unredacted diagnostic view".to_string(),
                owner_subsystem: None,
                includes: BTreeSet::new(),
                policies: diag_policies,
            })
            .unwrap();

        let diag_role_id = RoleId::new("ci-diag").unwrap();
        let diag_role = RoleSpec::elective(
            diag_role_id.clone(),
            Some("CI Diag"),
            "Elective CI diagnostic role",
            StepUpRequirement::None,
        )
        .unwrap();
        st.role_catalog.upsert_role(diag_role).unwrap();
        st.role_folio_index
            .set_role_folios(
                diag_role_id,
                BTreeSet::from([diag_folio]),
                &st.folio_catalog,
                &st.role_catalog,
            )
            .unwrap();

        enroll_passkey_and_bind(st, "baseline-user", &[BASELINE_ROLE_ID], "pk-base-1");
        enroll_passkey_and_bind(st, "diag-user", &[BASELINE_ROLE_ID, "ci-diag"], "pk-diag-1");
        let leases = st.role_leases.entry("diag-user".to_string()).or_default();
        leases.baseline_role = Some(RoleId::new(BASELINE_ROLE_ID).unwrap());
        leases
            .elective_roles
            .insert(RoleId::new("ci-diag").unwrap());

        // Also bind sys-unredacted user with system:unredacted.read (super-operator)
        enroll_passkey_and_bind(
            st,
            "sys-diag",
            &[BASELINE_ROLE_ID, SUPER_OPERATOR_ROLE_ID],
            "pk-sys-1",
        );
        let sup_rid = RoleId::new(SUPER_OPERATOR_ROLE_ID).unwrap();
        activate_server_role_lease(st, "sys-diag", &sup_rid, true, current_epoch_ms()).unwrap();
    });

    let app = create_router(state.clone());

    // 1. Baseline authenticated user receives REDACTED hostnames, node IDs, deep paths, and secrets
    for (uri, expected_sanitized_token) in [
        ("/health", "ctrl-host.example.invalid"),
        ("/api/cluster/nodes", "worker-node.example.invalid"),
        ("/api/cluster/status", "ctrl-host.example.invalid"),
        ("/api/ha/status", "ctrl-host.example.invalid"),
        ("/api/queue", "worker-node.example.invalid"),
        ("/api/jobs", "worker-node.example.invalid"),
        (
            "/api/jobs/job-unredacted-gate-1",
            "worker-node.example.invalid",
        ),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header("X-Proxy-Secret", PROXY_SECRET)
                    .header("X-Forwarded-User", "baseline-user")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(
            !text.contains(".corp.internal"),
            "baseline authenticated session on {uri} must not receive raw .corp.internal domain"
        );
        assert!(
            text.contains(expected_sanitized_token),
            "baseline authenticated session on {uri} must receive sanitized identifier"
        );
    }

    let base_log_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/jobs/job-unredacted-gate-1/log")
                .header("X-Proxy-Secret", PROXY_SECRET)
                .header("X-Forwarded-User", "baseline-user")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(base_log_resp.status(), StatusCode::OK);
    let base_log_bytes = axum::body::to_bytes(base_log_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let base_log = String::from_utf8(base_log_bytes.to_vec()).unwrap();
    assert!(
        base_log.contains(".../workspace/demo")
            && !base_log.contains("/var/lib/mu-ci-controller/workspace/demo"),
        "baseline session must receive truncated workspace path"
    );
    assert!(
        base_log.contains("192.0.###.42") && !base_log.contains(".corp.internal"),
        "baseline session must receive masked IPv4 and stripped internal domain"
    );
    assert!(
        !base_log.contains("jwt-secret-value")
            && !base_log.contains("ghp_testSecretValue123")
            && base_log.contains("Bearer [REDACTED]"),
        "baseline session must have secrets scrubbed"
    );

    // Baseline SSE /api/jobs/{id}/events must also redact paths, hosts, and secrets
    let base_sse_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/jobs/job-unredacted-gate-1/events")
                .header("X-Proxy-Secret", PROXY_SECRET)
                .header("X-Forwarded-User", "baseline-user")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(base_sse_resp.status(), StatusCode::OK);
    let mut base_stream = base_sse_resp.into_body().into_data_stream();
    let mut base_sse_text = String::new();
    while let Some(chunk) = base_stream.next().await {
        base_sse_text.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
        if base_sse_text.contains("event: log_init") && base_sse_text.contains("\n\n") {
            break;
        }
    }
    assert!(
        !base_sse_text.contains(".corp.internal")
            && base_sse_text.contains(".../workspace/demo")
            && !base_sse_text.contains("jwt-secret-value")
            && !base_sse_text.contains("ghp_testSecretValue123"),
        "baseline SSE job stream must redact topology, paths, and secrets"
    );

    // 2. Caller holding `ci:unredacted.read` receives UNREDACTED hostnames and paths,
    //    while secrets/tokens remain unconditionally scrubbed.
    for (uri, expected_raw) in [
        ("/health", ctrl_host),
        ("/api/cluster/nodes", worker_host),
        ("/api/cluster/status", ctrl_host),
        ("/api/ha/status", ctrl_host),
        ("/api/queue", worker_host),
        ("/api/jobs", worker_host),
        ("/api/jobs/job-unredacted-gate-1", worker_host),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(uri)
                    .header("X-Proxy-Secret", PROXY_SECRET)
                    .header("X-Forwarded-User", "diag-user")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(
            text.contains(expected_raw),
            "ci:unredacted.read session must receive raw host identifier"
        );
    }

    let diag_log_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/jobs/job-unredacted-gate-1/log")
                .header("X-Proxy-Secret", PROXY_SECRET)
                .header("X-Forwarded-User", "diag-user")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(diag_log_resp.status(), StatusCode::OK);
    let diag_log_bytes = axum::body::to_bytes(diag_log_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let diag_log = String::from_utf8(diag_log_bytes.to_vec()).unwrap();
    assert!(
        diag_log.contains("/var/lib/mu-ci-controller/workspace/demo")
            && diag_log.contains("worker-node.corp.internal (192.0.2.42)"),
        "ci:unredacted.read session must receive unredacted workspace paths and host identifiers"
    );
    assert!(
        !diag_log.contains("jwt-secret-value")
            && !diag_log.contains("ghp_testSecretValue123")
            && diag_log.contains("Bearer [REDACTED]"),
        "ci:unredacted.read session must still have secrets unconditionally scrubbed"
    );

    // 3. `ci:unredacted.read` SSE /api/jobs/{id}/events preserves paths/hosts while scrubbing secrets
    let diag_sse_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/jobs/job-unredacted-gate-1/events")
                .header("X-Proxy-Secret", PROXY_SECRET)
                .header("X-Forwarded-User", "diag-user")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(diag_sse_resp.status(), StatusCode::OK);
    let mut diag_stream = diag_sse_resp.into_body().into_data_stream();
    let mut diag_sse_text = String::new();
    while let Some(chunk) = diag_stream.next().await {
        diag_sse_text.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
        if diag_sse_text.contains("event: log_init") && diag_sse_text.contains("\n\n") {
            break;
        }
    }
    assert!(
        diag_sse_text.contains("/var/lib/mu-ci-controller/workspace/demo")
            && diag_sse_text.contains(worker_host)
            && !diag_sse_text.contains("jwt-secret-value")
            && !diag_sse_text.contains("ghp_testSecretValue123"),
        "ci:unredacted.read SSE job stream must keep paths/hosts while scrubbing secrets"
    );

    // 4. `system:unredacted.read` wildcard also grants unredacted CI responses (requires valid elevated cookie)
    let sys_eval = state
        .job_store
        .read_platform_auth(|st| st.introspect_session("sys-diag", current_epoch_ms()))
        .unwrap();
    assert!(sys_eval.has_unredacted_read(POLICY_CI_UNREDACTED_READ));
    let raw_node_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/cluster/nodes")
                .header("X-Proxy-Secret", PROXY_SECRET)
                .header("X-Forwarded-User", "sys-diag")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    // Without __Host-mu_elevated cookie, timed super-operator lease is inactive on browser routes -> redacted!
    let raw_node_bytes = axum::body::to_bytes(raw_node_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let raw_node_text = String::from_utf8(raw_node_bytes.to_vec()).unwrap();
    assert!(
        !raw_node_text.contains(".corp.internal"),
        "browser route without elevated cookie must remain redacted even if timed lease exists on server"
    );

    // With valid __Host-mu_elevated cookie, `system:unredacted.read` grants unredacted host identifiers!
    let elev_now = current_epoch_ms();
    let sys_epoch = state
        .job_store
        .read_platform_auth(|st| st.users.get("sys-diag").unwrap().elevation_epoch)
        .unwrap();
    let elev_token = mu_ci_controller::auth::sign_elevated_cookie(
        &state.config.elevation_signing_key(),
        &mu_ci_controller::auth::ElevatedCookieClaims {
            login_key: "sys-diag".to_string(),
            epoch: sys_epoch,
            issued_at_ms: elev_now,
            expires_at_ms: elev_now + 60_000,
        },
    )
    .unwrap();
    let elev_node_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/cluster/nodes")
                .header("X-Proxy-Secret", PROXY_SECRET)
                .header("X-Forwarded-User", "sys-diag")
                .header(
                    "Cookie",
                    format!(
                        "{}={}",
                        mu_ci_controller::auth::ELEVATED_COOKIE_NAME,
                        elev_token
                    ),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(elev_node_resp.status(), StatusCode::OK);
    let elev_node_bytes = axum::body::to_bytes(elev_node_resp.into_body(), usize::MAX)
        .await
        .unwrap();
    let elev_node_text = String::from_utf8(elev_node_bytes.to_vec()).unwrap();
    assert!(
        elev_node_text.contains(worker_host),
        "system:unredacted.read with valid elevated cookie must grant unredacted host identifiers"
    );

    // Verify `baseline-user` SSE dashboard `/api/events` also redacts topology
    let dash_sse_resp = app
        .oneshot(
            Request::builder()
                .uri("/api/events")
                .header("X-Proxy-Secret", PROXY_SECRET)
                .header("X-Forwarded-User", "baseline-user")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(dash_sse_resp.status(), StatusCode::OK);
    let mut dash_stream = dash_sse_resp.into_body().into_data_stream();
    let mut dash_text = String::new();
    while let Some(chunk) = dash_stream.next().await {
        dash_text.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
        if dash_text.contains("event: cluster") && dash_text.contains("\n\n") {
            break;
        }
    }
    assert!(
        !dash_text.contains(".corp.internal") && dash_text.contains("worker-node.example.invalid"),
        "baseline dashboard SSE stream must redact worker hostnames"
    );
    let _ = Value::Null;
}
