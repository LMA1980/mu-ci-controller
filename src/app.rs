use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{header, HeaderMap, Method, Request, StatusCode},
    middleware::{self, Next},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Json, Response,
    },
    routing::{delete, get, post, put},
    Router,
};
use chrono::Utc;
use serde::Deserialize;
use std::convert::Infallible;
use std::sync::Arc;

use crate::badge;
use crate::job::JobStatus;
use crate::webhook::{handle_webhook, AppState};

pub fn create_router(state: Arc<AppState>) -> Router {
    let router = Router::new()
        .route("/health", get(health_check))
        .route("/api/health", get(health_check))
        .route("/webhook", post(handle_webhook))
        .route("/queue", get(get_queue))
        .route("/api/queue", get(get_queue))
        .route("/api/ci/queue", get(get_queue))
        .route("/events", get(handle_events))
        .route("/api/events", get(handle_events))
        .route("/jobs/{id}/events", get(handle_job_events))
        .route("/api/jobs/{id}/events", get(handle_job_events))
        .route("/jobs", get(list_jobs))
        .route("/api/jobs", get(list_jobs))
        .route("/jobs/{id}", get(get_job))
        .route("/api/jobs/{id}", get(get_job))
        .route("/jobs/{id}/log", get(get_job_log))
        .route("/api/jobs/{id}/log", get(get_job_log))
        .route("/jobs/{id}/logs", get(get_job_log))
        .route("/api/jobs/{id}/logs", get(get_job_log))
        .route("/jobs/{id}/card.svg", get(get_job_card))
        .route("/api/jobs/{id}/card.svg", get(get_job_card))
        .route("/jobs/{id}/resume", post(resume_job_handler))
        .route("/api/jobs/{id}/resume", post(resume_job_handler))
        .route("/jobs/{id}/retry", post(resume_job_handler))
        .route("/api/jobs/{id}/retry", post(resume_job_handler))
        .route("/jobs/{id}/restart", post(restart_job_handler))
        .route("/api/jobs/{id}/restart", post(restart_job_handler))
        .route("/jobs/{id}/cancel", post(cancel_job_handler))
        .route("/api/jobs/{id}/cancel", post(cancel_job_handler))
        .route("/sandboxes", get(get_sandboxes))
        .route("/api/sandboxes", get(get_sandboxes))
        .route("/api/ci/sandboxes", get(get_sandboxes))
        .route(
            "/jobs/{id}/submodules/{submodule}/card.svg",
            get(get_job_submodule_card),
        )
        .route(
            "/api/jobs/{id}/submodules/{submodule}/card.svg",
            get(get_job_submodule_card),
        )
        // Read-only console API & Platform Auth / Folio / Passkey Registry (MuConsole v6)
        .route(
            "/api/auth/session",
            get(crate::console::platform_auth::auth_session),
        )
        .route(
            "/api/auth/redeem",
            post(crate::console::platform_auth::redeem_invite),
        )
        .route(
            "/api/auth/profile",
            get(crate::console::platform_auth::get_profile)
                .put(crate::console::platform_auth::update_profile)
                .patch(crate::console::platform_auth::update_profile),
        )
        .route(
            "/api/auth/passkeys",
            get(crate::console::platform_auth::list_passkeys),
        )
        .route(
            "/api/auth/passkeys/challenge",
            post(crate::console::platform_auth::passkey_assert_start),
        )
        .route(
            "/api/auth/passkeys/assert/start",
            post(crate::console::platform_auth::passkey_assert_start),
        )
        .route(
            "/api/auth/passkeys/assert/finish",
            post(crate::console::platform_auth::passkey_assert_finish),
        )
        .route(
            "/api/auth/passkeys/manage/start",
            post(crate::console::platform_auth::passkey_assert_start),
        )
        .route(
            "/api/auth/passkeys/manage/finish",
            post(crate::console::platform_auth::passkey_assert_finish),
        )
        .route(
            "/api/auth/passkeys/register/start",
            post(crate::console::platform_auth::passkey_register_start),
        )
        .route(
            "/api/auth/passkeys/register/challenge",
            post(crate::console::platform_auth::passkey_register_start),
        )
        .route(
            "/api/auth/passkeys/register/finish",
            post(crate::console::platform_auth::passkey_register_finish),
        )
        .route(
            "/api/auth/passkeys/register/verify",
            post(crate::console::platform_auth::passkey_register_finish),
        )
        .route(
            "/api/auth/passkeys/{credential_id}",
            delete(crate::console::platform_auth::delete_passkey),
        )
        .route(
            "/api/auth/passkeys/{credential_id}/delete",
            post(crate::console::platform_auth::delete_passkey),
        )
        .route(
            "/api/auth/roles",
            get(crate::console::platform_auth::list_roles)
                .post(crate::console::platform_auth::upsert_role)
                .put(crate::console::platform_auth::upsert_role),
        )
        .route(
            "/api/auth/roles/lock",
            post(crate::console::platform_auth::elevate_lock_all),
        )
        .route(
            "/api/auth/roles/{role_id}",
            put(crate::console::platform_auth::upsert_role_by_id)
                .delete(crate::console::platform_auth::delete_role),
        )
        .route(
            "/api/auth/roles/{role_id}/enable",
            post(crate::console::platform_auth::enable_role),
        )
        .route(
            "/api/auth/roles/{role_id}/disable",
            post(crate::console::platform_auth::disable_role),
        )
        .route(
            "/api/auth/roles/{role_id}/renew/start",
            post(crate::console::platform_auth::renew_role_start),
        )
        .route(
            "/api/auth/roles/{role_id}/renew",
            post(crate::console::platform_auth::renew_role_finish),
        )
        .route(
            "/api/auth/elevate/start",
            post(crate::console::platform_auth::elevate_start),
        )
        .route(
            "/api/auth/elevate/challenge",
            post(crate::console::platform_auth::elevate_start),
        )
        .route(
            "/api/auth/elevate/finish",
            post(crate::console::platform_auth::elevate_finish),
        )
        .route(
            "/api/auth/elevate/verify",
            post(crate::console::platform_auth::elevate_finish),
        )
        .route(
            "/api/auth/elevate/lock-all",
            post(crate::console::platform_auth::elevate_lock_all),
        )
        .route(
            "/api/auth/activity",
            post(crate::console::platform_auth::record_activity),
        )
        .route(
            "/api/auth/folios",
            get(crate::console::platform_auth::list_folios)
                .post(crate::console::platform_auth::upsert_folio)
                .put(crate::console::platform_auth::upsert_folio),
        )
        .route(
            "/api/auth/folios/{folio_id}",
            put(crate::console::platform_auth::upsert_folio_by_id)
                .delete(crate::console::platform_auth::delete_folio),
        )
        .route(
            "/api/auth/role-folio-index",
            get(crate::console::platform_auth::get_role_folio_index)
                .put(crate::console::platform_auth::put_role_folio_index)
                .post(crate::console::platform_auth::put_role_folio_index),
        )
        .route(
            "/api/auth/users",
            get(crate::console::platform_auth::list_users),
        )
        .route(
            "/api/auth/users/{github_login}",
            delete(crate::console::platform_auth::revoke_user),
        )
        .route(
            "/api/auth/users/{github_login}/roles",
            put(crate::console::platform_auth::set_user_roles)
                .post(crate::console::platform_auth::set_user_roles),
        )
        .route(
            "/api/auth/users/{github_login}/passkeys",
            delete(crate::console::platform_auth::admin_reset_user_passkeys),
        )
        .route(
            "/api/auth/users/{github_login}/passkeys/reset",
            post(crate::console::platform_auth::admin_reset_user_passkeys)
                .delete(crate::console::platform_auth::admin_reset_user_passkeys),
        )
        .route(
            "/api/auth/invites",
            get(crate::console::platform_auth::list_invites)
                .post(crate::console::platform_auth::create_invite),
        )
        .route(
            "/api/auth/invites/{invite_id}",
            delete(crate::console::platform_auth::revoke_invite),
        )
        .route(
            "/api/internal/auth/snapshot",
            get(crate::console::platform_auth::internal_auth_snapshot),
        )
        .route(
            "/internal/auth/v1/sessions/{login}",
            get(crate::console::platform_auth::internal_auth_session_introspect),
        )
        .route(
            "/internal/auth/v1/events",
            get(crate::console::platform_auth::internal_auth_events_sse),
        )
        .route("/api/repos", get(crate::console::api::list_repos))
        .route(
            "/api/repos/prune",
            post(crate::console::api::prune_repos_handler),
        )
        .route(
            "/api/repos/{owner}/{repo}",
            delete(crate::console::api::retire_repo_handler),
        )
        .route(
            "/api/repos/{owner}/{repo}/summary",
            get(crate::console::api::repo_summary),
        )
        .route(
            "/api/repos/{owner}/{repo}/topology",
            get(crate::console::api::repo_topology),
        )
        // Cluster Fabric Nodes, Status, HA Failover & Tunnel
        .route("/api/cluster/nodes", get(get_cluster_nodes))
        .route("/cluster/status", get(get_cluster_status))
        .route("/api/cluster/status", get(get_cluster_status))
        .route("/ha/status", get(get_ha_status))
        .route("/api/ha/status", get(get_ha_status))
        .route("/ha/promote", post(promote_ha_handler))
        .route("/api/ha/promote", post(promote_ha_handler))
        .route("/ha/demote", post(demote_ha_handler))
        .route("/api/ha/demote", post(demote_ha_handler))
        .route(
            "/api/cluster/tunnel",
            get(crate::tunnel::handle_cluster_tunnel),
        )
        // Dynamic Status Badges & Cards
        .route("/badges/{owner}/{repo}/status.svg", get(get_repo_badge))
        .route(
            "/badges/{owner}/{repo}/{branch}/status.svg",
            get(get_branch_badge),
        )
        .route(
            "/badges/{owner}/{repo}/score.svg",
            get(get_repo_score_badge),
        )
        .route(
            "/badges/{owner}/{repo}/{branch}/score.svg",
            get(get_branch_score_badge),
        )
        .route(
            "/badges/{owner}/{repo}/coverage.svg",
            get(get_repo_coverage_badge),
        )
        .route(
            "/badges/{owner}/{repo}/{branch}/coverage.svg",
            get(get_branch_coverage_badge),
        )
        .route(
            "/badges/{owner}/{repo}/benchmark.svg",
            get(get_repo_benchmark_badge),
        )
        .route(
            "/badges/{owner}/{repo}/{branch}/benchmark.svg",
            get(get_branch_benchmark_badge),
        )
        .route("/badges/{owner}/{repo}/shield.json", get(get_repo_shield))
        .route(
            "/badges/{owner}/{repo}/{branch}/shield.json",
            get(get_branch_shield),
        )
        .route("/cards/{owner}/{repo}/card.svg", get(get_repo_card))
        .route(
            "/cards/{owner}/{repo}/{branch}/card.svg",
            get(get_branch_card),
        )
        // Submodule Badges & Cards
        .route(
            "/badges/{owner}/{repo}/submodules/{submodule}/status.svg",
            get(get_submodule_badge),
        )
        .route(
            "/badges/{owner}/{repo}/{branch}/submodules/{submodule}/status.svg",
            get(get_branch_submodule_badge),
        )
        .route(
            "/badges/{owner}/{repo}/submodules/{submodule}/score.svg",
            get(get_submodule_score_badge),
        )
        .route(
            "/badges/{owner}/{repo}/{branch}/submodules/{submodule}/score.svg",
            get(get_branch_submodule_score_badge),
        )
        .route(
            "/badges/{owner}/{repo}/submodules/{submodule}/coverage.svg",
            get(get_submodule_coverage_badge),
        )
        .route(
            "/badges/{owner}/{repo}/{branch}/submodules/{submodule}/coverage.svg",
            get(get_branch_submodule_coverage_badge),
        )
        .route(
            "/badges/{owner}/{repo}/submodules/{submodule}/benchmark.svg",
            get(get_submodule_benchmark_badge),
        )
        .route(
            "/badges/{owner}/{repo}/{branch}/submodules/{submodule}/benchmark.svg",
            get(get_branch_submodule_benchmark_badge),
        )
        .route(
            "/cards/{owner}/{repo}/submodules/{submodule}/card.svg",
            get(get_submodule_card),
        )
        .route(
            "/cards/{owner}/{repo}/{branch}/submodules/{submodule}/card.svg",
            get(get_branch_submodule_card),
        )
        .route("/", get(health_check))
        .with_state(state.clone())
        .layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_readonly_service_token_scope,
        ));

    let alt_svc_port = state.config.quic_alt_svc_port.or_else(|| {
        state
            .config
            .quic_bind_addr
            .as_ref()
            .and_then(|a| a.parse::<std::net::SocketAddr>().ok().map(|s| s.port()))
    });

    if let Some(port) = alt_svc_port {
        let max_age = state.config.quic_alt_svc_max_age.unwrap_or(86400);
        crate::quic::attach_alt_svc_header(
            router,
            crate::quic::AltSvcConfig::new(port).with_max_age(max_age),
        )
    } else {
        router
    }
}

fn extract_query_api_key(query: Option<&str>) -> Option<String> {
    let raw = query?;
    let mut fallback_token: Option<String> = None;
    for (k, v) in url::form_urlencoded::parse(raw.as_bytes()) {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            continue;
        }
        if k == "api_key" {
            return Some(trimmed.to_string());
        }
        if k == "token" && fallback_token.is_none() {
            fallback_token = Some(trimmed.to_string());
        }
    }
    fallback_token
}

fn is_readonly_token_route_allowed(method: &Method, path: &str) -> bool {
    if method != Method::GET && method != Method::HEAD {
        return false;
    }
    if path.contains("..") || path.contains("//") {
        return false;
    }
    let normalized = if path.len() > 1 {
        path.trim_end_matches('/')
    } else {
        path
    };
    matches!(
        normalized,
        "/" | "/health"
            | "/api/health"
            | "/ha/status"
            | "/api/ha/status"
            | "/api/cluster/nodes"
            | "/cluster/status"
            | "/api/cluster/status"
            | "/sandboxes"
            | "/api/sandboxes"
            | "/api/ci/sandboxes"
            | "/queue"
            | "/api/queue"
            | "/api/ci/queue"
            | "/events"
            | "/api/events"
            | "/jobs"
            | "/api/jobs"
            | "/api/repos"
            | "/api/auth/folios"
            | "/api/auth/session"
    ) || normalized.starts_with("/jobs/")
        || normalized.starts_with("/api/jobs/")
        || normalized.starts_with("/api/repos/")
        || normalized.starts_with("/badges/")
        || normalized.starts_with("/cards/")
}

async fn enforce_readonly_service_token_scope(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let query_key = extract_query_api_key(req.uri().query());
    let query_key_ref = query_key.as_deref();
    if crate::console::platform_auth::resolve_service_token_tier(
        &state.config,
        req.headers(),
        query_key_ref,
    ) == crate::console::platform_auth::ServiceTokenTier::ReadOnly
        && !is_readonly_token_route_allowed(req.method(), req.uri().path())
    {
        return crate::console::platform_auth::authorization_denied_response();
    }
    next.run(req).await
}

fn json_response(status: StatusCode, val: serde_json::Value) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "application/json; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache, no-store, must-revalidate"),
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
        ],
        Json(val),
    )
        .into_response()
}

fn check_policy_gate(
    state: &AppState,
    headers: &HeaderMap,
    query_key: Option<&str>,
    policy: &str,
) -> Option<Response> {
    crate::console::platform_auth::EvaluatedRequestAuth::evaluate(
        &state.config,
        &state.job_store,
        headers,
        query_key,
    )
    .gate_policy(policy)
}

fn check_public_read_gate(state: &AppState, headers: &HeaderMap, policy: &str) -> Option<Response> {
    crate::console::platform_auth::EvaluatedRequestAuth::evaluate(
        &state.config,
        &state.job_store,
        headers,
        None,
    )
    .gate_public_read(policy)
}

fn has_ci_unredacted_read(state: &AppState, headers: &HeaderMap, query_key: Option<&str>) -> bool {
    crate::console::platform_auth::EvaluatedRequestAuth::evaluate(
        &state.config,
        &state.job_store,
        headers,
        query_key,
    )
    .has_unredacted_read(mu_auth::POLICY_CI_UNREDACTED_READ)
}

fn parse_node_alias_map() -> Vec<(String, String)> {
    let mut map = Vec::new();
    let val = std::env::var("MUCI_NODE_MAP")
        .or_else(|_| std::env::var("MUCONDE_NODE_MAP"))
        .or_else(|_| std::env::var("MU_REDACT_HOSTNAMES"));
    if let Ok(entries) = val {
        for entry in entries.split(',') {
            if let Some((k, v)) = entry.split_once('=').or_else(|| entry.split_once(':')) {
                let k_trim = k.trim().to_ascii_lowercase();
                let v_trim = v.trim().to_string();
                if !k_trim.is_empty() && !v_trim.is_empty() {
                    map.push((k_trim, v_trim));
                }
            }
        }
    }
    map
}

pub(crate) fn sanitize_public_node_id(raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();
    for (k, v) in parse_node_alias_map() {
        if lower.contains(&k) {
            return v;
        }
    }
    if (lower.starts_with("node-") || lower.starts_with("worker-")) && !lower.contains('.') {
        return raw.to_string();
    }
    for suffix in &[
        ".corp.internal",
        ".cluster.internal",
        ".local",
        ".internal",
        ".lan",
    ] {
        if lower.contains(suffix) {
            return lower.replace(suffix, ".example.invalid");
        }
    }
    if lower == "corp.internal" || lower == "local" || lower == "internal" || lower == "lan" {
        return "example.invalid".to_string();
    }
    raw.to_string()
}

fn sanitize_cluster_node(node: &mut crate::cluster::ClusterNodeView) {
    node.node_id = sanitize_public_node_id(&node.node_id);
    for tag in &mut node.tags {
        *tag = sanitize_public_node_id(tag);
    }
}

fn sanitize_job_record(job: &mut crate::job::JobRecord) {
    for stage in &mut job.stages {
        if let Some(ref node) = stage.assigned_node {
            stage.assigned_node = Some(sanitize_public_node_id(node));
        }
        for tag in &mut stage.tags {
            *tag = sanitize_public_node_id(tag);
        }
        match stage.status {
            crate::job::StageStatus::Assigned {
                ref mut node_id, ..
            } => {
                *node_id = sanitize_public_node_id(node_id);
            }
            crate::job::StageStatus::Running {
                ref mut node_id, ..
            } => {
                *node_id = sanitize_public_node_id(node_id);
            }
            _ => {}
        }
    }
}

fn sanitize_queue_snapshot(snap: &mut crate::job::QueueSnapshot) {
    if let Some(ref mut active) = snap.active_job {
        sanitize_job_record(&mut active.record);
    }
    for item in &mut snap.active_jobs {
        sanitize_job_record(&mut item.record);
    }
    for item in &mut snap.queued_jobs {
        sanitize_job_record(&mut item.record);
    }
    for job in &mut snap.recent_jobs {
        sanitize_job_record(job);
    }
}

struct JobConformalAnnotation {
    conformal_eta: Option<crate::conformal::ConformalEtaInterval>,
    stage_conformal_etas:
        std::collections::BTreeMap<String, crate::conformal::ConformalEtaInterval>,
    runtime_anomaly_advisory: bool,
    runtime_anomaly_events: Vec<crate::conformal::RuntimeAnomalyAdvisory>,
}

fn compute_job_conformal_annotation(
    state: &AppState,
    record: &crate::job::JobRecord,
    node_meta: &std::collections::HashMap<String, (String, String)>,
    now: chrono::DateTime<Utc>,
) -> JobConformalAnnotation {
    let mut stage_conformal_etas = std::collections::BTreeMap::new();
    let mut active_stage_etas = Vec::new();
    let mut runtime_anomaly_events = Vec::new();
    let timeout_secs = state.config.job_timeout_seconds;

    for stage in &record.stages {
        let owned_fallback: Option<(String, String)>;
        let (arch, cluster) = match stage
            .assigned_node
            .as_deref()
            .and_then(|nid| node_meta.get(nid))
        {
            Some((a, c)) => (a.as_str(), c.as_str()),
            None => {
                let inferred_arch = stage
                    .tags
                    .iter()
                    .find_map(|t| {
                        let lower = t.to_ascii_lowercase();
                        matches!(lower.as_str(), "riscv64" | "x86_64" | "aarch64").then_some(lower)
                    })
                    .unwrap_or_else(|| "unknown".to_string());
                let inferred_cluster =
                    crate::dag_priority::CpuCluster::infer(&inferred_arch, &stage.tags);
                owned_fallback = Some((inferred_arch, inferred_cluster.as_str().to_string()));
                let (ref a, ref c) = owned_fallback.as_ref().unwrap();
                (a.as_str(), c.as_str())
            }
        };

        let eta =
            state
                .job_store
                .predict_stage_eta(&record.job.repo_name, &stage.id, arch, cluster);
        if matches!(
            stage.status,
            crate::job::StageStatus::Pending
                | crate::job::StageStatus::Assigned { .. }
                | crate::job::StageStatus::Running { .. }
        ) {
            active_stage_etas.push(eta.clone());
        }
        if let crate::job::StageStatus::Running { started_at, .. } = stage.status {
            let elapsed_secs = (now - started_at).num_seconds().max(0) as u64;
            if let Some(adv) = crate::conformal::evaluate_runtime_anomaly_advisory(
                &stage.id,
                elapsed_secs,
                &eta,
                timeout_secs,
            ) {
                runtime_anomaly_events.push(adv);
            }
        }
        stage_conformal_etas.insert(stage.id.clone(), eta);
    }

    let conformal_eta = crate::conformal::aggregate_job_eta(&active_stage_etas);
    let runtime_anomaly_advisory = runtime_anomaly_events
        .iter()
        .any(|e| e.exceeds_conformal_upper);

    JobConformalAnnotation {
        conformal_eta,
        stage_conformal_etas,
        runtime_anomaly_advisory,
        runtime_anomaly_events,
    }
}

fn apply_conformal_annotation(
    obj: &mut serde_json::Map<String, serde_json::Value>,
    ann: &JobConformalAnnotation,
) {
    if let Some(ref eta) = ann.conformal_eta {
        obj.insert("conformal_eta".to_string(), serde_json::json!(eta));
    }
    if !ann.stage_conformal_etas.is_empty() {
        obj.insert(
            "stage_conformal_etas".to_string(),
            serde_json::json!(&ann.stage_conformal_etas),
        );
    }
    obj.insert(
        "runtime_anomaly_advisory".to_string(),
        serde_json::json!(ann.runtime_anomaly_advisory),
    );
    if !ann.runtime_anomaly_events.is_empty() {
        obj.insert(
            "runtime_anomaly_events".to_string(),
            serde_json::json!(&ann.runtime_anomaly_events),
        );
    }
}

async fn build_filtered_queue_snapshot(
    state: &AppState,
    unredacted: bool,
) -> crate::job::QueueSnapshot {
    let mut snap = state.job_store.queue_snapshot().await;
    let retired = state.console.retired_repos().await;
    if !retired.is_empty() {
        snap.recent_jobs
            .retain(|rec| !retired.contains_key(&rec.job.repo_name.to_ascii_lowercase()));
    }
    if !unredacted {
        sanitize_queue_snapshot(&mut snap);
    }
    snap
}

pub async fn health_check(headers: HeaderMap, State(state): State<Arc<AppState>>) -> Response {
    let unredacted = has_ci_unredacted_read(&state, &headers, None);
    let controller_id = if unredacted {
        state.config.node_id.clone()
    } else {
        sanitize_public_node_id(&state.config.node_id)
    };
    let io_ok = state.job_store.is_disk_io_healthy()
        && matches!(
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                tokio::fs::metadata(&state.config.workspace_dir),
            )
            .await,
            Ok(Ok(_))
        );
    if !io_ok {
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({
                "status": "unhealthy",
                "reason": "workspace_dir_io_unavailable",
                "controller_id": controller_id,
                "ha_role": state.job_store.ha_role().as_str(),
            }),
        );
    }

    if state.config.ha_role == crate::config::HaRoleConfig::Leader && !state.job_store.is_leader() {
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({
                "status": "standby_demoted",
                "reason": "leader_lease_lost",
                "controller_id": controller_id,
                "ha_role": state.job_store.ha_role().as_str(),
            }),
        );
    }

    let snap = state.job_store.queue_snapshot().await;
    json_response(
        StatusCode::OK,
        serde_json::json!({
            "status": "ok",
            "service": "ActionRunner-rs",
            "arch": std::env::consts::ARCH,
            "version": env!("CARGO_PKG_VERSION"),
            "controller_id": controller_id,
            "ha_role": state.job_store.ha_role().as_str(),
            "queue_status": snap.status,
            "queue_depth": snap.queue_depth,
            "concurrency": snap.concurrency,
            "queued_jobs": snap.stats.queued_jobs,
            "running_jobs": snap.stats.running_jobs,
            "completed_jobs": snap.stats.completed_jobs,
        }),
    )
}

pub async fn get_queue(headers: HeaderMap, State(state): State<Arc<AppState>>) -> Response {
    if let Some(denied) = check_public_read_gate(&state, &headers, "ci:queue.read") {
        return denied;
    }
    let unredacted = has_ci_unredacted_read(&state, &headers, None);
    let raw_snap = state.job_store.queue_snapshot().await;
    let node_meta = state.cluster.node_arch_cluster_map().await;
    let now = Utc::now();
    let mut annotations: std::collections::HashMap<String, JobConformalAnnotation> =
        std::collections::HashMap::new();
    for item in raw_snap
        .active_jobs
        .iter()
        .chain(raw_snap.queued_jobs.iter())
    {
        annotations.insert(
            item.record.job.id.clone(),
            compute_job_conformal_annotation(&state, &item.record, &node_meta, now),
        );
    }
    let snap = build_filtered_queue_snapshot(&state, unredacted).await;
    let mut val = serde_json::to_value(snap).unwrap();
    if let Some(active) = val.get_mut("active_job").and_then(|v| v.as_object_mut()) {
        if let Some(jid) = active
            .get("record")
            .and_then(|r| r.get("job"))
            .and_then(|j| j.get("id"))
            .and_then(|id| id.as_str())
        {
            if let Some(ann) = annotations.get(jid) {
                apply_conformal_annotation(active, ann);
            }
        }
    }
    for list_key in ["active_jobs", "queued_jobs"] {
        if let Some(arr) = val.get_mut(list_key).and_then(|v| v.as_array_mut()) {
            for item in arr {
                if let Some(obj) = item.as_object_mut() {
                    let jid = obj
                        .get("record")
                        .and_then(|r| r.get("job"))
                        .and_then(|j| j.get("id"))
                        .and_then(|id| id.as_str())
                        .map(str::to_string);
                    if let Some(ref id) = jid {
                        if let Some(ann) = annotations.get(id) {
                            apply_conformal_annotation(obj, ann);
                        }
                    }
                }
            }
        }
    }
    json_response(StatusCode::OK, val)
}

pub(crate) fn is_verified_mtls_peer(state: &AppState, extensions: &axum::http::Extensions) -> bool {
    extensions
        .get::<crate::tls::VerifiedMtlsClient>()
        .is_some_and(|client| {
            crate::tls::is_mtls_san_allowed(&client.sans, &state.config.mtls_allowed_sans)
        })
}

pub async fn get_cluster_nodes(
    extensions: axum::http::Extensions,
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> Response {
    let verified_mtls = is_verified_mtls_peer(&state, &extensions);
    if !verified_mtls {
        if let Some(denied) = check_public_read_gate(&state, &headers, "ci:nodes.read") {
            return denied;
        }
    }
    let unredacted = verified_mtls || has_ci_unredacted_read(&state, &headers, None);
    let mut nodes = state.cluster.list_nodes_view().await;
    if !unredacted {
        for node in &mut nodes {
            sanitize_cluster_node(node);
        }
    }
    json_response(StatusCode::OK, serde_json::to_value(nodes).unwrap())
}

#[derive(Debug, Clone, serde::Serialize)]
struct SandboxProfileDto {
    profile_name: String,
    backend: String,
    max_pids: u32,
    max_slots: u32,
    thread_budget: u32,
    hardware_target: String,
    allow_network: bool,
    allowed_egress_hosts: Vec<String>,
    required_memlock_kb: u64,
    require_set_ai_thread: bool,
    tools: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    read_paths: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    write_paths: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    exec_paths: Vec<String>,
}

/// Returns declarative sandbox profiles and effective grant constraints derived
/// from registered tool adapters and online cluster node capabilities.
pub async fn get_sandboxes(
    extensions: axum::http::Extensions,
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> Response {
    let verified_mtls = is_verified_mtls_peer(&state, &extensions);
    if !verified_mtls {
        if let Some(denied) = check_public_read_gate(&state, &headers, "ci:sandboxes.read") {
            return denied;
        }
    }
    let unredacted = verified_mtls || has_ci_unredacted_read(&state, &headers, None);
    let nodes = state.cluster.list_nodes_view().await;
    let online_nodes: Vec<_> = nodes.iter().filter(|n| n.is_online).collect();
    let max_slots = online_nodes
        .iter()
        .map(|n| n.max_slots)
        .max()
        .unwrap_or(1)
        .max(1);
    let thread_budget = std::env::var("CARGO_BUILD_JOBS")
        .ok()
        .and_then(|v| v.trim().parse::<u32>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(1);

    let mut arches = std::collections::BTreeSet::new();
    for n in &online_nodes {
        let arch = n.arch.trim();
        if !arch.is_empty() {
            arches.insert(arch.to_string());
        }
    }
    let hardware_target = if arches.is_empty() {
        "fleet".to_string()
    } else {
        arches.into_iter().collect::<Vec<_>>().join(" / ")
    };

    let backend = if cfg!(target_os = "linux") {
        "KernelSandbox (Landlock+cgroupv2+seccomp)".to_string()
    } else {
        "KernelSandbox".to_string()
    };

    let registry = mu_ci_tools::ToolRegistry::with_builtin_adapters();
    #[derive(Ord, PartialOrd, Eq, PartialEq)]
    struct GroupKey {
        allow_network: bool,
        required_memlock_kb: u64,
        egress: Vec<String>,
    }
    let mut groups: std::collections::BTreeMap<
        GroupKey,
        (Vec<String>, mu_ci_tools::SandboxProfileRequirement),
    > = std::collections::BTreeMap::new();

    for tool_name in registry.tool_names() {
        let Ok(adapter) = registry.get(tool_name) else {
            continue;
        };
        let inv = mu_ci_tools::ToolInvocation::new(tool_name, Vec::<String>::new());
        let req = adapter.sandbox_profile(&inv);
        let mut egress: Vec<String> = req
            .allowed_egress_hosts
            .iter()
            .map(|h| h.trim().to_string())
            .filter(|h| !h.is_empty())
            .collect();
        egress.sort();
        egress.dedup();
        let key = GroupKey {
            allow_network: req.allow_network,
            required_memlock_kb: req.required_memlock_kb,
            egress,
        };
        groups
            .entry(key)
            .or_insert_with(|| (Vec::new(), req))
            .0
            .push(tool_name.to_string());
    }

    let mut sandboxes = Vec::with_capacity(groups.len());
    for (idx, (key, (mut tools, req))) in groups.into_iter().enumerate() {
        tools.sort();
        let profile_name = if !key.allow_network {
            if key.required_memlock_kb > 0 {
                format!("KernelSandbox::offline-{}k", key.required_memlock_kb)
            } else {
                "KernelSandbox::offline".to_string()
            }
        } else if key.egress.is_empty() {
            format!("KernelSandbox::restricted-{}", idx + 1)
        } else {
            format!("KernelSandbox::egress-{}", idx + 1)
        };
        let (read_paths, write_paths, exec_paths) = if unredacted {
            (req.readable_dirs, req.writable_dirs, req.exec_binaries)
        } else {
            (Vec::new(), Vec::new(), Vec::new())
        };
        sandboxes.push(SandboxProfileDto {
            profile_name,
            backend: backend.clone(),
            max_pids: 256,
            max_slots,
            thread_budget,
            hardware_target: hardware_target.clone(),
            allow_network: key.allow_network,
            allowed_egress_hosts: key.egress,
            required_memlock_kb: key.required_memlock_kb,
            require_set_ai_thread: false,
            tools,
            read_paths,
            write_paths,
            exec_paths,
        });
    }

    json_response(
        StatusCode::OK,
        serde_json::json!({
            "sandboxes": sandboxes,
            "total_profiles": sandboxes.len(),
            "online_nodes": online_nodes.len(),
            "controller_max_pids": 256,
        }),
    )
}

pub async fn get_cluster_status(
    extensions: axum::http::Extensions,
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
) -> Response {
    let verified_mtls = is_verified_mtls_peer(&state, &extensions);
    if !verified_mtls {
        if let Some(denied) = check_public_read_gate(&state, &headers, "ci:nodes.read") {
            return denied;
        }
    }
    let unredacted = verified_mtls || has_ci_unredacted_read(&state, &headers, None);
    let mut nodes = state.cluster.list_nodes_view().await;
    let online_nodes = nodes.iter().filter(|n| n.is_online).count();
    let snap = state.job_store.queue_snapshot().await;
    let mut lease = state.job_store.storage().get_leader_lease();
    let controller_id = if unredacted {
        state.config.node_id.clone()
    } else {
        sanitize_public_node_id(&state.config.node_id)
    };
    let mut toolchain_snap = state.cluster.toolchain_snapshot().await;
    if !unredacted {
        for node in &mut nodes {
            sanitize_cluster_node(node);
        }
        if let Some(ref mut l) = lease {
            l.holder_id = sanitize_public_node_id(&l.holder_id);
        }
        for (nid, _) in &mut toolchain_snap.node_versions {
            *nid = sanitize_public_node_id(nid);
        }
        for drift in &mut toolchain_snap.drift_details {
            drift.node_id = sanitize_public_node_id(&drift.node_id);
        }
    }
    json_response(
        StatusCode::OK,
        serde_json::json!({
            "status": "ok",
            "controller_id": controller_id,
            "ha_role": state.job_store.ha_role().as_str(),
            "ha_policy": state.config.ha_role.as_str(),
            "leader_lease": lease,
            "queue_status": snap.status,
            "queue_depth": snap.queue_depth,
            "online_nodes": online_nodes,
            "cluster_rust_semver": toolchain_snap.canonical_semver,
            "toolchain_drift_detected": toolchain_snap.drift_detected,
            "toolchain_drift_details": toolchain_snap.drift_details,
            "nodes": nodes
        }),
    )
}

pub async fn get_ha_status(headers: HeaderMap, State(state): State<Arc<AppState>>) -> Response {
    if let Some(denied) = check_public_read_gate(&state, &headers, "ci:ha.read") {
        return denied;
    }
    let unredacted = has_ci_unredacted_read(&state, &headers, None);
    let mut lease = state.job_store.storage().get_leader_lease();
    let controller_id = if unredacted {
        state.config.node_id.clone()
    } else {
        sanitize_public_node_id(&state.config.node_id)
    };
    if !unredacted {
        if let Some(ref mut l) = lease {
            l.holder_id = sanitize_public_node_id(&l.holder_id);
        }
    }
    json_response(
        StatusCode::OK,
        serde_json::json!({
            "status": "ok",
            "controller_id": controller_id,
            "ha_role": state.job_store.ha_role().as_str(),
            "ha_policy": state.config.ha_role.as_str(),
            "lease_ttl_seconds": state.config.lease_ttl_seconds,
            "standby_sync_seconds": state.config.standby_sync_seconds,
            "leader_lease": lease,
        }),
    )
}

pub async fn promote_ha_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Response {
    if let Some(denied) = check_policy_gate(&state, &headers, None, "ci:ha.write") {
        return denied;
    }
    let rehydrated = state.promote_to_leader().await;
    let lease = state.job_store.storage().get_leader_lease();
    json_response(
        StatusCode::OK,
        serde_json::json!({
            "status": "ok",
            "controller_id": state.config.node_id,
            "ha_role": state.job_store.ha_role().as_str(),
            "rehydrated_jobs": rehydrated,
            "leader_lease": lease,
        }),
    )
}

pub async fn demote_ha_handler(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Some(denied) = check_policy_gate(&state, &headers, None, "ci:ha.write") {
        return denied;
    }
    let rehydrated = state.demote_to_standby().await;
    let lease = state.job_store.storage().get_leader_lease();
    json_response(
        StatusCode::OK,
        serde_json::json!({
            "status": "ok",
            "controller_id": state.config.node_id,
            "ha_role": state.job_store.ha_role().as_str(),
            "rehydrated_jobs": rehydrated,
            "leader_lease": lease,
        }),
    )
}

#[derive(Debug, Default, Deserialize)]
pub struct JobsQuery {
    pub repo: Option<String>,
    pub status: Option<String>,
    pub limit: Option<usize>,
}

pub async fn list_jobs(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Query(query): Query<JobsQuery>,
) -> Response {
    if let Some(denied) = check_public_read_gate(&state, &headers, "ci:jobs.read") {
        return denied;
    }
    let unredacted = has_ci_unredacted_read(&state, &headers, None);
    let snap = state.job_store.queue_snapshot().await;
    let all_jobs = state.job_store.list_jobs().await;

    let mut jobs: Vec<_> = all_jobs
        .into_iter()
        .filter(|rec| {
            if let Some(ref repo_filter) = query.repo {
                if !repo_filter.is_empty()
                    && !rec
                        .job
                        .repo_name
                        .to_ascii_lowercase()
                        .contains(&repo_filter.to_ascii_lowercase())
                {
                    return false;
                }
            }
            if let Some(ref status_filter) = query.status {
                let s = status_filter.to_ascii_lowercase();
                if !s.is_empty() && s != "all" {
                    let matches_status = match &rec.status {
                        JobStatus::Queued => s == "queued",
                        JobStatus::Running { .. } => s == "running",
                        JobStatus::Completed { exit_code: 0, .. } => {
                            s == "completed" || s == "passing" || s == "passed"
                        }
                        JobStatus::Completed { .. } | JobStatus::Failed { .. } => {
                            s == "failed" || s == "failing"
                        }
                        JobStatus::Skipped { .. } => s == "skipped" || s == "superseded",
                    };
                    if !matches_status {
                        return false;
                    }
                }
            }
            true
        })
        .collect();

    if let Some(limit) = query.limit {
        jobs.truncate(limit);
    }

    let node_meta = state.cluster.node_arch_cluster_map().await;
    let now = Utc::now();
    let annotations: Vec<JobConformalAnnotation> = jobs
        .iter()
        .map(|rec| compute_job_conformal_annotation(&state, rec, &node_meta, now))
        .collect();

    if !unredacted {
        for job in &mut jobs {
            sanitize_job_record(job);
        }
    }

    let job_ids: Vec<String> = jobs.iter().map(|j| j.job.id.clone()).collect();
    let active_job_id = snap.active_job.as_ref().map(|a| a.record.job.id.clone());
    let job_values: Vec<serde_json::Value> = jobs
        .iter()
        .zip(annotations.iter())
        .map(|(rec, ann)| {
            let mut v = serde_json::to_value(rec).unwrap();
            if let Some(obj) = v.as_object_mut() {
                apply_conformal_annotation(obj, ann);
            }
            v
        })
        .collect();

    let total = job_values.len();
    json_response(
        StatusCode::OK,
        serde_json::json!({
            "job_ids": job_ids,
            "total": total,
            "queue_depth": snap.queue_depth,
            "active_job_id": active_job_id,
            "stats": snap.stats,
            "jobs": job_values
        }),
    )
}

pub async fn get_job(
    headers: HeaderMap,
    State(state): State<Arc<AppState>>,
    Path(job_id): Path<String>,
) -> Response {
    if let Some(denied) = check_public_read_gate(&state, &headers, "ci:jobs.read") {
        return denied;
    }
    let unredacted = has_ci_unredacted_read(&state, &headers, None);
    match state.job_store.get_job(&job_id).await {
        Some(mut record) => {
            let node_meta = state.cluster.node_arch_cluster_map().await;
            let annotation =
                compute_job_conformal_annotation(&state, &record, &node_meta, Utc::now());
            if !unredacted {
                sanitize_job_record(&mut record);
            }
            let mut val = serde_json::to_value(&record).unwrap();
            if let Some(obj) = val.as_object_mut() {
                if let Some(pos) = state.job_store.job_queue_position(&job_id).await {
                    obj.insert("queue_position".to_string(), serde_json::json!(pos));
                }
                if let JobStatus::Running { started_at } = record.status {
                    let elapsed = (Utc::now() - started_at).num_seconds().max(0) as u64;
                    obj.insert("elapsed_secs".to_string(), serde_json::json!(elapsed));
                }
                apply_conformal_annotation(obj, &annotation);
            }
            json_response(StatusCode::OK, val)
        }
        None => json_response(
            StatusCode::NOT_FOUND,
            serde_json::json!({ "error": "Job not found", "job_id": job_id }),
        ),
    }
}

pub async fn get_job_log(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> Response {
    let eval = crate::console::platform_auth::EvaluatedRequestAuth::evaluate(
        &state.config,
        &state.job_store,
        &headers,
        None,
    );
    if let Some(denied) = eval.gate_policy("ci:jobs.logs.read") {
        return denied;
    }
    let unredacted = eval.has_unredacted_read(mu_auth::POLICY_CI_UNREDACTED_READ);

    let Some(mut record) = state.job_store.get_job(&job_id).await else {
        return (
            StatusCode::NOT_FOUND,
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
            ],
            "Job not found".to_string(),
        )
            .into_response();
    };
    if !unredacted {
        sanitize_job_record(&mut record);
    }

    let full_path = state.config.workspace_dir.join(&record.log_file);
    if !full_path.starts_with(&state.config.workspace_dir) {
        return (
            StatusCode::FORBIDDEN,
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
            ],
            "Forbidden: log path escapes workspace boundary".to_string(),
        )
            .into_response();
    }
    match tokio::fs::read_to_string(&full_path).await {
        Ok(content) if !content.is_empty() => (
            StatusCode::OK,
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (header::CACHE_CONTROL, "no-cache, no-store, must-revalidate"),
                (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
            ],
            format_log_for_viewer(&content, unredacted),
        )
            .into_response(),
        _ => {
            if let Some(shared_log) = state.job_store.get_job_log(&job_id) {
                return (
                    StatusCode::OK,
                    [
                        (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                        (header::CACHE_CONTROL, "no-cache, no-store, must-revalidate"),
                        (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
                    ],
                    format_log_for_viewer(&shared_log, unredacted),
                )
                    .into_response();
            }
            match &record.status {
                JobStatus::Queued => {
                    let pos = state
                        .job_store
                        .job_queue_position(&job_id)
                        .await
                        .unwrap_or(1);
                    let msg = format!(
                    "[ActionRunner-rs] Job '{}' is currently QUEUED (position #{}) waiting for an available worker.\nRepository: {}\nRef:        {}\nCommit SHA: {}\nQueued At:  {}\n",
                    record.job.id,
                    pos,
                    record.job.repo_name,
                    record.job.ref_name,
                    record.job.commit_sha,
                    record.job.queued_at.to_rfc3339()
                );
                    (
                        StatusCode::OK,
                        [
                            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                            (header::CACHE_CONTROL, "no-cache, no-store, must-revalidate"),
                            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
                        ],
                        msg,
                    )
                        .into_response()
                }
                JobStatus::Skipped { reason } => {
                    let msg = format!(
                    "[ActionRunner-rs] Job '{}' was SKIPPED before execution.\nReason:     {}\nRepository: {}\nRef:        {}\nCommit SHA: {}\nQueued At:  {}\n",
                    record.job.id,
                    reason,
                    record.job.repo_name,
                    record.job.ref_name,
                    record.job.commit_sha,
                    record.job.queued_at.to_rfc3339()
                );
                    (
                        StatusCode::OK,
                        [
                            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                            (header::CACHE_CONTROL, "no-cache, no-store, must-revalidate"),
                            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
                        ],
                        msg,
                    )
                        .into_response()
                }
                JobStatus::Running { started_at } => {
                    let mut stage_info = String::new();
                    for s in &record.stages {
                        let node_str = s.assigned_node.as_deref().unwrap_or("unassigned");
                        stage_info.push_str(&format!(
                            "  - {} (id: {}): {:?} [node: {}]\n",
                            s.name, s.id, s.status, node_str
                        ));
                    }
                    let msg = format!(
                    "[ActionRunner-rs] Job '{}' is currently EXECUTING across cluster.\nRepository: {}\nRef:        {}\nCommit SHA: {}\nStarted At: {}\n\nActive Pipeline Stages:\n{}",
                    record.job.id,
                    record.job.repo_name,
                    record.job.ref_name,
                    record.job.commit_sha,
                    started_at.to_rfc3339(),
                    stage_info
                );
                    (
                        StatusCode::OK,
                        [
                            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                            (header::CACHE_CONTROL, "no-cache, no-store, must-revalidate"),
                            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
                        ],
                        msg,
                    )
                        .into_response()
                }
                JobStatus::Completed {
                    duration_secs,
                    exit_code,
                } => {
                    let msg = format!(
                    "[ActionRunner-rs] Job '{}' completed in {}s with exit code {}.\nLog file was empty or has finished recording.",
                    record.job.id,
                    duration_secs,
                    exit_code
                );
                    (
                        StatusCode::OK,
                        [
                            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                            (header::CACHE_CONTROL, "no-cache, no-store, must-revalidate"),
                            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
                        ],
                        msg,
                    )
                        .into_response()
                }
                _ => (
                    StatusCode::OK,
                    [
                        (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                        (header::CACHE_CONTROL, "no-cache, no-store, must-revalidate"),
                        (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
                    ],
                    format!(
                    "[ActionRunner-rs] Job '{}' log is initializing...\nRepository: {}\nRef: {}\n",
                    record.job.id, record.job.repo_name, record.job.ref_name
                ),
                )
                    .into_response(),
            }
        }
    }
}

pub async fn resume_job_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> Response {
    if let Some(denied) = check_policy_gate(&state, &headers, None, "ci:jobs.resume") {
        return denied;
    }
    match state.job_store.resume_job(&job_id).await {
        Ok(record) => {
            let note = format!(
                "{} [controller] Manual pipeline resume initiated; queuing pending stages\n",
                Utc::now().to_rfc3339()
            );
            crate::tunnel::append_note_to_job_log_bounded(&state, &record.log_file, &note).await;
            state.broadcast_log(&job_id, &note);
            let pos = state
                .job_store
                .job_queue_position(&record.job.id)
                .await
                .unwrap_or(1);
            crate::scheduler::report_queued_github_status(
                &state.config,
                &state.job_store,
                &record.job.id,
                &record.job.repo_name,
                &record.job.commit_sha,
                pos,
            )
            .await;
            json_response(
                StatusCode::OK,
                serde_json::json!({
                    "status": "ok",
                    "message": "Job resumed successfully; in-flight and failed stages re-queued",
                    "job_id": job_id
                }),
            )
        }
        Err(err) => {
            let status = if err.contains("currently running") {
                StatusCode::CONFLICT
            } else {
                StatusCode::NOT_FOUND
            };
            json_response(
                status,
                serde_json::json!({
                    "status": "error",
                    "error": err
                }),
            )
        }
    }
}

pub async fn restart_job_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
) -> Response {
    if let Some(denied) = check_policy_gate(&state, &headers, None, "ci:jobs.restart") {
        return denied;
    }
    match state.job_store.restart_job(&job_id).await {
        Ok(record) => {
            let note = format!(
                "{} [controller] Manual pipeline full restart initiated; resetting all stages to Pending\n",
                Utc::now().to_rfc3339()
            );
            crate::tunnel::append_note_to_job_log_bounded(&state, &record.log_file, &note).await;
            state.broadcast_log(&job_id, &note);
            let pos = state
                .job_store
                .job_queue_position(&record.job.id)
                .await
                .unwrap_or(1);
            crate::scheduler::report_queued_github_status(
                &state.config,
                &state.job_store,
                &record.job.id,
                &record.job.repo_name,
                &record.job.commit_sha,
                pos,
            )
            .await;
            json_response(
                StatusCode::OK,
                serde_json::json!({
                    "status": "ok",
                    "message": "Job restarted successfully; all stages reset to Pending",
                    "job_id": job_id
                }),
            )
        }
        Err(err) => {
            let status = if err.contains("currently running") {
                StatusCode::CONFLICT
            } else {
                StatusCode::NOT_FOUND
            };
            json_response(
                status,
                serde_json::json!({
                    "status": "error",
                    "error": err
                }),
            )
        }
    }
}

/// Optional JSON payload accepted by `POST /api/jobs/{id}/cancel`.
#[derive(Debug, Default, serde::Deserialize)]
pub struct CancelJobPayload {
    #[serde(default)]
    pub reason: Option<String>,
}

/// Cancels a queued or running CI job, dispatches worker cancellation frames,
/// and releases any held slot or exclusive leases.
///
/// Reuses the `ci:jobs.restart` policy because `mu-auth` does not define a
/// separate `ci:jobs.cancel` policy identifier.
pub async fn cancel_job_handler(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
    payload: Result<axum::Json<CancelJobPayload>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if let Some(denied) = check_policy_gate(&state, &headers, None, "ci:jobs.restart") {
        return denied;
    }
    let raw_reason = payload.ok().and_then(|axum::Json(p)| p.reason);
    let reason: String = raw_reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Cancelled by operator")
        .chars()
        .take(200)
        .collect();

    match state.job_store.cancel_job(&job_id, &reason).await {
        Ok(record) => {
            state
                .cluster
                .cancel_and_release_job_slots(&job_id, &reason)
                .await;
            let note = format!(
                "{} [controller] Manual pipeline cancellation initiated: {}\n",
                Utc::now().to_rfc3339(),
                reason
            );
            crate::tunnel::append_note_to_job_log_bounded(&state, &record.log_file, &note).await;
            state.broadcast_log(&job_id, &note);
            state.job_store.notify_event();
            json_response(
                StatusCode::OK,
                serde_json::json!({
                    "status": "ok",
                    "message": "Job cancelled successfully",
                    "job_id": job_id,
                    "reason": reason
                }),
            )
        }
        Err(err) => {
            let status = if err.contains("already terminal") {
                StatusCode::CONFLICT
            } else {
                StatusCode::NOT_FOUND
            };
            json_response(
                status,
                serde_json::json!({
                    "status": "error",
                    "error": err
                }),
            )
        }
    }
}

pub async fn get_repo_badge(
    State(state): State<Arc<AppState>>,
    Path((owner, repo)): Path<(String, String)>,
) -> Response {
    let repo_full = format!("{}/{}", owner, repo);
    let record = state.job_store.find_latest_job(&repo_full, None).await;
    let svg = badge::render_status_badge("continuous integration", record.as_ref());
    svg_response(svg)
}

pub async fn get_branch_badge(
    State(state): State<Arc<AppState>>,
    Path((owner, repo, branch)): Path<(String, String, String)>,
) -> Response {
    let repo_full = format!("{}/{}", owner, repo);
    let record = state
        .job_store
        .find_latest_job(&repo_full, Some(&branch))
        .await;
    let svg = badge::render_status_badge("continuous integration", record.as_ref());
    svg_response(svg)
}

pub async fn get_repo_score_badge(
    State(state): State<Arc<AppState>>,
    Path((owner, repo)): Path<(String, String)>,
) -> Response {
    let repo_full = format!("{}/{}", owner, repo);
    let record = state.job_store.find_latest_job(&repo_full, None).await;
    let svg = badge::render_score_badge(record.as_ref());
    svg_response(svg)
}

pub async fn get_branch_score_badge(
    State(state): State<Arc<AppState>>,
    Path((owner, repo, branch)): Path<(String, String, String)>,
) -> Response {
    let repo_full = format!("{}/{}", owner, repo);
    let record = state
        .job_store
        .find_latest_job(&repo_full, Some(&branch))
        .await;
    let svg = badge::render_score_badge(record.as_ref());
    svg_response(svg)
}

pub async fn get_repo_coverage_badge(
    State(state): State<Arc<AppState>>,
    Path((owner, repo)): Path<(String, String)>,
) -> Response {
    let repo_full = format!("{}/{}", owner, repo);
    let record = state.job_store.find_latest_job(&repo_full, None).await;
    let svg = badge::render_coverage_badge(record.as_ref());
    svg_response(svg)
}

pub async fn get_branch_coverage_badge(
    State(state): State<Arc<AppState>>,
    Path((owner, repo, branch)): Path<(String, String, String)>,
) -> Response {
    let repo_full = format!("{}/{}", owner, repo);
    let record = state
        .job_store
        .find_latest_job(&repo_full, Some(&branch))
        .await;
    let svg = badge::render_coverage_badge(record.as_ref());
    svg_response(svg)
}

pub async fn get_repo_benchmark_badge(
    State(state): State<Arc<AppState>>,
    Path((owner, repo)): Path<(String, String)>,
) -> Response {
    let repo_full = format!("{}/{}", owner, repo);
    let record = state.job_store.find_latest_job(&repo_full, None).await;
    let svg = badge::render_benchmark_badge(record.as_ref());
    svg_response(svg)
}

pub async fn get_branch_benchmark_badge(
    State(state): State<Arc<AppState>>,
    Path((owner, repo, branch)): Path<(String, String, String)>,
) -> Response {
    let repo_full = format!("{}/{}", owner, repo);
    let record = state
        .job_store
        .find_latest_job(&repo_full, Some(&branch))
        .await;
    let svg = badge::render_benchmark_badge(record.as_ref());
    svg_response(svg)
}

pub async fn get_repo_shield(
    State(state): State<Arc<AppState>>,
    Path((owner, repo)): Path<(String, String)>,
) -> Response {
    let repo_full = format!("{}/{}", owner, repo);
    let record = state.job_store.find_latest_job(&repo_full, None).await;
    let (msg, color) = match record.as_ref().map(|r| &r.status) {
        Some(JobStatus::Completed { exit_code: 0, .. }) => ("passing", "brightgreen"),
        Some(JobStatus::Completed { .. }) | Some(JobStatus::Failed { .. }) => ("failing", "red"),
        Some(JobStatus::Running { .. }) => ("running", "yellow"),
        Some(JobStatus::Queued) => ("queued", "blue"),
        Some(JobStatus::Skipped { .. }) => ("skipped", "lightgrey"),
        None => ("unknown", "grey"),
    };
    json_response(
        StatusCode::OK,
        serde_json::json!({
            "schemaVersion": 1,
            "label": "continuous integration",
            "message": msg,
            "color": color
        }),
    )
}

pub async fn get_branch_shield(
    State(state): State<Arc<AppState>>,
    Path((owner, repo, branch)): Path<(String, String, String)>,
) -> Response {
    let repo_full = format!("{}/{}", owner, repo);
    let record = state
        .job_store
        .find_latest_job(&repo_full, Some(&branch))
        .await;
    let (msg, color) = match record.as_ref().map(|r| &r.status) {
        Some(JobStatus::Completed { exit_code: 0, .. }) => ("passing", "brightgreen"),
        Some(JobStatus::Completed { .. }) | Some(JobStatus::Failed { .. }) => ("failing", "red"),
        Some(JobStatus::Running { .. }) => ("running", "yellow"),
        Some(JobStatus::Queued) => ("queued", "blue"),
        Some(JobStatus::Skipped { .. }) => ("skipped", "lightgrey"),
        None => ("unknown", "grey"),
    };
    json_response(
        StatusCode::OK,
        serde_json::json!({
            "schemaVersion": 1,
            "label": "continuous integration",
            "message": msg,
            "color": color
        }),
    )
}

#[derive(Debug, Deserialize, Default)]
pub struct CardQuery {
    pub branch: Option<String>,
    pub job_id: Option<String>,
    #[serde(rename = "ref")]
    pub ref_name: Option<String>,
}

pub async fn get_repo_card(
    State(state): State<Arc<AppState>>,
    Path((owner, repo)): Path<(String, String)>,
    Query(query): Query<CardQuery>,
) -> Response {
    let repo_full = format!("{}/{}", owner, repo);
    let branch_filter = query.branch.as_deref().or(query.ref_name.as_deref());
    let (record, prev_completed) = if let Some(job_id) = query.job_id.as_deref() {
        let rec = state.job_store.get_job(job_id).await;
        let b_hint = branch_filter.or_else(|| {
            rec.as_ref()
                .map(|r| r.job.ref_name.trim_start_matches("refs/heads/"))
        });
        let (_act, comp) = state.job_store.find_card_context(&repo_full, b_hint).await;
        (rec, comp)
    } else {
        state
            .job_store
            .find_card_context(&repo_full, branch_filter)
            .await
    };
    let branch = query
        .branch
        .or(query.ref_name)
        .or_else(|| {
            record
                .as_ref()
                .or(prev_completed.as_ref())
                .map(|r| r.job.ref_name.trim_start_matches("refs/heads/").to_string())
        })
        .unwrap_or_else(|| "main".to_string());
    let svg = badge::render_card_svg_with_previous(
        &repo_full,
        &branch,
        record.as_ref(),
        prev_completed.as_ref(),
    );
    svg_response(svg)
}

pub async fn get_branch_card(
    State(state): State<Arc<AppState>>,
    Path((owner, repo, branch)): Path<(String, String, String)>,
) -> Response {
    let repo_full = format!("{}/{}", owner, repo);
    let (record, prev_completed) = state
        .job_store
        .find_card_context(&repo_full, Some(&branch))
        .await;
    let svg = badge::render_card_svg_with_previous(
        &repo_full,
        &branch,
        record.as_ref(),
        prev_completed.as_ref(),
    );
    svg_response(svg)
}

pub async fn get_submodule_badge(
    State(state): State<Arc<AppState>>,
    Path((owner, repo, submodule)): Path<(String, String, String)>,
) -> Response {
    let parent_full = format!("{}/{}", owner, repo);
    let record = state
        .job_store
        .find_submodule_job(&parent_full, &submodule, None)
        .await;
    let svg = badge::render_status_badge("continuous integration", record.as_ref());
    svg_response(svg)
}

pub async fn get_branch_submodule_badge(
    State(state): State<Arc<AppState>>,
    Path((owner, repo, branch, submodule)): Path<(String, String, String, String)>,
) -> Response {
    let parent_full = format!("{}/{}", owner, repo);
    let record = state
        .job_store
        .find_submodule_job(&parent_full, &submodule, Some(&branch))
        .await;
    let svg = badge::render_status_badge("continuous integration", record.as_ref());
    svg_response(svg)
}

pub async fn get_submodule_score_badge(
    State(state): State<Arc<AppState>>,
    Path((owner, repo, submodule)): Path<(String, String, String)>,
) -> Response {
    let parent_full = format!("{}/{}", owner, repo);
    let record = state
        .job_store
        .find_submodule_job(&parent_full, &submodule, None)
        .await;
    let svg = badge::render_score_badge(record.as_ref());
    svg_response(svg)
}

pub async fn get_branch_submodule_score_badge(
    State(state): State<Arc<AppState>>,
    Path((owner, repo, branch, submodule)): Path<(String, String, String, String)>,
) -> Response {
    let parent_full = format!("{}/{}", owner, repo);
    let record = state
        .job_store
        .find_submodule_job(&parent_full, &submodule, Some(&branch))
        .await;
    let svg = badge::render_score_badge(record.as_ref());
    svg_response(svg)
}

pub async fn get_submodule_coverage_badge(
    State(state): State<Arc<AppState>>,
    Path((owner, repo, submodule)): Path<(String, String, String)>,
) -> Response {
    let parent_full = format!("{}/{}", owner, repo);
    let record = state
        .job_store
        .find_submodule_job(&parent_full, &submodule, None)
        .await;
    let svg = badge::render_coverage_badge(record.as_ref());
    svg_response(svg)
}

pub async fn get_branch_submodule_coverage_badge(
    State(state): State<Arc<AppState>>,
    Path((owner, repo, branch, submodule)): Path<(String, String, String, String)>,
) -> Response {
    let parent_full = format!("{}/{}", owner, repo);
    let record = state
        .job_store
        .find_submodule_job(&parent_full, &submodule, Some(&branch))
        .await;
    let svg = badge::render_coverage_badge(record.as_ref());
    svg_response(svg)
}

pub async fn get_submodule_benchmark_badge(
    State(state): State<Arc<AppState>>,
    Path((owner, repo, submodule)): Path<(String, String, String)>,
) -> Response {
    let parent_full = format!("{}/{}", owner, repo);
    let record = state
        .job_store
        .find_submodule_job(&parent_full, &submodule, None)
        .await;
    let svg = badge::render_benchmark_badge(record.as_ref());
    svg_response(svg)
}

pub async fn get_branch_submodule_benchmark_badge(
    State(state): State<Arc<AppState>>,
    Path((owner, repo, branch, submodule)): Path<(String, String, String, String)>,
) -> Response {
    let parent_full = format!("{}/{}", owner, repo);
    let record = state
        .job_store
        .find_submodule_job(&parent_full, &submodule, Some(&branch))
        .await;
    let svg = badge::render_benchmark_badge(record.as_ref());
    svg_response(svg)
}

pub async fn get_submodule_card(
    State(state): State<Arc<AppState>>,
    Path((owner, repo, submodule)): Path<(String, String, String)>,
) -> Response {
    let parent_full = format!("{}/{}", owner, repo);
    let (record, prev_completed) = state
        .job_store
        .find_submodule_card_context(&parent_full, &submodule, None)
        .await;
    let sub_name = format!("{}/{}", owner, submodule);
    let branch = record
        .as_ref()
        .or(prev_completed.as_ref())
        .map(|r| r.job.ref_name.trim_start_matches("refs/heads/").to_string())
        .unwrap_or_else(|| "main".to_string());
    let svg = badge::render_card_svg_with_previous(
        &sub_name,
        &branch,
        record.as_ref(),
        prev_completed.as_ref(),
    );
    svg_response(svg)
}

pub async fn get_branch_submodule_card(
    State(state): State<Arc<AppState>>,
    Path((owner, repo, branch, submodule)): Path<(String, String, String, String)>,
) -> Response {
    let parent_full = format!("{}/{}", owner, repo);
    let (record, prev_completed) = state
        .job_store
        .find_submodule_card_context(&parent_full, &submodule, Some(&branch))
        .await;
    let sub_name = format!("{}/{}", owner, submodule);
    let svg = badge::render_card_svg_with_previous(
        &sub_name,
        &branch,
        record.as_ref(),
        prev_completed.as_ref(),
    );
    svg_response(svg)
}

pub async fn get_job_card(
    State(state): State<Arc<AppState>>,
    Path(job_id): Path<String>,
) -> Response {
    let Some(record) = state.job_store.get_job(&job_id).await else {
        return (StatusCode::NOT_FOUND, "Job not found").into_response();
    };
    let branch = record
        .job
        .ref_name
        .trim_start_matches("refs/heads/")
        .to_string();
    let (_act, prev_completed) = state
        .job_store
        .find_card_context(&record.job.repo_name, Some(&branch))
        .await;
    let svg = badge::render_card_svg_with_previous(
        &record.job.repo_name,
        &branch,
        Some(&record),
        prev_completed.as_ref(),
    );
    svg_response(svg)
}

pub async fn get_job_submodule_card(
    State(state): State<Arc<AppState>>,
    Path((job_id, submodule)): Path<(String, String)>,
) -> Response {
    let Some(record) = state.job_store.get_job(&job_id).await else {
        return (StatusCode::NOT_FOUND, "Job not found").into_response();
    };
    let sub_record = crate::job::extract_submodule_job(&record, &submodule);
    let owner = record
        .job
        .repo_name
        .split_once('/')
        .map(|(o, _)| o)
        .unwrap_or("LMA1980");
    let sub_name = format!("{}/{}", owner, submodule);
    let branch = record
        .job
        .ref_name
        .trim_start_matches("refs/heads/")
        .to_string();
    let (_act, prev_completed) = state
        .job_store
        .find_submodule_card_context(&record.job.repo_name, &submodule, Some(&branch))
        .await;
    let svg = badge::render_card_svg_with_previous(
        &sub_name,
        &branch,
        sub_record.as_ref(),
        prev_completed.as_ref(),
    );
    svg_response(svg)
}

fn svg_response(svg: String) -> Response {
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "image/svg+xml; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache, no-store, must-revalidate"),
            (header::PRAGMA, "no-cache"),
            (header::EXPIRES, "0"),
        ],
        svg,
    )
        .into_response()
}

#[derive(Debug, Deserialize, Default)]
pub struct EventsQuery {
    pub view: Option<String>,
    pub job_id: Option<String>,
    pub token: Option<String>,
    pub api_key: Option<String>,
}

fn resolve_job_stream_unredacted(
    state: &AppState,
    headers: &HeaderMap,
    query_key: Option<&str>,
) -> Result<bool, Box<Response>> {
    let eval = crate::console::platform_auth::EvaluatedRequestAuth::evaluate(
        &state.config,
        &state.job_store,
        headers,
        query_key,
    );
    if let Some(denied) = eval.gate_public_read("ci:queue.read") {
        return Err(Box::new(denied));
    }
    Ok(eval.has_unredacted_read(mu_auth::POLICY_CI_UNREDACTED_READ))
}

pub async fn handle_events(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<EventsQuery>,
) -> Response {
    let query_key = query.api_key.as_deref().or(query.token.as_deref());

    if let Some(ref job_id) = query.job_id {
        let unredacted = match resolve_job_stream_unredacted(&state, &headers, query_key) {
            Ok(v) => v,
            Err(denied) => return *denied,
        };
        return stream_job_events(state, job_id.clone(), unredacted).await;
    }

    let eval = crate::console::platform_auth::EvaluatedRequestAuth::evaluate(
        &state.config,
        &state.job_store,
        &headers,
        query_key,
    );
    if let Some(denied) = eval.gate_public_read("ci:queue.read") {
        return denied;
    }
    if (state.config.log_api_key.is_some() || state.config.readonly_api_token.is_some())
        && state.config.proxy_secret.is_none()
        && !eval.is_authenticated()
    {
        return crate::console::platform_auth::authentication_required_response();
    }

    let authenticated = eval.has_policy("ci:jobs.read");
    let can_read_private_repos = eval.has_policy("ci:repos.private.read");
    let unredacted = eval.has_unredacted_read(mu_auth::POLICY_CI_UNREDACTED_READ);
    stream_dashboard_events(state, authenticated, can_read_private_repos, unredacted)
}

pub async fn handle_job_events(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(job_id): Path<String>,
    Query(query): Query<EventsQuery>,
) -> Response {
    let query_key = query.api_key.as_deref().or(query.token.as_deref());
    let unredacted = match resolve_job_stream_unredacted(&state, &headers, query_key) {
        Ok(v) => v,
        Err(denied) => return *denied,
    };

    stream_job_events(state, job_id, unredacted).await
}

async fn sanitize_public_repos_changed(
    state: &AppState,
    mut data: serde_json::Value,
) -> Option<serde_json::Value> {
    let rev = data.get("fabric_rev").cloned();
    let redacted = || {
        let mut out = serde_json::json!({ "reason": "catalog_updated" });
        if let Some(ref r) = rev {
            out["fabric_rev"] = r.clone();
        }
        out
    };
    if let (Some(owner), Some(repo)) = (
        data.get("owner").and_then(|v| v.as_str()),
        data.get("repo").and_then(|v| v.as_str()),
    ) {
        if let Some(entry) = state.console.entry(owner, repo).await {
            if !entry.is_public() {
                return Some(redacted());
            }
        }
        if let Some(prev) = data
            .get("previous_repo")
            .and_then(|v| v.as_str())
            .map(str::to_string)
        {
            if let Some(prev_entry) = state.console.entry(owner, &prev).await {
                if !prev_entry.is_public() {
                    if let Some(obj) = data.as_object_mut() {
                        obj.remove("previous_repo");
                    }
                }
            }
        }
    }
    if let Some(repos_arr) = data.get("repos").and_then(|v| v.as_array()).cloned() {
        let mut filtered = Vec::with_capacity(repos_arr.len());
        let mut removed_any = false;
        for item in repos_arr {
            let Some(full) = item.as_str() else {
                removed_any = true;
                continue;
            };
            let Some((owner, repo)) = full.split_once('/') else {
                removed_any = true;
                continue;
            };
            if let Some(entry) = state.console.entry(owner, repo).await {
                if !entry.is_public() {
                    removed_any = true;
                    continue;
                }
            }
            filtered.push(item);
        }
        if removed_any {
            if filtered.is_empty() {
                return None;
            }
            data["pruned_count"] = serde_json::json!(filtered.len());
            data["repos"] = serde_json::Value::Array(filtered);
        }
    }
    Some(data)
}

/// Dashboard SSE stream. Existing kinds (`queue`, `jobs`, `cluster`) are unchanged; the
/// additive console kinds (`branch_created`, `branch_deleted`, `pr_state_changed`,
/// `job_stage_changed`, `node_membership_changed`, `repos_changed`) are interleaved as they occur.
/// Console events about private repositories are only sent to authenticated streams.
fn stream_dashboard_events(
    state: Arc<AppState>,
    authenticated: bool,
    can_read_private_repos: bool,
    unredacted: bool,
) -> Response {
    let mut console_rx = state.console.subscribe();
    let stream = async_stream::stream! {
        // 1. Initial snapshot push
        let snap = build_filtered_queue_snapshot(&state, unredacted).await;
        if let Ok(data) = serde_json::to_string(&snap) {
            yield Ok::<_, Infallible>(Event::default().event("queue").data(data));
        }

        let mut jobs = state.job_store.list_jobs().await;
        if !unredacted {
            for job in &mut jobs {
                sanitize_job_record(job);
            }
        }
        if let Ok(data) = serde_json::to_string(&serde_json::json!({ "jobs": jobs })) {
            yield Ok::<_, Infallible>(Event::default().event("jobs").data(data));
        }

        let mut cluster = state.cluster.list_nodes_view().await;
        if !unredacted {
            for node in &mut cluster {
                sanitize_cluster_node(node);
            }
        }
        if let Ok(data) = serde_json::to_string(&cluster) {
            yield Ok::<_, Infallible>(Event::default().event("cluster").data(data));
        }

        // 2. Continuous notification loop
        let mut console_open = true;
        loop {
            tokio::select! {
                _ = state.job_store.wait_for_event() => {
                    let snap = build_filtered_queue_snapshot(&state, unredacted).await;
                    if let Ok(data) = serde_json::to_string(&snap) {
                        yield Ok::<_, Infallible>(Event::default().event("queue").data(data));
                    }

                    let mut jobs = state.job_store.list_jobs().await;
                    if !unredacted {
                        for job in &mut jobs {
                            sanitize_job_record(job);
                        }
                    }
                    if let Ok(data) = serde_json::to_string(&serde_json::json!({ "jobs": jobs })) {
                        yield Ok::<_, Infallible>(Event::default().event("jobs").data(data));
                    }

                    let mut cluster = state.cluster.list_nodes_view().await;
                    if !unredacted {
                        for node in &mut cluster {
                            sanitize_cluster_node(node);
                        }
                    }
                    if let Ok(data) = serde_json::to_string(&cluster) {
                        yield Ok::<_, Infallible>(Event::default().event("cluster").data(data));
                    }
                }
                recv = console_rx.recv(), if console_open => {
                    match recv {
                        Ok(ev) => {
                            let allow_private = if ev.kind == crate::console::ConsoleEventKind::ReposChanged {
                                authenticated && can_read_private_repos
                            } else {
                                authenticated
                            };
                            if ev.public || allow_private {
                                let mut data = if allow_private {
                                    ev.data
                                } else {
                                    ev.public_data.unwrap_or(ev.data)
                                };
                                if !allow_private
                                    && ev.kind == crate::console::ConsoleEventKind::ReposChanged
                                {
                                    let Some(sanitized) =
                                        sanitize_public_repos_changed(&state, data).await
                                    else {
                                        continue;
                                    };
                                    data = sanitized;
                                }
                                if !unredacted {
                                    if let Some(node_id) = data.get("node_id").and_then(|v| v.as_str()) {
                                        data["node_id"] = serde_json::json!(sanitize_public_node_id(node_id));
                                    }
                                    if let Some(arr) = data.get_mut("online_nodes").and_then(|v| v.as_array_mut()) {
                                        for item in arr {
                                            if let Some(s) = item.as_str() {
                                                *item = serde_json::json!(sanitize_public_node_id(s));
                                            }
                                        }
                                    }
                                }
                                yield Ok::<_, Infallible>(
                                    Event::default().event(ev.kind.as_str()).data(data.to_string()),
                                );
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            console_open = false;
                        }
                    }
                }
            }
        }
    };

    let sse = Sse::new(stream).keep_alive(KeepAlive::default());
    let mut resp = sse.into_response();
    resp.headers_mut().insert(
        header::HeaderName::from_static("x-accel-buffering"),
        header::HeaderValue::from_static("no"),
    );
    resp.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        header::HeaderValue::from_static("*"),
    );
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-cache, no-transform"),
    );
    resp
}

async fn read_best_job_log(state: &AppState, full_path: &std::path::Path, job_id: &str) -> String {
    let disk_log = tokio::fs::read_to_string(full_path)
        .await
        .unwrap_or_default();
    let shared_log = state.job_store.get_job_log(job_id).unwrap_or_default();
    if shared_log.len() > disk_log.len() {
        shared_log
    } else {
        disk_log
    }
}

fn format_log_for_viewer(raw: &str, unredacted: bool) -> String {
    if unredacted {
        crate::console::scrub_log_secrets(raw)
    } else {
        crate::console::sanitize_log_text(raw)
    }
}

async fn stream_job_events(state: Arc<AppState>, job_id: String, unredacted: bool) -> Response {
    let Some(initial_job) = state.job_store.get_job(&job_id).await else {
        return (
            StatusCode::NOT_FOUND,
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
            ],
            serde_json::to_string(&serde_json::json!({
                "error": "Job not found",
                "job_id": job_id
            }))
            .unwrap(),
        )
            .into_response();
    };

    let full_path = state.config.workspace_dir.join(&initial_job.log_file);
    let initial_raw_log = read_best_job_log(&state, &full_path, &job_id).await;
    let initial_log = format_log_for_viewer(&initial_raw_log, unredacted);

    let mut log_rx = state.log_broadcaster.subscribe();
    let jid = job_id.clone();
    let mut init_job_for_sse = initial_job.clone();
    if !unredacted {
        sanitize_job_record(&mut init_job_for_sse);
    }
    let initial_job_raw_json = serde_json::to_string(&init_job_for_sse).unwrap_or_default();
    let initial_job_json = format_log_for_viewer(&initial_job_raw_json, unredacted);
    let mut is_terminal = matches!(
        initial_job.status,
        JobStatus::Completed { .. } | JobStatus::Failed { .. } | JobStatus::Skipped { .. }
    );

    let stream = async_stream::stream! {
        // Send initial job state
        yield Ok::<_, Infallible>(Event::default().event("job").data(&initial_job_json));

        // Send initial log text serialized as JSON string to preserve all formatting & newlines cleanly
        if let Ok(json_log) = serde_json::to_string(&initial_log) {
            yield Ok::<_, Infallible>(Event::default().event("log_init").data(json_log));
        }

        let mut last_job_version = initial_job_raw_json;
        let mut emitted_raw_len = initial_raw_log.len();
        let mut storage_poll = tokio::time::interval(std::time::Duration::from_secs(1));
        storage_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        storage_poll.tick().await;

        loop {
            tokio::select! {
                // New log chunks broadcast from workers or manual actions on this controller node
                recv_res = log_rx.recv() => {
                    match recv_res {
                        Ok(msg) => {
                            if msg.job_id == jid {
                                emitted_raw_len = emitted_raw_len.saturating_add(msg.chunk.len());
                                let chunk_out = format_log_for_viewer(&msg.chunk, unredacted);
                                if let Ok(json_chunk) = serde_json::to_string(&chunk_out) {
                                    yield Ok::<_, Infallible>(Event::default().event("log_chunk").data(json_chunk));
                                }
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                            // Subscriber lagged: read fresh log from disk / shared storage and re-initialize
                            let full_raw = read_best_job_log(&state, &full_path, &jid).await;
                            emitted_raw_len = full_raw.len();
                            let full_out = format_log_for_viewer(&full_raw, unredacted);
                            if let Ok(json_log) = serde_json::to_string(&full_out) {
                                yield Ok::<_, Infallible>(Event::default().event("log_init").data(json_log));
                            }
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                            break;
                        }
                    }
                }

                // Cross-controller HA shared-storage delta tailing while job is non-terminal (#131)
                _ = storage_poll.tick(), if !is_terminal => {
                    let latest_raw = read_best_job_log(&state, &full_path, &jid).await;
                    if latest_raw.len() > emitted_raw_len {
                        let delta_raw = &latest_raw[emitted_raw_len..];
                        emitted_raw_len = latest_raw.len();
                        let chunk_out = format_log_for_viewer(delta_raw, unredacted);
                        if let Ok(json_chunk) = serde_json::to_string(&chunk_out) {
                            yield Ok::<_, Infallible>(Event::default().event("log_chunk").data(json_chunk));
                        }
                    }
                    if let Some(mut curr_job) = state.job_store.get_job(&jid).await {
                        is_terminal = matches!(
                            curr_job.status,
                            JobStatus::Completed { .. }
                                | JobStatus::Failed { .. }
                                | JobStatus::Skipped { .. }
                        );
                        if !unredacted {
                            sanitize_job_record(&mut curr_job);
                        }
                        if let Ok(curr_str) = serde_json::to_string(&curr_job) {
                            if curr_str != last_job_version {
                                last_job_version = curr_str.clone();
                                let out_str = format_log_for_viewer(&curr_str, unredacted);
                                yield Ok::<_, Infallible>(Event::default().event("job").data(out_str));
                            }
                        }
                    }
                }

                // Job status / stage status changes
                _ = state.job_store.wait_for_event() => {
                    if let Some(mut curr_job) = state.job_store.get_job(&jid).await {
                        is_terminal = matches!(
                            curr_job.status,
                            JobStatus::Completed { .. }
                                | JobStatus::Failed { .. }
                                | JobStatus::Skipped { .. }
                        );
                        if !unredacted {
                            sanitize_job_record(&mut curr_job);
                        }
                        if let Ok(curr_str) = serde_json::to_string(&curr_job) {
                            if curr_str != last_job_version {
                                last_job_version = curr_str.clone();
                                let out_str = format_log_for_viewer(&curr_str, unredacted);
                                yield Ok::<_, Infallible>(Event::default().event("job").data(out_str));
                            }
                        }
                    }
                }
            }
        }
    };

    let sse = Sse::new(stream).keep_alive(KeepAlive::default());
    let mut resp = sse.into_response();
    resp.headers_mut().insert(
        header::HeaderName::from_static("x-accel-buffering"),
        header::HeaderValue::from_static("no"),
    );
    resp.headers_mut().insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        header::HeaderValue::from_static("*"),
    );
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-cache, no-transform"),
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::ClusterRegistry;
    use crate::config::{Config, HaRole, HaRoleConfig};
    use crate::console::ConsoleState;
    use crate::job::JobStore;
    use axum::body::Body;
    use axum::http::Request;
    use tokio::sync::{broadcast, mpsc};
    use tower::ServiceExt;

    fn make_health_test_state(
        workspace_dir: std::path::PathBuf,
        ha_role: HaRoleConfig,
    ) -> Arc<AppState> {
        let config = Config {
            bind_addr: "127.0.0.1:0".to_string(),
            workspace_dir,
            node_id: "node-a".to_string(),
            ha_role,
            ..Config::default()
        };
        let job_store = JobStore::new(10, None);
        let cluster = ClusterRegistry::new();
        let (tx, _rx) = mpsc::channel(16);
        let (log_broadcaster, _) = broadcast::channel(64);
        Arc::new(AppState {
            config,
            job_store,
            cluster,
            tx,
            log_broadcaster,
            console: ConsoleState::default(),
        })
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_health_check_ok_for_healthy_leader() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = make_health_test_state(tmp.path().to_path_buf(), HaRoleConfig::Leader);
        let app = create_router(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["status"], "ok");
        assert_eq!(body["ha_role"], "leader");
        assert_eq!(body["queued_jobs"], 0);
        assert_eq!(body["running_jobs"], 0);
        assert_eq!(body["completed_jobs"], 0);
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_health_check_503_when_leader_demoted_to_standby() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = make_health_test_state(tmp.path().to_path_buf(), HaRoleConfig::Leader);
        state.job_store.set_ha_role(HaRole::Standby);
        let app = create_router(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["status"], "standby_demoted");
        assert_eq!(body["reason"], "leader_lease_lost");
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_health_check_503_when_workspace_dir_missing() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let missing_dir = tmp.path().join("nonexistent-workspace-dir");
        let state = make_health_test_state(missing_dir, HaRoleConfig::Leader);
        let app = create_router(state);

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["status"], "unhealthy");
        assert_eq!(body["reason"], "workspace_dir_io_unavailable");
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_health_check_503_when_disk_write_marked_unhealthy() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state = make_health_test_state(tmp.path().to_path_buf(), HaRoleConfig::Leader);
        state.job_store.mark_disk_io_unhealthy();
        let app = create_router(state.clone());

        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["status"], "unhealthy");
        assert_eq!(body["reason"], "workspace_dir_io_unavailable");

        // Recovering disk I/O restores 200 OK
        state.job_store.mark_disk_io_healthy();
        let app2 = create_router(state);
        let resp2 = app2
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp2.status(), StatusCode::OK);
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_tick_ha_coordinator_demotes_configured_leader_on_lease_loss() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let mut unreachable_cfg =
            crate::storage_backend::MuObserveRemoteConfig::plain_tcp("127.0.0.1:9".to_string());
        unreachable_cfg.timeout_ms = 100;
        let failing_storage: Arc<dyn crate::storage_backend::ControllerStorage> = Arc::new(
            crate::storage_backend::MuObserveRemoteStorage::new(unreachable_cfg)
                .expect("storage init"),
        );

        let config = Config {
            bind_addr: "127.0.0.1:0".to_string(),
            workspace_dir: tmp.path().to_path_buf(),
            node_id: "node-a".to_string(),
            ha_role: HaRoleConfig::Leader,
            ..Config::default()
        };
        let job_store = JobStore::with_storage(10, None, failing_storage);
        job_store.set_ha_role(HaRole::Leader);
        let cluster = ClusterRegistry::new();
        let (tx, _rx) = mpsc::channel(16);
        let (log_broadcaster, _) = broadcast::channel(64);
        let state = Arc::new(AppState {
            config,
            job_store,
            cluster,
            tx,
            log_broadcaster,
            console: ConsoleState::default(),
        });

        // When storage lease renewal fails, even HaRoleConfig::Leader must step down to Standby (#140)
        state.tick_ha_coordinator().await;
        assert_eq!(state.job_store.ha_role(), HaRole::Standby);

        let app = create_router(state);
        let resp = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn test_is_readonly_token_route_allowed_matrix() {
        for allowed in [
            "/",
            "/health",
            "/api/health",
            "/ha/status",
            "/api/ha/status",
            "/api/cluster/nodes",
            "/cluster/status",
            "/api/cluster/status",
            "/queue",
            "/api/queue",
            "/api/ci/queue",
            "/events",
            "/api/events",
            "/jobs",
            "/api/jobs",
            "/jobs/job-1",
            "/api/jobs/job-1",
            "/jobs/job-1/log",
            "/api/jobs/job-1/log",
            "/api/jobs/job-1/logs",
            "/api/repos",
            "/api/repos/LMA1980/demo/summary",
            "/api/repos/LMA1980/demo/topology",
            "/api/auth/folios",
            "/api/auth/session",
            "/badges/LMA1980/demo/status.svg",
            "/cards/LMA1980/demo/card.svg",
        ] {
            assert!(
                is_readonly_token_route_allowed(&Method::GET, allowed),
                "GET {allowed} must be allowed for RO token"
            );
            assert!(
                is_readonly_token_route_allowed(&Method::HEAD, allowed),
                "HEAD {allowed} must be allowed for RO token"
            );
            for mut_method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
                assert!(
                    !is_readonly_token_route_allowed(&mut_method, allowed),
                    "{mut_method} {allowed} must be rejected for RO token"
                );
            }
        }

        for denied_get in [
            "/api/auth/users",
            "/api/auth/invites",
            "/api/auth/roles",
            "/api/auth/role-folio-index",
            "/api/auth/profile",
            "/api/auth/passkeys",
            "/api/auth/folios/custom",
            "/api/internal/auth/snapshot",
            "/api/cluster/tunnel",
            "/webhook",
            "/jobs/../api/auth/users",
            "/api//auth/folios",
        ] {
            assert!(
                !is_readonly_token_route_allowed(&Method::GET, denied_get),
                "GET {denied_get} must be rejected for RO token"
            );
        }
    }

    #[test]
    fn test_is_verified_mtls_peer_checks_allowed_sans() {
        let config = Config {
            mtls_allowed_sans: vec![".cluster.internal".to_string()],
            ..Config::default()
        };
        let (tx, _rx) = mpsc::channel(4);
        let (log_broadcaster, _) = broadcast::channel(4);
        let state = AppState {
            config,
            job_store: JobStore::new(4, None),
            cluster: ClusterRegistry::new(),
            tx,
            log_broadcaster,
            console: ConsoleState::default(),
        };

        let empty_ext = axum::http::Extensions::new();
        assert!(!is_verified_mtls_peer(&state, &empty_ext));

        let mut untrusted_ext = axum::http::Extensions::new();
        untrusted_ext.insert(crate::tls::VerifiedMtlsClient {
            sans: vec!["untrusted.example.invalid".to_string()],
        });
        assert!(!is_verified_mtls_peer(&state, &untrusted_ext));

        let mut trusted_ext = axum::http::Extensions::new();
        trusted_ext.insert(crate::tls::VerifiedMtlsClient {
            sans: vec!["cd-controller.cluster.internal".to_string()],
        });
        assert!(is_verified_mtls_peer(&state, &trusted_ext));
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_cluster_nodes_and_status_mtls_peer_bypasses_redaction_and_lockdown() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let config = Config {
            bind_addr: "127.0.0.1:0".to_string(),
            workspace_dir: tmp.path().to_path_buf(),
            node_id: "control-plane.corp.internal".to_string(),
            mtls_allowed_sans: vec![".cluster.internal".to_string()],
            ..Config::default()
        };
        let job_store = JobStore::new(10, Some(tmp.path()));
        let cluster = ClusterRegistry::new();
        let (w_tx, _w_rx) = mpsc::channel(8);
        cluster
            .register(
                mu_ci_ipc::WorkerRegistration {
                    node_id: "worker-alpha.corp.internal".to_string(),
                    arch: "x86_64".to_string(),
                    tags: vec![
                        "x86_64".to_string(),
                        "worker-alpha.corp.internal".to_string(),
                    ],
                    max_slots: 1,
                    ram_total_mb: 32_768,
                    btrfs_enabled: true,
                    toolchains: vec!["system".to_string()],
                    rust_semver: None,
                },
                w_tx,
            )
            .await;

        let (tx, _rx) = mpsc::channel(16);
        let (log_broadcaster, _) = broadcast::channel(64);
        let state = Arc::new(AppState {
            config,
            job_store,
            cluster,
            tx,
            log_broadcaster,
            console: ConsoleState::default(),
        });

        let app = create_router(state.clone());

        // 1. Plain HTTP without ci:unredacted.read receives sanitized node IDs/controller ID.
        let plain_nodes = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/cluster/nodes")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(plain_nodes.status(), StatusCode::OK);
        let plain_bytes = axum::body::to_bytes(plain_nodes.into_body(), usize::MAX)
            .await
            .unwrap();
        let plain_json: serde_json::Value = serde_json::from_slice(&plain_bytes).unwrap();
        assert_eq!(plain_json[0]["node_id"], "worker-alpha.example.invalid");

        // 2. Unallowlisted mTLS SAN still receives sanitized node IDs.
        let mut untrusted_req = Request::builder()
            .uri("/api/cluster/nodes")
            .body(Body::empty())
            .unwrap();
        untrusted_req
            .extensions_mut()
            .insert(crate::tls::VerifiedMtlsClient {
                sans: vec!["external.example.invalid".to_string()],
            });
        let untrusted_resp = app.clone().oneshot(untrusted_req).await.unwrap();
        assert_eq!(untrusted_resp.status(), StatusCode::OK);
        let untrusted_bytes = axum::body::to_bytes(untrusted_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let untrusted_json: serde_json::Value = serde_json::from_slice(&untrusted_bytes).unwrap();
        assert_eq!(untrusted_json[0]["node_id"], "worker-alpha.example.invalid");

        // 3. Enable anonymous_lockdown: plain HTTP & unallowlisted SAN are blocked (401),
        //    while an allowlisted VerifiedMtlsClient still gets unredacted canonical node IDs.
        let locked = state.job_store.mutate_platform_auth(|st| {
            let empty = std::collections::BTreeSet::new();
            st.role_folio_index
                .set_anonymous_folios(empty, &st.folio_catalog)
                .is_ok()
        });
        assert_eq!(locked, Some(true));

        let locked_plain = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/cluster/nodes")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(locked_plain.status(), StatusCode::UNAUTHORIZED);

        let mut locked_untrusted = Request::builder()
            .uri("/api/cluster/nodes")
            .body(Body::empty())
            .unwrap();
        locked_untrusted
            .extensions_mut()
            .insert(crate::tls::VerifiedMtlsClient {
                sans: vec!["external.example.invalid".to_string()],
            });
        let locked_untrusted_resp = app.clone().oneshot(locked_untrusted).await.unwrap();
        assert_eq!(locked_untrusted_resp.status(), StatusCode::UNAUTHORIZED);

        let mut trusted_nodes_req = Request::builder()
            .uri("/api/cluster/nodes")
            .body(Body::empty())
            .unwrap();
        trusted_nodes_req
            .extensions_mut()
            .insert(crate::tls::VerifiedMtlsClient {
                sans: vec!["cd-controller.cluster.internal".to_string()],
            });
        let trusted_nodes_resp = app.clone().oneshot(trusted_nodes_req).await.unwrap();
        assert_eq!(trusted_nodes_resp.status(), StatusCode::OK);
        let trusted_nodes_bytes = axum::body::to_bytes(trusted_nodes_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let trusted_nodes_json: serde_json::Value =
            serde_json::from_slice(&trusted_nodes_bytes).unwrap();
        assert_eq!(
            trusted_nodes_json[0]["node_id"],
            "worker-alpha.corp.internal"
        );

        let mut trusted_status_req = Request::builder()
            .uri("/api/cluster/status")
            .body(Body::empty())
            .unwrap();
        trusted_status_req
            .extensions_mut()
            .insert(crate::tls::VerifiedMtlsClient {
                sans: vec!["cd-controller.cluster.internal".to_string()],
            });
        let trusted_status_resp = app.oneshot(trusted_status_req).await.unwrap();
        assert_eq!(trusted_status_resp.status(), StatusCode::OK);
        let trusted_status_bytes =
            axum::body::to_bytes(trusted_status_resp.into_body(), usize::MAX)
                .await
                .unwrap();
        let trusted_status_json: serde_json::Value =
            serde_json::from_slice(&trusted_status_bytes).unwrap();
        assert_eq!(
            trusted_status_json["controller_id"],
            "control-plane.corp.internal"
        );
        assert_eq!(
            trusted_status_json["nodes"][0]["node_id"],
            "worker-alpha.corp.internal"
        );
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn topology_exposes_push_history_retained_merged_pr_and_gates_stage_nodes() {
        let tmp = tempfile::TempDir::new().unwrap();
        let config = Config {
            bind_addr: "127.0.0.1:0".to_string(),
            workspace_dir: tmp.path().to_path_buf(),
            node_id: "control-plane.corp.internal".to_string(),
            mtls_allowed_sans: vec![".cluster.internal".to_string()],
            ..Config::default()
        };
        let job_store = JobStore::new(10, Some(tmp.path()));
        let cluster = ClusterRegistry::new();
        let (tx, _rx) = mpsc::channel(16);
        let (log_broadcaster, _) = broadcast::channel(64);
        let console = ConsoleState::default();
        console.attach_storage(Arc::clone(job_store.storage()));

        // Enqueue a job with multi-node stage assignments on a branch with a merged PR.
        let job = crate::job::Job {
            id: "job-1793563200-abcdef12".to_string(),
            event_type: "pull_request".to_string(),
            repo_name: "LMA1980/sample-topo".to_string(),
            clone_url: "https://github.com/LMA1980/sample-topo.git".to_string(),
            commit_sha: "abcdef12".to_string(),
            ref_name: "refs/heads/feat/3d-trace".to_string(),
            sender: "LMA1980".to_string(),
            pr_number: Some(42),
            queued_at: chrono::Utc::now(),
        };
        let stages = vec![
            crate::job::StageRecord {
                id: "fmt-check".to_string(),
                name: "FMT".to_string(),
                tags: vec![],
                threads: 2,
                toolchain: None,
                depends_on: vec![],
                status: crate::job::StageStatus::Completed {
                    duration_secs: 4,
                    exit_code: 0,
                },
                assigned_node: Some("worker-alpha.corp.internal".to_string()),
                exclusive: false,
                skip_if_unavailable: false,
                skip_reason_code: None,
                skip_capability: None,
            },
            crate::job::StageRecord {
                id: "test-check".to_string(),
                name: "TESTS".to_string(),
                tags: vec![],
                threads: 4,
                toolchain: None,
                depends_on: vec!["fmt-check".to_string()],
                status: crate::job::StageStatus::Running {
                    node_id: "worker-beta.corp.internal".to_string(),
                    started_at: chrono::Utc::now(),
                    pid: None,
                },
                assigned_node: Some("worker-beta.corp.internal".to_string()),
                exclusive: false,
                skip_if_unavailable: false,
                skip_reason_code: None,
                skip_capability: None,
            },
        ];
        let job_id = job.id.clone();
        job_store.enqueue_job(job, tmp.path().join("job.log")).await;
        job_store.set_stages(&job_id, stages).await;

        // Seed public repo entry + merged deleted PR branch via webhook ingestion.
        console
            .observe_webhook(
                "pull_request",
                &serde_json::json!({
                    "action": "closed",
                    "number": 42,
                    "repository": {
                        "full_name": "LMA1980/sample-topo",
                        "private": false,
                        "default_branch": "main"
                    },
                    "pull_request": {
                        "number": 42,
                        "draft": false,
                        "merged": true,
                        "head": {
                            "ref": "feat/3d-trace",
                            "sha": "abcdef12",
                            "repo": { "full_name": "LMA1980/sample-topo" }
                        },
                        "base": { "ref": "main" }
                    }
                }),
                &job_store,
            )
            .await;
        // Simulate GitHub deleting the merged branch after opening/merging.
        console
            .observe_webhook(
                "pull_request",
                &serde_json::json!({
                    "action": "opened",
                    "number": 43,
                    "repository": {
                        "full_name": "LMA1980/sample-topo",
                        "private": false,
                        "default_branch": "main"
                    },
                    "pull_request": {
                        "number": 43,
                        "draft": false,
                        "merged": false,
                        "head": {
                            "ref": "feat/live-pr",
                            "sha": "12345678",
                            "repo": { "full_name": "LMA1980/sample-topo" }
                        },
                        "base": { "ref": "main" }
                    }
                }),
                &job_store,
            )
            .await;
        console
            .observe_webhook(
                "pull_request",
                &serde_json::json!({
                    "action": "closed",
                    "number": 43,
                    "repository": {
                        "full_name": "LMA1980/sample-topo",
                        "private": false,
                        "default_branch": "main"
                    },
                    "pull_request": {
                        "number": 43,
                        "draft": false,
                        "merged": true,
                        "head": {
                            "ref": "feat/live-pr",
                            "sha": "12345678",
                            "repo": { "full_name": "LMA1980/sample-topo" }
                        },
                        "base": { "ref": "main" }
                    }
                }),
                &job_store,
            )
            .await;
        console
            .observe_webhook(
                "delete",
                &serde_json::json!({
                    "ref_type": "branch",
                    "ref": "feat/live-pr",
                    "repository": {
                        "full_name": "LMA1980/sample-topo",
                        "private": false,
                        "default_branch": "main"
                    }
                }),
                &job_store,
            )
            .await;

        let state = Arc::new(AppState {
            config,
            job_store,
            cluster,
            tx,
            log_broadcaster,
            console,
        });
        let app = create_router(state);

        // Plain HTTP without ci:unredacted.read receives sanitized stage node_ids + retained merged PR + push_history.
        let plain_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/repos/LMA1980/sample-topo/topology")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(plain_resp.status(), StatusCode::OK);
        let plain_bytes = axum::body::to_bytes(plain_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let plain_json: serde_json::Value = serde_json::from_slice(&plain_bytes).unwrap();
        assert_eq!(plain_json["push_history"].as_array().unwrap().len(), 1);
        assert_eq!(
            plain_json["trains"][0]["stage_states"][0]["node_id"],
            "worker-alpha.example.invalid"
        );
        assert_eq!(
            plain_json["trains"][0]["stage_states"][1]["node_id"],
            "worker-beta.example.invalid"
        );
        let archived_branch = plain_json["branches"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["ref"] == "feat/live-pr")
            .expect("merged deleted branch retained");
        assert_eq!(archived_branch["live"], false);
        assert_eq!(archived_branch["pr_state"], "merged");
        assert_eq!(archived_branch["pr_number"], 43);

        // Trusted mTLS client with ci:unredacted.read receives canonical stage node_ids.
        let mut trusted_req = Request::builder()
            .uri("/api/repos/LMA1980/sample-topo/topology")
            .body(Body::empty())
            .unwrap();
        trusted_req
            .extensions_mut()
            .insert(crate::tls::VerifiedMtlsClient {
                sans: vec!["cd-controller.cluster.internal".to_string()],
            });
        let trusted_resp = app.oneshot(trusted_req).await.unwrap();
        assert_eq!(trusted_resp.status(), StatusCode::OK);
        let trusted_bytes = axum::body::to_bytes(trusted_resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let trusted_json: serde_json::Value = serde_json::from_slice(&trusted_bytes).unwrap();
        assert_eq!(
            trusted_json["trains"][0]["stage_states"][0]["node_id"],
            "worker-alpha.corp.internal"
        );
        assert_eq!(
            trusted_json["trains"][0]["stage_states"][1]["node_id"],
            "worker-beta.corp.internal"
        );
    }

    #[tokio::test]
    async fn test_get_sandboxes_returns_builtin_profiles_with_redaction() {
        let dir = tempfile::tempdir().unwrap();
        let config = crate::config::Config {
            workspace_dir: dir.path().to_path_buf(),
            log_api_key: Some("admin-secret".to_string()),
            readonly_api_token: Some("ro-secret".to_string()),
            ..crate::config::Config::default()
        };
        let job_store = crate::job::JobStore::new(64, None);
        let cluster = crate::cluster::ClusterRegistry::new();
        let (tx, _rx) = tokio::sync::mpsc::channel(4);
        let (log_broadcaster, _) = tokio::sync::broadcast::channel(16);
        let console = crate::console::ConsoleState::default();
        let app = create_router(Arc::new(AppState {
            config,
            job_store,
            cluster,
            tx,
            log_broadcaster,
            console,
        }));

        // Anonymous/public read receives sandbox profiles without host filesystem paths.
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/sandboxes")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let profiles = json["sandboxes"].as_array().expect("sandboxes array");
        assert!(!profiles.is_empty());
        assert_eq!(json["controller_max_pids"], 256);
        for profile in profiles {
            assert_eq!(profile["max_pids"], 256);
            assert!(profile.get("read_paths").is_none());
            assert!(!profile["tools"].as_array().unwrap().is_empty());
        }

        // Read-only service token is allowed on GET /api/ci/sandboxes.
        let ro_resp = app
            .oneshot(
                Request::builder()
                    .uri("/api/ci/sandboxes")
                    .header(header::AUTHORIZATION, "Bearer ro-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ro_resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_cancel_job_enforces_auth_and_cancels_queued_job() {
        let dir = tempfile::tempdir().unwrap();
        let config = crate::config::Config {
            workspace_dir: dir.path().to_path_buf(),
            log_api_key: Some("admin-secret".to_string()),
            readonly_api_token: Some("ro-secret".to_string()),
            ..crate::config::Config::default()
        };
        let job_store = crate::job::JobStore::new(64, None);
        let cluster = crate::cluster::ClusterRegistry::new();
        let (tx, _rx) = tokio::sync::mpsc::channel(4);
        let (log_broadcaster, _) = tokio::sync::broadcast::channel(16);
        let console = crate::console::ConsoleState::default();

        let job = crate::job::Job {
            id: "job-1792858126-cancel01".to_string(),
            event_type: "push".to_string(),
            repo_name: "LMA1980/sample".to_string(),
            clone_url: "https://github.com/LMA1980/sample.git".to_string(),
            commit_sha: "abc123def456".to_string(),
            ref_name: "refs/heads/main".to_string(),
            sender: "tester".to_string(),
            pr_number: None,
            queued_at: Utc::now(),
        };
        let enq = job_store.enqueue_job(job, dir.path().join("job.log")).await;
        assert!(!enq.ignored);

        let app = create_router(Arc::new(AppState {
            config,
            job_store: job_store.clone(),
            cluster,
            tx,
            log_broadcaster,
            console,
        }));

        // Unauthenticated cancel must fail closed (401).
        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/jobs/job-1792858126-cancel01/cancel")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        // Read-only service token must be rejected (403).
        let ro = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/jobs/job-1792858126-cancel01/cancel")
                    .header(header::AUTHORIZATION, "Bearer ro-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ro.status(), StatusCode::FORBIDDEN);

        // Admin cancel succeeds and transitions job to Skipped.
        let ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/jobs/job-1792858126-cancel01/cancel")
                    .header(header::AUTHORIZATION, "Bearer admin-secret")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"reason":"Superseded manually"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        let rec = job_store
            .get_job("job-1792858126-cancel01")
            .await
            .expect("job exists");
        assert!(matches!(
            rec.status,
            JobStatus::Skipped { ref reason } if reason == "Superseded manually"
        ));

        // Second cancel on terminal job returns 409 Conflict.
        let conflict = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/jobs/job-1792858126-cancel01/cancel")
                    .header(header::AUTHORIZATION, "Bearer admin-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(conflict.status(), StatusCode::CONFLICT);

        // Unknown job returns 404 Not Found.
        let missing = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/jobs/job-does-not-exist/cancel")
                    .header(header::AUTHORIZATION, "Bearer admin-secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);
    }
}
