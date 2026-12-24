use axum::{
    body::Bytes,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::Json,
};
use chrono::Utc;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::sync::Arc;
use tokio::sync::{broadcast, mpsc};
use tracing::{error, info, warn};

use crate::config::{is_safe_repo_name, Config};
use crate::job::{Job, JobStore};

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LogBroadcast {
    pub job_id: String,
    pub chunk: String,
}

pub struct AppState {
    pub config: Config,
    pub job_store: JobStore,
    pub cluster: crate::cluster::ClusterRegistry,
    pub tx: mpsc::Sender<Job>,
    pub log_broadcaster: broadcast::Sender<LogBroadcast>,
    /// Read-only console registry (repos, submodules, topology, console SSE kinds).
    pub console: crate::console::ConsoleState,
}

impl AppState {
    pub fn broadcast_log(&self, job_id: &str, chunk: &str) {
        self.job_store.append_log_lines(job_id, chunk);
        self.job_store.flush_job_log(Some(job_id));
        let _ = self.log_broadcaster.send(LogBroadcast {
            job_id: job_id.to_string(),
            chunk: chunk.to_string(),
        });
    }

    pub fn broadcast_log_buffered(&self, job_id: &str, chunk: &str) {
        self.job_store.append_log_lines(job_id, chunk);
        let _ = self.log_broadcaster.send(LogBroadcast {
            job_id: job_id.to_string(),
            chunk: chunk.to_string(),
        });
    }

    /// Explicitly promotes this controller instance to `Leader`, acquiring the
    /// single-leader lease in [`crate::storage_backend::ControllerStorage`],
    /// re-hydrating and recovering any interrupted `Running` jobs into `Queued`
    /// (`StageStatus::Pending`), and refreshing `ConsoleState` (`#79`–`#82`).
    pub async fn promote_to_leader(&self) -> usize {
        let _ = self.job_store.storage().try_acquire_or_renew_lease(
            &self.config.node_id,
            self.config.lease_ttl_seconds,
            true,
        );
        self.job_store.set_ha_role(crate::config::HaRole::Leader);
        let count = self.job_store.rehydrate_from_storage(true).await;
        self.console.sync_from_storage(&self.job_store, true).await;
        self.console.reconcile(&self.job_store, &self.cluster).await;
        info!(
            node_id = %self.config.node_id,
            rehydrated_jobs = count,
            "Controller promoted to Active Leader"
        );
        count
    }

    /// Demotes this controller instance to `Standby`, releasing the single-leader
    /// lease if held, disconnecting attached worker tunnels so they fail back to the
    /// active leader, and synchronizing passive read-only state (`#79`–`#82`, `#104`).
    pub async fn demote_to_standby(&self) -> usize {
        self.job_store.set_ha_role(crate::config::HaRole::Standby);
        self.job_store.storage().release_lease(&self.config.node_id);
        let disconnected = self.cluster.disconnect_all().await;
        let count = self.job_store.rehydrate_from_storage(false).await;
        self.console.sync_from_storage(&self.job_store, false).await;
        info!(
            node_id = %self.config.node_id,
            rehydrated_jobs = count,
            disconnected_workers = disconnected,
            "Controller demoted to Hot Standby"
        );
        count
    }

    /// Executes a single High-Availability coordinator tick (`#79`–`#82`, `#104`).
    ///
    /// - If `Leader`: renews the single-leader lease and synchronizes newly queued jobs
    ///   from `ControllerStorage`. If configured as `HaRoleConfig::Leader` (designated
    ///   primary) and another node took the lease during a transient outage, reclaims
    ///   leadership (`promote_to_leader`). If configured as `HaRoleConfig::Auto` and
    ///   another node holds a newer active lease, yields to `Standby` and disconnects
    ///   any attached worker tunnels so they reconnect to the active leader.
    /// - If `Standby`: refreshes `JobStore` (`recover_running = false`) and `ConsoleState`
    ///   from `ControllerStorage`; promotes to `Leader` if configured as
    ///   `HaRoleConfig::Leader`, or if configured as `HaRoleConfig::Auto` when either the
    ///   primary lease expires or HAProxy has failed back active worker heartbeats to this
    ///   controller instance.
    pub async fn tick_ha_coordinator(&self) {
        if self.job_store.is_leader() {
            let storage = Arc::clone(self.job_store.storage());
            let node_id = self.config.node_id.clone();
            let ttl_secs = self.config.lease_ttl_seconds;
            let lease_check = tokio::task::spawn_blocking(move || {
                let renewed = storage.try_acquire_or_renew_lease(&node_id, ttl_secs, false);
                let active_lease = if !renewed {
                    storage.get_leader_lease()
                } else {
                    None
                };
                (renewed, active_lease)
            })
            .await
            .unwrap_or((true, None));

            let (renewed, active_lease) = lease_check;
            if !renewed {
                if self.config.ha_role == crate::config::HaRoleConfig::Leader {
                    let stolen_by_other = active_lease
                        .as_ref()
                        .is_some_and(|l| l.holder_id != self.config.node_id);
                    if stolen_by_other {
                        let _ = self.promote_to_leader().await;
                    } else {
                        let storage = Arc::clone(self.job_store.storage());
                        let node_id = self.config.node_id.clone();
                        let ttl_secs = self.config.lease_ttl_seconds;
                        let reacquired = tokio::task::spawn_blocking(move || {
                            storage.try_acquire_or_renew_lease(&node_id, ttl_secs, true)
                        })
                        .await
                        .unwrap_or(false);
                        if !reacquired {
                            warn!(
                                node_id = %self.config.node_id,
                                "Designated Leader failed to renew or re-acquire HA lease; stepping down to Standby"
                            );
                            self.job_store.set_ha_role(crate::config::HaRole::Standby);
                            let _ = self.cluster.disconnect_all().await;
                        }
                    }
                } else if self.config.ha_role == crate::config::HaRoleConfig::Auto {
                    let should_step_down = match &active_lease {
                        Some(lease) => lease.holder_id != self.config.node_id,
                        None => true, // Lease lost, expired, or remote storage unreachable
                    };
                    if should_step_down {
                        warn!(
                            node_id = %self.config.node_id,
                            active_leader = ?active_lease.as_ref().map(|l| &l.holder_id),
                            "Lost active leader lease or another controller claimed leadership; stepping down to Standby"
                        );
                        self.job_store.set_ha_role(crate::config::HaRole::Standby);
                        let _ = self.cluster.disconnect_all().await;
                    }
                }
            }
            if self.job_store.is_leader() {
                let storage = Arc::clone(self.job_store.storage());
                let _ = tokio::task::spawn_blocking(move || {
                    storage.flush_dirty_logs();
                })
                .await;
            }
            // Note: The active Leader owns the authoritative in-memory JobStore and ConsoleState
            // and writes through to ControllerStorage on every state transition, so it does not
            // need to pull full job history from remote storage on every coordinator tick.
        } else {
            let _ = self.job_store.rehydrate_from_storage(false).await;
            self.console.sync_from_storage(&self.job_store, false).await;
            if self.config.ha_role == crate::config::HaRoleConfig::Leader {
                let storage = Arc::clone(self.job_store.storage());
                let node_id = self.config.node_id.clone();
                let ttl_secs = self.config.lease_ttl_seconds;
                let can_promote = tokio::task::spawn_blocking(move || {
                    storage.try_acquire_or_renew_lease(&node_id, ttl_secs, true)
                })
                .await
                .unwrap_or(false);
                if can_promote {
                    let _ = self.promote_to_leader().await;
                }
            } else if self.config.ha_role == crate::config::HaRoleConfig::Auto {
                let has_online_workers = self
                    .cluster
                    .list_nodes_view()
                    .await
                    .iter()
                    .any(|n| n.is_online);
                if has_online_workers
                    || self.job_store.storage().try_acquire_or_renew_lease(
                        &self.config.node_id,
                        self.config.lease_ttl_seconds,
                        false,
                    )
                {
                    let _ = self.promote_to_leader().await;
                }
            }
        }
    }
}

/// Spawns the background High-Availability coordinator task (`#79`–`#82`).
pub fn spawn_ha_coordinator(state: Arc<AppState>) -> tokio::task::JoinHandle<()> {
    let interval_secs = state.config.standby_sync_seconds.max(1);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
        loop {
            ticker.tick().await;
            state.tick_ha_coordinator().await;
        }
    })
}

pub fn verify_signature(secret: &str, signature_header: &str, body: &[u8]) -> bool {
    let Some(hex_sig) = signature_header.strip_prefix("sha256=") else {
        return false;
    };

    let Ok(expected_mac) = hex::decode(hex_sig) else {
        return false;
    };

    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return false;
    };

    mac.update(body);
    mac.verify_slice(&expected_mac).is_ok()
}

pub async fn handle_webhook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let event = headers
        .get("x-github-event")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("unknown")
        .to_string();

    let delivery = headers
        .get("x-github-delivery")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("unknown")
        .to_string();

    // 1. Verify HMAC Signature
    if let Some(ref secret) = state.config.webhook_secret {
        let sig_header = headers
            .get("x-hub-signature-256")
            .and_then(|h| h.to_str().ok());

        match sig_header {
            Some(sig) if verify_signature(secret, sig, &body) => {
                info!("Signature verified successfully for delivery: {}", delivery);
            }
            Some(_) => {
                warn!("Invalid HMAC signature for delivery: {}", delivery);
                return Err((
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({
                        "error": "Invalid HMAC signature",
                        "delivery": delivery
                    })),
                ));
            }
            None => {
                warn!(
                    "Missing X-Hub-Signature-256 header for delivery: {}",
                    delivery
                );
                return Err((
                    StatusCode::UNAUTHORIZED,
                    Json(serde_json::json!({
                        "error": "Missing X-Hub-Signature-256 header",
                        "delivery": delivery
                    })),
                ));
            }
        }
    } else if state.config.allow_insecure_no_secret {
        warn!(
            "Running in INSECURE mode: No webhook secret configured; accepting unverified payload."
        );
    } else {
        error!("Webhook received but GITHUB_WEBHOOK_SECRET is not configured. Rejecting request.");
        return Err((
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": "Server security configuration error: GITHUB_WEBHOOK_SECRET is not configured",
                "delivery": delivery
            })),
        ));
    }

    // 2. Parse Payload JSON
    let payload = serde_json::from_slice::<serde_json::Value>(&body).map_err(|e| {
        warn!("Failed to parse webhook JSON payload: {}", e);
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "Invalid JSON payload",
                "details": e.to_string()
            })),
        )
    })?;

    let repo_name = payload
        .get("repository")
        .and_then(|r| r.get("full_name"))
        .and_then(|f| f.as_str())
        .unwrap_or("unknown")
        .to_string();

    // 3. Verify Repository Name Hygiene (Path Traversal Prevention)
    if !is_safe_repo_name(&repo_name) {
        warn!(repo = %repo_name, "Repository name contains unsafe characters or path traversal attempt");
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "Invalid repository name: directory traversal or invalid characters detected",
                "repository": repo_name
            })),
        ));
    }

    // 4. Verify Repository Allowlist
    if !state.config.is_repo_allowed(&repo_name) {
        warn!(repo = %repo_name, "Repository not allowed by security configuration");
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Repository not in allowlist",
                "repository": repo_name
            })),
        ));
    }

    // 5. Verify Sender Actor
    let sender = payload
        .get("sender")
        .and_then(|s| s.get("login"))
        .and_then(|l| l.as_str())
        .unwrap_or("github")
        .to_string();

    if !state.config.is_actor_allowed(&sender) {
        warn!(sender = %sender, repo = %repo_name, "Sender actor not permitted to trigger CI builds");
        return Err((
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({
                "error": "Actor not authorized to trigger CI builds",
                "sender": sender
            })),
        ));
    }

    // 6. Record repository / branch / pull-request topology for the console (read-only,
    //    never affects the webhook outcome; remote storage persistence is deferred off the HTTP path).
    state
        .console
        .observe_webhook_deferred_remote_persist(&event, &payload, &state.job_store)
        .await;

    // 7. Handle Specific GitHub Events
    if event == "ping" {
        info!(repo = %repo_name, "GitHub ping event received");
        return Ok((
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "pong",
                "repository": repo_name,
                "message": "ActionRunner-rs webhook active"
            })),
        ));
    }

    if event == "repository" {
        let action = payload
            .get("action")
            .and_then(|a| a.as_str())
            .unwrap_or("unknown");
        info!(repo = %repo_name, action = %action, "GitHub repository lifecycle event processed");
        return Ok((
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "observed",
                "event": "repository",
                "action": action,
                "repository": repo_name
            })),
        ));
    }

    let default_clone_url = payload
        .get("repository")
        .and_then(|r| r.get("clone_url"))
        .and_then(|c| c.as_str())
        .unwrap_or("")
        .to_string();

    let (commit_sha, ref_name, clone_url, event_type, pr_number, should_run) = if event == "push" {
        let commit_sha = payload
            .get("after")
            .and_then(|s| s.as_str())
            .or_else(|| {
                payload
                    .get("head_commit")
                    .and_then(|c| c.get("id"))
                    .and_then(|i| i.as_str())
            })
            .unwrap_or("")
            .to_string();

        let ref_name = payload
            .get("ref")
            .and_then(|r| r.as_str())
            .unwrap_or("refs/heads/main")
            .to_string();

        if commit_sha == "0000000000000000000000000000000000000000" {
            info!(ref_name = %ref_name, "Branch deletion push ignored");
            (
                "".to_string(),
                "".to_string(),
                "".to_string(),
                "push".to_string(),
                None,
                false,
            )
        } else {
            let evt = if ref_name.starts_with("refs/tags/") {
                "tag".to_string()
            } else {
                "push".to_string()
            };
            (commit_sha, ref_name, default_clone_url, evt, None, true)
        }
    } else if event == "pull_request" {
        let action = payload.get("action").and_then(|a| a.as_str()).unwrap_or("");
        let pr = payload.get("pull_request");
        let parsed_pr_number = pr
            .and_then(|p| p.get("number"))
            .and_then(|n| n.as_u64())
            .or_else(|| payload.get("number").and_then(|n| n.as_u64()));

        // Inspect PR fork origin and author association
        let head_repo = pr
            .and_then(|p| p.get("head"))
            .and_then(|h| h.get("repo"))
            .and_then(|r| r.get("full_name"))
            .and_then(|f| f.as_str())
            .unwrap_or("");

        let base_repo = pr
            .and_then(|p| p.get("base"))
            .and_then(|b| b.get("repo"))
            .and_then(|r| r.get("full_name"))
            .and_then(|f| f.as_str())
            .unwrap_or(&repo_name);

        let is_fork = !head_repo.is_empty() && !head_repo.eq_ignore_ascii_case(base_repo);

        let author_association = pr
            .and_then(|p| p.get("author_association"))
            .and_then(|a| a.as_str())
            .unwrap_or("NONE");

        let is_merged = pr
            .and_then(|p| p.get("merged"))
            .and_then(|m| m.as_bool())
            .unwrap_or(false);

        if action == "closed" && is_merged {
            let merge_sha = pr
                .and_then(|p| p.get("merge_commit_sha"))
                .and_then(|s| s.as_str())
                .unwrap_or("");

            let head_sha = pr
                .and_then(|p| p.get("head"))
                .and_then(|h| h.get("sha"))
                .and_then(|s| s.as_str())
                .unwrap_or("");

            let commit_sha = if !merge_sha.is_empty() {
                merge_sha.to_string()
            } else {
                head_sha.to_string()
            };

            let base_ref = pr
                .and_then(|p| p.get("base"))
                .and_then(|b| b.get("ref"))
                .and_then(|r| r.as_str())
                .unwrap_or("main")
                .to_string();

            (
                commit_sha,
                format!("refs/heads/{}", base_ref),
                default_clone_url,
                "merge".to_string(),
                parsed_pr_number,
                true,
            )
        } else if matches!(action, "opened" | "synchronize" | "reopened") {
            // Anti-RCE Guard 1: Disallow untrusted pull requests from external forks
            if is_fork && !state.config.allow_fork_prs {
                info!(
                    repo = %repo_name,
                    head_repo = %head_repo,
                    author = %sender,
                    "Pull request from external fork ignored for security (untrusted fork execution disabled)"
                );
                return Ok((
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "status": "ignored",
                        "reason": "Pull requests from external forks are rejected for security",
                        "head_repo": head_repo,
                        "repository": repo_name
                    })),
                ));
            }

            // Anti-RCE Guard 2: Enforce author association (must be OWNER, MEMBER, or COLLABORATOR)
            if !state.config.is_pr_author_allowed(author_association) {
                info!(
                    repo = %repo_name,
                    author = %sender,
                    association = %author_association,
                    "Pull request author not authorized for automatic CI execution"
                );
                return Ok((
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "status": "ignored",
                        "reason": "Pull request author association requires manual approval",
                        "author_association": author_association,
                        "repository": repo_name
                    })),
                ));
            }

            let commit_sha = pr
                .and_then(|p| p.get("head"))
                .and_then(|h| h.get("sha"))
                .and_then(|s| s.as_str())
                .unwrap_or("")
                .to_string();

            let ref_name = pr
                .and_then(|p| p.get("head"))
                .and_then(|h| h.get("ref"))
                .and_then(|r| r.as_str())
                .unwrap_or("pr-branch")
                .to_string();

            let clone_url = pr
                .and_then(|p| p.get("head"))
                .and_then(|h| h.get("repo"))
                .and_then(|r| r.get("clone_url"))
                .and_then(|c| c.as_str())
                .unwrap_or(&default_clone_url)
                .to_string();

            (
                commit_sha,
                ref_name,
                clone_url,
                "pull_request".to_string(),
                parsed_pr_number,
                true,
            )
        } else {
            info!(action = %action, repo = %repo_name, "Pull request action does not trigger CI");
            (
                "".to_string(),
                "".to_string(),
                "".to_string(),
                "pull_request".to_string(),
                parsed_pr_number,
                false,
            )
        }
    } else {
        // Generic event fallback
        let commit_sha = payload
            .get("after")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_string();

        let ref_name = payload
            .get("ref")
            .and_then(|r| r.as_str())
            .unwrap_or("refs/heads/main")
            .to_string();

        if commit_sha.is_empty() {
            (
                commit_sha,
                ref_name,
                default_clone_url,
                event.clone(),
                None,
                false,
            )
        } else {
            (
                commit_sha,
                ref_name,
                default_clone_url,
                event.clone(),
                None,
                true,
            )
        }
    };

    // Validate commit SHA format (strictly hexadecimal)
    if should_run && !commit_sha.is_empty() && !commit_sha.chars().all(|c| c.is_ascii_hexdigit()) {
        warn!(commit = %commit_sha, "Invalid commit SHA format received");
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "Invalid commit SHA format: must be hexadecimal",
                "commit_sha": commit_sha
            })),
        ));
    }

    // Validate ref name does not contain path traversal or unsafe characters
    if should_run && (ref_name.contains("..") || ref_name.starts_with('-')) {
        warn!(ref_name = %ref_name, "Invalid ref name received");
        return Err((
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "Invalid ref name: contains traversal or option flags",
                "ref": ref_name
            })),
        ));
    }

    if !should_run || commit_sha.is_empty() {
        info!(event = %event, repo = %repo_name, "Event accepted with no pending run");
        return Ok((
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "ignored",
                "event": event,
                "repository": repo_name
            })),
        ));
    }

    let sha_short = &commit_sha[..8.min(commit_sha.len())];
    let job_id = format!("job-{}-{}", Utc::now().timestamp(), sha_short);

    let job = Job {
        id: job_id.clone(),
        event_type: event_type.clone(),
        repo_name: repo_name.clone(),
        clone_url,
        commit_sha: commit_sha.clone(),
        ref_name: ref_name.clone(),
        sender,
        pr_number,
        queued_at: Utc::now(),
    };

    let log_file = std::path::Path::new("logs")
        .join(&repo_name)
        .join(format!("{}.log", job.id));

    if !state.job_store.is_leader() && state.config.ha_role != crate::config::HaRoleConfig::Standby
    {
        info!(
            node_id = %state.config.node_id,
            ha_policy = %state.config.ha_role.as_str(),
            "Webhook delivered to Standby controller; promoting to Leader on ingress failback"
        );
        let _ = state.promote_to_leader().await;
    }

    let enqueue_res = state.job_store.enqueue_job(job.clone(), log_file).await;
    let final_job_id = enqueue_res.job_id;

    if enqueue_res.ignored {
        let reason = enqueue_res
            .ignore_reason
            .unwrap_or_else(|| "Event ignored: existing event won for commit".to_string());
        info!(
            event = %event_type,
            repo = %repo_name,
            commit = %commit_sha,
            reason = %reason,
            winning_job_id = ?enqueue_res.winning_job_id,
            "Incoming webhook ignored: competing event already won for commit"
        );
        return Ok((
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "ignored",
                "reason": reason,
                "winning_job_id": enqueue_res.winning_job_id,
                "event": event_type,
                "repository": repo_name,
                "commit_sha": commit_sha,
                "ref": ref_name
            })),
        ));
    }

    let _ = state.tx.try_send(job);

    let status_state = Arc::clone(&state);
    let status_job_id = final_job_id.clone();
    let status_repo = repo_name.clone();
    let status_sha = commit_sha.clone();
    let status_queue_pos = enqueue_res.queue_position;
    tokio::spawn(async move {
        crate::scheduler::report_queued_github_status(
            &status_state.config,
            &status_state.job_store,
            &status_job_id,
            &status_repo,
            &status_sha,
            status_queue_pos,
        )
        .await;
    });

    if !enqueue_res.superseded_jobs.is_empty() {
        for sup_id in &enqueue_res.superseded_jobs {
            state
                .cluster
                .cancel_and_release_job_slots(sup_id, "Superseded by newer webhook event")
                .await;
        }
        state.job_store.notify_event();
        info!(
            job_id = %final_job_id,
            superseded = ?enqueue_res.superseded_jobs,
            "Coalesced older queued jobs for same repository and ref"
        );
    }

    info!(
        job_id = %final_job_id,
        queue_position = enqueue_res.queue_position,
        event = %event_type,
        repo = %repo_name,
        commit = %commit_sha,
        "Job enqueued successfully"
    );

    Ok((
        StatusCode::ACCEPTED,
        Json(serde_json::json!({
            "status": "queued",
            "job_id": final_job_id,
            "queue_position": enqueue_res.queue_position,
            "superseded_jobs": enqueue_res.superseded_jobs,
            "event": event_type,
            "repository": repo_name,
            "commit_sha": commit_sha,
            "ref": ref_name
        })),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn make_test_state(
        secret: Option<&str>,
        allow_insecure: bool,
        allow_forks: bool,
    ) -> (Arc<AppState>, mpsc::Receiver<Job>) {
        let (tx, rx) = mpsc::channel(16);
        let config = Config {
            bind_addr: "127.0.0.1:0".to_string(),
            webhook_secret: secret.map(|s| s.to_string()),
            allow_insecure_no_secret: allow_insecure,
            workspace_dir: PathBuf::from("/tmp"),
            allowed_repositories: vec!["LMA1980/*".to_string()],
            allowed_actors: vec![],
            allow_fork_prs: allow_forks,
            allowed_pr_authors: vec![
                "OWNER".to_string(),
                "MEMBER".to_string(),
                "COLLABORATOR".to_string(),
            ],
            cluster_token: "test-token".to_string(),
            job_timeout_seconds: 60,
            log_api_key: None,
            max_concurrent_jobs: 2,
            github_token: None,
            ..Config::default()
        };
        let job_store = JobStore::new(10, None);
        let cluster = crate::cluster::ClusterRegistry::new();
        let (log_broadcaster, _) = broadcast::channel(128);
        (
            Arc::new(AppState {
                config,
                job_store,
                cluster,
                tx,
                log_broadcaster,
                console: crate::console::ConsoleState::default(),
            }),
            rx,
        )
    }

    fn compute_sig(secret: &str, body: &[u8]) -> String {
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(body);
        let result = mac.finalize();
        format!("sha256={}", hex::encode(result.into_bytes()))
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_webhook_secret_required_in_strict_mode() {
        let (state, _rx) = make_test_state(None, false, false);
        let headers = HeaderMap::new();
        let body = Bytes::from(r#"{"repository":{"full_name":"LMA1980/test"}}"#);
        let res = handle_webhook(State(state), headers, body).await;
        assert!(res.is_err());
        let (status, json) = res.unwrap_err();
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(json
            .to_string()
            .contains("GITHUB_WEBHOOK_SECRET is not configured"));
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_webhook_rejects_invalid_hmac() {
        let (state, _rx) = make_test_state(Some("mysecret"), false, false);
        let mut headers = HeaderMap::new();
        headers.insert("x-hub-signature-256", "sha256=badhex".parse().unwrap());
        let body = Bytes::from(r#"{"repository":{"full_name":"LMA1980/test"}}"#);
        let res = handle_webhook(State(state), headers, body).await;
        assert!(res.is_err());
        let (status, _) = res.unwrap_err();
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_webhook_rejects_path_traversal_repo() {
        let secret = "testsecret";
        let (state, _rx) = make_test_state(Some(secret), false, false);
        let body_str = r#"{"repository":{"full_name":"LMA1980/../../etc/passwd"}}"#;
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-hub-signature-256",
            compute_sig(secret, body_str.as_bytes()).parse().unwrap(),
        );
        let body = Bytes::from(body_str);
        let res = handle_webhook(State(state), headers, body).await;
        assert!(res.is_err());
        let (status, _) = res.unwrap_err();
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_webhook_ignores_fork_pull_request() {
        let secret = "testsecret";
        let (state, _rx) = make_test_state(Some(secret), false, false);
        let body_str = r#"{
            "repository": {"full_name": "LMA1980/ActionRunner-rs"},
            "action": "opened",
            "pull_request": {
                "head": {"repo": {"full_name": "attacker/ActionRunner-rs"}, "sha": "0123456789abcdef", "ref": "feature"},
                "base": {"repo": {"full_name": "LMA1980/ActionRunner-rs"}},
                "author_association": "NONE"
            }
        }"#;
        let mut headers = HeaderMap::new();
        headers.insert("x-github-event", "pull_request".parse().unwrap());
        headers.insert(
            "x-hub-signature-256",
            compute_sig(secret, body_str.as_bytes()).parse().unwrap(),
        );
        let body = Bytes::from(body_str);
        let res = handle_webhook(State(state), headers, body).await;
        assert!(res.is_ok());
        let (status, json) = res.unwrap();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["status"], "ignored");
        assert!(json["reason"].as_str().unwrap().contains("external forks"));
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_webhook_accepts_valid_internal_pr() {
        let secret = "testsecret";
        let (state, _rx) = make_test_state(Some(secret), false, false);
        let body_str = r#"{
            "repository": {"full_name": "LMA1980/ActionRunner-rs"},
            "action": "opened",
            "pull_request": {
                "head": {"repo": {"full_name": "LMA1980/ActionRunner-rs"}, "sha": "0123456789abcdef", "ref": "dev-feature"},
                "base": {"repo": {"full_name": "LMA1980/ActionRunner-rs"}},
                "author_association": "OWNER"
            }
        }"#;
        let mut headers = HeaderMap::new();
        headers.insert("x-github-event", "pull_request".parse().unwrap());
        headers.insert(
            "x-hub-signature-256",
            compute_sig(secret, body_str.as_bytes()).parse().unwrap(),
        );
        let body = Bytes::from(body_str);
        let res = handle_webhook(State(state), headers, body).await;
        assert!(res.is_ok());
        let (status, json) = res.unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(json["status"], "queued");
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_webhook_merge_and_push_deduplication() {
        let secret = "testsecret";
        let (state, _rx) = make_test_state(Some(secret), false, false);
        let commit = "deadbeef12345678deadbeef12345678deadbeef";

        // 1. First event: Pull Request merged (closed & merged) -> event_type = "merge"
        let merge_payload = serde_json::json!({
            "repository": {
                "full_name": "LMA1980/ActionRunner-rs",
                "clone_url": "https://github.com/LMA1980/ActionRunner-rs.git"
            },
            "action": "closed",
            "pull_request": {
                "merged": true,
                "merge_commit_sha": commit,
                "head": {"repo": {"full_name": "LMA1980/ActionRunner-rs"}, "sha": commit, "ref": "feat/my-branch"},
                "base": {"repo": {"full_name": "LMA1980/ActionRunner-rs"}, "ref": "main"},
                "author_association": "OWNER"
            }
        }).to_string();

        let mut headers1 = HeaderMap::new();
        headers1.insert("x-github-event", "pull_request".parse().unwrap());
        headers1.insert(
            "x-hub-signature-256",
            compute_sig(secret, merge_payload.as_bytes())
                .parse()
                .unwrap(),
        );
        let res1 = handle_webhook(State(state.clone()), headers1, Bytes::from(merge_payload)).await;
        assert!(res1.is_ok());
        let (status1, json1) = res1.unwrap();
        assert_eq!(status1, StatusCode::ACCEPTED);
        assert_eq!(json1["status"], "queued");
        assert_eq!(json1["event"], "merge");
        let winning_job_id = json1["job_id"].as_str().unwrap().to_string();

        // 2. Second event: Push to main for the exact same merge commit SHA
        let push_payload = serde_json::json!({
            "repository": {
                "full_name": "LMA1980/ActionRunner-rs",
                "clone_url": "https://github.com/LMA1980/ActionRunner-rs.git"
            },
            "ref": "refs/heads/main",
            "after": commit,
            "sender": {"login": "LMA1980"}
        })
        .to_string();

        let mut headers2 = HeaderMap::new();
        headers2.insert("x-github-event", "push".parse().unwrap());
        headers2.insert(
            "x-hub-signature-256",
            compute_sig(secret, push_payload.as_bytes())
                .parse()
                .unwrap(),
        );
        let res2 = handle_webhook(State(state), headers2, Bytes::from(push_payload)).await;
        assert!(res2.is_ok());
        let (status2, json2) = res2.unwrap();
        assert_eq!(status2, StatusCode::OK);
        assert_eq!(json2["status"], "ignored");
        assert_eq!(json2["winning_job_id"], winning_job_id);
        assert!(json2["reason"].as_str().unwrap().contains("Merge event"));
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_webhook_pull_request_wins_over_push() {
        let secret = "testsecret";
        let (state, _rx) = make_test_state(Some(secret), false, false);
        let commit = "ca11ab1e12345678ca11ab1e12345678ca11ab1e";

        // 1. Push arrives first for PR branch
        let push_payload = serde_json::json!({
            "repository": {
                "full_name": "LMA1980/ActionRunner-rs",
                "clone_url": "https://github.com/LMA1980/ActionRunner-rs.git"
            },
            "ref": "refs/heads/feat/patch-1",
            "after": commit,
            "sender": {"login": "LMA1980"}
        })
        .to_string();

        let mut headers1 = HeaderMap::new();
        headers1.insert("x-github-event", "push".parse().unwrap());
        headers1.insert(
            "x-hub-signature-256",
            compute_sig(secret, push_payload.as_bytes())
                .parse()
                .unwrap(),
        );
        let res1 = handle_webhook(State(state.clone()), headers1, Bytes::from(push_payload)).await;
        assert!(res1.is_ok());
        let (status1, json1) = res1.unwrap();
        assert_eq!(status1, StatusCode::ACCEPTED);
        let push_job_id = json1["job_id"].as_str().unwrap().to_string();

        // 2. Pull Request arrives second (synchronize) -> pull_request MUST WIN and supersede push!
        let pr_payload = serde_json::json!({
            "repository": {
                "full_name": "LMA1980/ActionRunner-rs",
                "clone_url": "https://github.com/LMA1980/ActionRunner-rs.git"
            },
            "action": "synchronize",
            "pull_request": {
                "head": {"repo": {"full_name": "LMA1980/ActionRunner-rs"}, "sha": commit, "ref": "feat/patch-1"},
                "base": {"repo": {"full_name": "LMA1980/ActionRunner-rs"}, "ref": "main"},
                "author_association": "OWNER"
            }
        }).to_string();

        let mut headers2 = HeaderMap::new();
        headers2.insert("x-github-event", "pull_request".parse().unwrap());
        headers2.insert(
            "x-hub-signature-256",
            compute_sig(secret, pr_payload.as_bytes()).parse().unwrap(),
        );
        let res2 = handle_webhook(State(state), headers2, Bytes::from(pr_payload)).await;
        assert!(res2.is_ok());
        let (status2, json2) = res2.unwrap();
        assert_eq!(status2, StatusCode::ACCEPTED);
        assert_eq!(json2["status"], "queued");
        assert_eq!(json2["event"], "pull_request");
        assert_eq!(json2["superseded_jobs"], serde_json::json!([push_job_id]));
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_webhook_reports_queued_github_status_immediately() {
        use axum::{extract::Path as AxumPath, routing::post, Router};
        use tokio::sync::Mutex;

        #[derive(Debug)]
        struct CapturedStatusEvent {
            repo: String,
            sha: String,
            auth: String,
            body: serde_json::Value,
        }

        let captured: Arc<Mutex<Vec<CapturedStatusEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = captured.clone();

        let mock_github = Router::new().route(
            "/repos/{owner}/{repo}/statuses/{sha}",
            post(
                move |AxumPath((owner, repo, sha)): AxumPath<(String, String, String)>,
                      headers: HeaderMap,
                      Json(body): Json<serde_json::Value>| {
                    let cap = captured_clone.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        cap.lock().await.push(CapturedStatusEvent {
                            repo: format!("{owner}/{repo}"),
                            sha,
                            auth,
                            body,
                        });
                        StatusCode::CREATED
                    }
                },
            ),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, mock_github).await;
        });

        let secret = "testsecret";
        let (mut state_arc, _rx) = make_test_state(Some(secret), false, false);
        Arc::get_mut(&mut state_arc).unwrap().config.github_token =
            Some(format!("ghs_unit_test_tok@http://{addr}"));

        let commit = "7aa4b27437aaf0dd16243703a347300e0b8575ba";
        let pr_payload = serde_json::json!({
            "repository": {
                "full_name": "LMA1980/ActionRunner-rs",
                "clone_url": "https://github.com/LMA1980/ActionRunner-rs.git"
            },
            "action": "opened",
            "pull_request": {
                "head": {
                    "repo": {"full_name": "LMA1980/ActionRunner-rs"},
                    "sha": commit,
                    "ref": "feat/immediate-queued-status"
                },
                "base": {"repo": {"full_name": "LMA1980/ActionRunner-rs"}, "ref": "main"},
                "author_association": "OWNER"
            }
        })
        .to_string();

        let mut headers = HeaderMap::new();
        headers.insert("x-github-event", "pull_request".parse().unwrap());
        headers.insert(
            "x-hub-signature-256",
            compute_sig(secret, pr_payload.as_bytes()).parse().unwrap(),
        );

        let res = handle_webhook(State(state_arc), headers, Bytes::from(pr_payload)).await;
        assert!(res.is_ok());
        let (status, json) = res.unwrap();
        assert_eq!(status, StatusCode::ACCEPTED);
        let job_id = json["job_id"].as_str().unwrap().to_string();

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            if !captured.lock().await.is_empty() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "spawned queued GitHub status was not delivered within 2s"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let events = captured.lock().await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].repo, "LMA1980/ActionRunner-rs");
        assert_eq!(events[0].sha, commit);
        assert_eq!(events[0].auth, "Bearer ghs_unit_test_tok");
        assert_eq!(events[0].body["state"], "pending");
        assert_eq!(events[0].body["context"], "continuous integration");
        assert_eq!(
            events[0].body["description"],
            "ActionRunner distributed pipeline queued (position #1)..."
        );
        assert_eq!(
            events[0].body["target_url"],
            format!("https://hook.lma1980.duckdns.org/web/#/jobs/{job_id}")
        );
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_webhook_returns_immediately_when_github_status_endpoint_is_slow() {
        use axum::{routing::post, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = hits.clone();
        let mock_github = Router::new().route(
            "/repos/{owner}/{repo}/statuses/{sha}",
            post(move || {
                let h = hits_clone.clone();
                async move {
                    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
                    h.fetch_add(1, Ordering::SeqCst);
                    StatusCode::CREATED
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, mock_github).await;
        });

        let secret = "slow-gh-secret";
        let (mut state_arc, _rx) = make_test_state(Some(secret), false, false);
        Arc::get_mut(&mut state_arc).unwrap().config.github_token =
            Some(format!("ghs_unit_test_tok@http://{addr}"));

        let commit = "11223344556677889900aabbccddeeff00112233";
        let pr_payload = serde_json::json!({
            "repository": {
                "full_name": "LMA1980/ActionRunner-rs",
                "clone_url": "https://github.com/LMA1980/ActionRunner-rs.git"
            },
            "action": "opened",
            "pull_request": {
                "head": {
                    "repo": {"full_name": "LMA1980/ActionRunner-rs"},
                    "sha": commit,
                    "ref": "feat/nonblocking-webhook"
                },
                "base": {"repo": {"full_name": "LMA1980/ActionRunner-rs"}, "ref": "main"},
                "author_association": "OWNER"
            }
        })
        .to_string();

        let mut headers = HeaderMap::new();
        headers.insert("x-github-event", "pull_request".parse().unwrap());
        headers.insert(
            "x-hub-signature-256",
            compute_sig(secret, pr_payload.as_bytes()).parse().unwrap(),
        );

        let start = std::time::Instant::now();
        let (status, _json) = handle_webhook(State(state_arc), headers, Bytes::from(pr_payload))
            .await
            .expect("webhook accepted");
        let elapsed = start.elapsed();

        assert_eq!(status, StatusCode::ACCEPTED);
        assert!(
            elapsed < std::time::Duration::from_millis(250),
            "handle_webhook blocked on outbound GitHub status API for {elapsed:?}"
        );

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while hits.load(Ordering::SeqCst) == 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "background status task did not complete"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_report_queued_github_status_skips_when_already_running() {
        use axum::{routing::post, Router};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = hits.clone();
        let mock_github = Router::new().route(
            "/repos/{owner}/{repo}/statuses/{sha}",
            post(move || {
                let h = hits_clone.clone();
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    StatusCode::CREATED
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, mock_github).await;
        });

        let (mut state_arc, _rx) = make_test_state(Some("s"), false, false);
        Arc::get_mut(&mut state_arc).unwrap().config.github_token =
            Some(format!("ghs_unit_test_tok@http://{addr}"));

        let job = Job {
            id: "job-running-1".to_string(),
            event_type: "push".to_string(),
            repo_name: "LMA1980/ActionRunner-rs".to_string(),
            clone_url: "https://github.com/LMA1980/ActionRunner-rs.git".to_string(),
            commit_sha: "deadbeef12345678deadbeef12345678deadbeef".to_string(),
            ref_name: "refs/heads/main".to_string(),
            sender: "LMA1980".to_string(),
            pr_number: None,
            queued_at: Utc::now(),
        };
        let _ = state_arc
            .job_store
            .enqueue_job(job.clone(), std::path::PathBuf::from("logs/j.log"))
            .await;
        let claimed = state_arc.job_store.claim_next_queued_job(4).await;
        assert!(claimed.is_some());

        crate::scheduler::report_queued_github_status(
            &state_arc.config,
            &state_arc.job_store,
            &job.id,
            &job.repo_name,
            &job.commit_sha,
            1,
        )
        .await;

        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn test_pull_request_webhook_captures_pr_number_and_persists_catalog() {
        let secret = "pr-secret";
        let (state, mut rx) = make_test_state(Some(secret), false, false);
        let body_str = serde_json::json!({
            "action": "opened",
            "number": 123,
            "repository": {
                "full_name": "LMA1980/mu-ci-controller",
                "clone_url": "https://github.com/LMA1980/mu-ci-controller.git"
            },
            "sender": { "login": "LMA1980" },
            "pull_request": {
                "number": 123,
                "author_association": "OWNER",
                "head": {
                    "sha": "abcdef1234567890abcdef1234567890abcdef12",
                    "ref": "feat/workflow-v4",
                    "repo": {
                        "full_name": "LMA1980/mu-ci-controller",
                        "clone_url": "https://github.com/LMA1980/mu-ci-controller.git"
                    }
                },
                "base": {
                    "ref": "main",
                    "repo": { "full_name": "LMA1980/mu-ci-controller" }
                }
            }
        })
        .to_string();

        let body_bytes = body_str.as_bytes();
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-hub-signature-256",
            compute_sig(secret, body_bytes).parse().unwrap(),
        );
        headers.insert("x-github-event", "pull_request".parse().unwrap());

        let (status, payload) = handle_webhook(
            State(state.clone()),
            headers,
            Bytes::from(body_bytes.to_vec()),
        )
        .await
        .expect("pull_request webhook accepted");
        assert_eq!(status, StatusCode::ACCEPTED);
        let job_id = payload["job_id"].as_str().expect("job_id present");

        let job = rx.try_recv().expect("job dispatched");
        assert_eq!(job.id, job_id);
        assert_eq!(job.event_type, "pull_request");
        assert_eq!(job.pr_number, Some(123));

        let stored = state
            .job_store
            .get_job(job_id)
            .await
            .expect("job stored in store");
        assert_eq!(stored.job.pr_number, Some(123));

        let central = crate::db::CatalogStore::to_central_job_record(&stored)
            .expect("central record serialized");
        let decoded: crate::job::JobRecord =
            serde_json::from_str(&central.record_json).expect("decode record_json");
        assert_eq!(decoded.job.pr_number, Some(123));
    }
}
