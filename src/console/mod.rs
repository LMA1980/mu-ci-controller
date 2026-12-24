//! Read-only console model for MuConsole: repository registry, submodule graph,
//! branch / pull-request topology, `fabric_rev` and the additive SSE event kinds.
//!
//! All state here is derived from data the controller already receives (GitHub
//! webhooks, job records, cluster membership) plus cached read-only GitHub API
//! lookups of `.gitmodules` and `.actionrunner/ActionRunner.yml` on the default
//! branch. Nothing in this module mutates jobs, stages or cluster leases.

pub mod api;
pub mod github;
pub mod gitmodules;
pub mod platform_auth;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, Mutex, RwLock};
use tracing::{debug, info, warn};

use crate::cluster::ClusterRegistry;
use crate::config::{is_safe_repo_name, Config};
use crate::job::{normalize_ref, JobRecord, JobStatus, JobStore, StageRecord, StageStatus};
use crate::workflow::ActionRunnerWorkflow;

use github::{GitHubClient, GitHubError};

const ZERO_SHA: &str = "0000000000000000000000000000000000000000";
/// GitHub truncates `push` payload commit lists at 20 entries.
const PUSH_COMMIT_LIST_CAP: usize = 20;
/// Cap `compare_ahead_by` checks per `refresh_repo` call to bound GitHub API usage.
const MAX_COMPARE_AHEAD_CHECKS: usize = 30;

// ============================================================================
// Public JSON model
// ============================================================================

/// Repository visibility as reported by GitHub. Unknown visibility is treated as
/// private (fail closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Visibility {
    Public,
    Private,
    Internal,
}

impl Visibility {
    /// Reads `repository.visibility` / `repository.private` from a webhook or REST payload.
    #[must_use]
    pub fn from_repository(repo: &Value) -> Option<Self> {
        if let Some(v) = repo.get("visibility").and_then(Value::as_str) {
            return match v {
                "public" => Some(Self::Public),
                "private" => Some(Self::Private),
                "internal" => Some(Self::Internal),
                _ => None,
            };
        }
        repo.get("private").and_then(Value::as_bool).map(|p| {
            if p {
                Self::Private
            } else {
                Self::Public
            }
        })
    }

    fn from_metadata(meta: &github::RepoMetadata) -> Self {
        match meta.visibility.as_deref() {
            Some("public") => Self::Public,
            Some("internal") => Self::Internal,
            Some("private") => Self::Private,
            _ if meta.private => Self::Private,
            _ => Self::Public,
        }
    }
}

/// Overall CI status of a repository's default branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RepoStatus {
    Unknown,
    Passing,
    Running,
    Failing,
}

/// Pull-request state of a tracked branch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PrState {
    #[default]
    None,
    Open,
    Draft,
    Merged,
    Closed,
}

/// Block-signal state of one station for one train.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StageState {
    Pending,
    Running,
    Passed,
    Failed,
    Skipped,
}

/// Job state as seen by the console.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JobState {
    Queued,
    Running,
    Passed,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmoduleRef {
    pub path: String,
    pub owner: String,
    pub repo: String,
    pub pinned_sha: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParentRef {
    pub owner: String,
    pub repo: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Station {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
}

/// A tracked non-default branch (siding).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchEntry {
    #[serde(rename = "ref")]
    pub ref_name: String,
    pub base_ref: String,
    pub fork_stage: Option<String>,
    #[serde(default)]
    pub pr_state: PrState,
    #[serde(default)]
    pub pr_number: Option<u32>,
    #[serde(default)]
    pub head_sha: Option<String>,
    #[serde(default)]
    pub deleted_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub push_count: u32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl BranchEntry {
    /// Sidings are drawn for `feat/**` branches and for any branch with a pull request.
    fn emits_events(&self) -> bool {
        self.ref_name.starts_with("feat/") || self.pr_number.is_some()
    }

    /// True while the branch is still open / unmerged and undeleted.
    pub(crate) fn is_live(&self) -> bool {
        self.deleted_at.is_none() && !matches!(self.pr_state, PrState::Merged | PrState::Closed)
    }

    /// Branches listed in the topology: live `feat/**` or open/draft PRs, plus
    /// recently merged/closed/deleted `feat/**` or PR branches retained for 14 days.
    pub(crate) fn is_listed(&self) -> bool {
        self.is_listed_at(Utc::now())
    }

    pub(crate) fn is_listed_at(&self, now: DateTime<Utc>) -> bool {
        if self.deleted_at.is_some() {
            let within_window = self
                .deleted_at
                .is_some_and(|at| now - at < chrono::Duration::days(14));
            return within_window && self.emits_events();
        }
        if matches!(self.pr_state, PrState::Merged | PrState::Closed) {
            return (now - self.updated_at < chrono::Duration::days(14)) && self.emits_events();
        }
        self.ref_name.starts_with("feat/")
            || matches!(self.pr_state, PrState::Open | PrState::Draft)
    }
}

/// Cached per-repository console state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RepoEntry {
    pub owner: String,
    pub repo: String,
    #[serde(default)]
    pub visibility: Option<Visibility>,
    #[serde(default)]
    pub default_branch: Option<String>,
    #[serde(default)]
    pub submodules: Vec<SubmoduleRef>,
    /// Ref or SHA the submodule list was resolved at (`None` = never resolved).
    #[serde(default)]
    pub submodules_ref: Option<String>,
    /// Stations from `.actionrunner/ActionRunner.yml` on the default branch.
    #[serde(default)]
    pub stations: Option<Vec<Station>>,
    #[serde(default)]
    pub metadata_refreshed_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub branches_reconciled_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub branches: BTreeMap<String, BranchEntry>,
    /// Recently deleted refs (kept for a day) so a still-queued job does not
    /// resurrect a deleted siding.
    #[serde(default)]
    pub deleted_branches: BTreeMap<String, DateTime<Utc>>,
}

impl RepoEntry {
    pub(crate) fn new(owner: &str, repo: &str) -> Self {
        Self {
            owner: owner.to_string(),
            repo: repo.to_string(),
            visibility: None,
            default_branch: None,
            submodules: Vec::new(),
            submodules_ref: None,
            stations: None,
            metadata_refreshed_at: None,
            branches_reconciled_at: None,
            branches: BTreeMap::new(),
            deleted_branches: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn default_branch(&self) -> &str {
        self.default_branch.as_deref().unwrap_or("main")
    }

    #[must_use]
    pub fn is_public(&self) -> bool {
        self.visibility == Some(Visibility::Public)
    }

    pub(crate) fn is_stale(&self, ttl: Duration) -> bool {
        if self.branches_reconciled_at.is_none() {
            return true;
        }
        match self.metadata_refreshed_at {
            None => true,
            Some(at) => (Utc::now() - at).to_std().map(|d| d > ttl).unwrap_or(false),
        }
    }
}

/// Lower-cased `owner/repo` map key.
#[must_use]
pub fn repo_key(owner: &str, repo: &str) -> String {
    format!("{owner}/{repo}").to_ascii_lowercase()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Registry {
    #[serde(default)]
    pub fabric_rev: u64,
    #[serde(default)]
    pub repos: BTreeMap<String, RepoEntry>,
    #[serde(default)]
    pub retired_repos: BTreeMap<String, DateTime<Utc>>,
}

impl Registry {
    fn bump(&mut self) -> u64 {
        self.fabric_rev = self.fabric_rev.saturating_add(1);
        self.fabric_rev
    }

    fn retire_key(&mut self, key: String, now: DateTime<Utc>) -> bool {
        let removed = self.repos.remove(&key).is_some();
        let inserted = match self.retired_repos.entry(key) {
            std::collections::btree_map::Entry::Vacant(e) => {
                e.insert(now);
                true
            }
            std::collections::btree_map::Entry::Occupied(_) => false,
        };
        removed || inserted
    }
}

// ============================================================================
// SSE events
// ============================================================================

/// Additive SSE kinds published on `/api/events`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleEventKind {
    BranchCreated,
    BranchDeleted,
    PrStateChanged,
    JobStageChanged,
    NodeMembershipChanged,
    ReposChanged,
}

impl ConsoleEventKind {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BranchCreated => "branch_created",
            Self::BranchDeleted => "branch_deleted",
            Self::PrStateChanged => "pr_state_changed",
            Self::JobStageChanged => "job_stage_changed",
            Self::NodeMembershipChanged => "node_membership_changed",
            Self::ReposChanged => "repos_changed",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConsoleEvent {
    pub kind: ConsoleEventKind,
    /// `true` when the event may be delivered to anonymous subscribers.
    pub public: bool,
    pub data: Value,
    /// Optional redacted payload for unauthenticated subscribers when `data`
    /// contains non-public identifiers (e.g. mixed `prune_repos` batches or
    /// visibility-crossing renames).
    pub public_data: Option<Value>,
}

// ============================================================================
// Configuration
// ============================================================================

#[derive(Debug, Clone)]
pub struct ConsoleConfig {
    /// GitHub REST base URL; `None` disables API lookups (local clone fallback only).
    pub github_api_url: Option<String>,
    pub github_token: Option<String>,
    /// Controller workspace (`<workspace>/repos/<owner>/<repo>` holds the CI clones).
    pub workspace_dir: Option<PathBuf>,
    /// JSON cache of the registry (survives restarts, keeps `fabric_rev` monotonic).
    pub cache_file: Option<PathBuf>,
    /// How long resolved metadata / submodules stay fresh without a triggering push.
    pub metadata_ttl: Duration,
    /// Optional `owner/repo` entries retired on startup (seeded from `ACTION_RUNNER_RETIRED_REPOS`).
    pub retired_repos: Vec<String>,
}

impl Default for ConsoleConfig {
    fn default() -> Self {
        Self {
            github_api_url: None,
            github_token: None,
            workspace_dir: None,
            cache_file: None,
            metadata_ttl: Duration::from_secs(6 * 3600),
            retired_repos: Vec::new(),
        }
    }
}

pub(crate) fn parse_retired_repos(raw: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in raw.split(',') {
        let trimmed = item.trim();
        if trimmed.is_empty() || !is_safe_repo_name(trimmed) {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if seen.insert(lower) {
            out.push(trimmed.to_string());
        }
    }
    out
}

impl ConsoleConfig {
    /// Builds the production configuration.
    ///
    /// - `MU_CI_CONTROLLER_GITHUB_API_URL` / `ACTION_RUNNER_GITHUB_API_URL` (default `https://api.github.com`, `off` disables)
    /// - `MU_CI_CONTROLLER_CONSOLE_METADATA_TTL_SECS` / `ACTION_RUNNER_CONSOLE_METADATA_TTL_SECS` (default `21600`)
    /// - `MU_CI_CONTROLLER_RETIRED_REPOS` / `ACTION_RUNNER_RETIRED_REPOS` (optional comma-separated `owner/repo` list)
    /// - reuses `GITHUB_TOKEN` from [`Config`].
    #[must_use]
    pub fn from_config(config: &Config) -> Self {
        let api = crate::config::first_non_empty_env(&[
            "MU_CI_CONTROLLER_GITHUB_API_URL",
            "ACTION_RUNNER_GITHUB_API_URL",
        ])
        .unwrap_or_else(|| "https://api.github.com".to_string());
        let github_api_url = if api.eq_ignore_ascii_case("off") {
            None
        } else {
            Some(api)
        };
        let metadata_ttl = crate::config::first_parsed_env::<u64>(&[
            "MU_CI_CONTROLLER_CONSOLE_METADATA_TTL_SECS",
            "ACTION_RUNNER_CONSOLE_METADATA_TTL_SECS",
        ])
        .map(Duration::from_secs)
        .unwrap_or(Duration::from_secs(6 * 3600));
        let retired_repos = crate::config::first_non_empty_env(&[
            "MU_CI_CONTROLLER_RETIRED_REPOS",
            "ACTION_RUNNER_RETIRED_REPOS",
        ])
        .map(|raw| parse_retired_repos(&raw))
        .unwrap_or_default();
        Self {
            github_api_url,
            github_token: config.github_token.clone(),
            workspace_dir: Some(config.workspace_dir.clone()),
            cache_file: Some(default_cache_file(&config.workspace_dir)),
            metadata_ttl,
            retired_repos,
        }
    }
}

// ============================================================================
// Console state
// ============================================================================

#[derive(Default)]
struct ReconcileState {
    initialized: bool,
    /// `(job_id, stage_id)` -> `(state, node_id)`
    stages: HashMap<(String, String), (StageState, Option<String>)>,
    /// `node_id` -> online
    nodes: HashMap<String, bool>,
}

struct Inner {
    cfg: ConsoleConfig,
    github: Option<GitHubClient>,
    registry: RwLock<Registry>,
    events: broadcast::Sender<ConsoleEvent>,
    refreshing: std::sync::Mutex<HashSet<String>>,
    reconcile: Mutex<ReconcileState>,
    persist_lock: Mutex<()>,
    remote_persist_seq: std::sync::atomic::AtomicU64,
    remote_persist_lock: std::sync::Mutex<()>,
    storage: std::sync::RwLock<Option<Arc<dyn crate::storage_backend::ControllerStorage>>>,
}

/// Shared, cheaply clonable console state.
#[derive(Clone)]
pub struct ConsoleState(Arc<Inner>);

impl Default for ConsoleState {
    fn default() -> Self {
        Self::new(ConsoleConfig::default())
    }
}

impl ConsoleState {
    #[must_use]
    pub fn new(cfg: ConsoleConfig) -> Self {
        let github = cfg.github_api_url.as_deref().and_then(|url| {
            GitHubClient::new(url, cfg.github_token.clone())
                .map_err(|e| warn!(error = %e, "Console GitHub client disabled"))
                .ok()
        });
        let mut registry = cfg
            .cache_file
            .as_deref()
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|s| serde_json::from_str::<Registry>(&s).ok())
            .unwrap_or_default();
        let existing_retired = std::mem::take(&mut registry.retired_repos);
        for (k, retired_at) in existing_retired {
            let trimmed = k.trim();
            if is_safe_repo_name(trimmed) {
                registry
                    .retired_repos
                    .entry(trimmed.to_ascii_lowercase())
                    .or_insert(retired_at);
            }
        }
        let now = Utc::now();
        for raw in &cfg.retired_repos {
            if let Some((owner, repo)) = raw.trim().split_once('/') {
                if is_safe_repo_name(&format!("{owner}/{repo}")) {
                    registry
                        .retired_repos
                        .entry(repo_key(owner, repo))
                        .or_insert(now);
                }
            }
        }
        if let Some(raw_env) = crate::config::first_non_empty_env(&[
            "MU_CI_CONTROLLER_RETIRED_REPOS",
            "ACTION_RUNNER_RETIRED_REPOS",
        ]) {
            for raw in parse_retired_repos(&raw_env) {
                if let Some((owner, repo)) = raw.split_once('/') {
                    registry
                        .retired_repos
                        .entry(repo_key(owner, repo))
                        .or_insert(now);
                }
            }
        }
        registry
            .repos
            .retain(|k, _| !registry.retired_repos.contains_key(&k.to_ascii_lowercase()));
        let (events, _) = broadcast::channel(1024);
        Self(Arc::new(Inner {
            cfg,
            github,
            registry: RwLock::new(registry),
            events,
            refreshing: std::sync::Mutex::new(HashSet::new()),
            reconcile: Mutex::new(ReconcileState::default()),
            persist_lock: Mutex::new(()),
            remote_persist_seq: std::sync::atomic::AtomicU64::new(0),
            remote_persist_lock: std::sync::Mutex::new(()),
            storage: std::sync::RwLock::new(None),
        }))
    }

    /// Attaches a shared [`crate::storage_backend::ControllerStorage`] backend so console
    /// registry changes are mirrored for standby/promoted controller instances (`#82`).
    pub fn attach_storage(&self, storage: Arc<dyn crate::storage_backend::ControllerStorage>) {
        if let Ok(mut guard) = self.0.storage.write() {
            if guard.is_none() {
                *guard = Some(storage);
            }
        }
    }

    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<ConsoleEvent> {
        self.0.events.subscribe()
    }

    pub async fn fabric_rev(&self) -> u64 {
        self.0.registry.read().await.fabric_rev
    }

    pub async fn entry(&self, owner: &str, repo: &str) -> Option<RepoEntry> {
        self.0
            .registry
            .read()
            .await
            .repos
            .get(&repo_key(owner, repo))
            .cloned()
    }

    pub async fn entries(&self) -> BTreeMap<String, RepoEntry> {
        self.0.registry.read().await.repos.clone()
    }

    pub async fn retired_repos(&self) -> BTreeMap<String, DateTime<Utc>> {
        self.0.registry.read().await.retired_repos.clone()
    }

    pub(crate) async fn registry_state(
        &self,
    ) -> (BTreeMap<String, RepoEntry>, BTreeMap<String, DateTime<Utc>>) {
        let reg = self.0.registry.read().await;
        (reg.repos.clone(), reg.retired_repos.clone())
    }

    pub async fn is_retired(&self, owner: &str, repo: &str) -> bool {
        let key = repo_key(owner, repo);
        self.0
            .registry
            .read()
            .await
            .retired_repos
            .contains_key(&key)
    }

    /// Marks `owner/repo` as retired, evicts it from active `repos`, bumps `fabric_rev`,
    /// emits `repos_changed` (`reason = "retired"`), and persists `Registry` (leaving
    /// historical jobs in `JobStore` / `MuObserve` untouched).
    /// Returns `true` when registry state changed.
    pub async fn retire_repo(&self, owner: &str, repo: &str) -> bool {
        self.retire_repo_with_reason(owner, repo, "retired", None)
            .await
    }

    async fn retire_repo_with_reason(
        &self,
        owner: &str,
        repo: &str,
        reason: &str,
        payload_visibility: Option<Visibility>,
    ) -> bool {
        let full = format!("{owner}/{repo}");
        if !is_safe_repo_name(&full) {
            return false;
        }
        let key = repo_key(owner, repo);
        let event = {
            let mut reg = self.0.registry.write().await;
            let existing = reg.repos.get(&key);
            let public = match existing.and_then(|e| e.visibility).or(payload_visibility) {
                Some(Visibility::Public) => payload_visibility
                    .map(|v| v == Visibility::Public)
                    .unwrap_or(true),
                _ => false,
            };
            let (ev_owner, ev_repo) = existing
                .map(|e| (e.owner.clone(), e.repo.clone()))
                .unwrap_or_else(|| (owner.to_string(), repo.to_string()));
            if reg.retire_key(key, Utc::now()) {
                let rev = reg.bump();
                Some((
                    public,
                    json!({
                        "owner": ev_owner,
                        "repo": ev_repo,
                        "reason": reason,
                        "fabric_rev": rev,
                    }),
                ))
            } else {
                None
            }
        };
        if let Some((public, data)) = event {
            self.emit(ConsoleEventKind::ReposChanged, public, data);
            self.persist().await;
            true
        } else {
            false
        }
    }

    /// Probes all currently known active repositories against GitHub (when configured),
    /// retiring every `404 NotFound` repository plus any explicit `owner/repo` entries.
    pub async fn prune_repos(
        &self,
        job_store: &JobStore,
        explicit_repos: &[String],
    ) -> Vec<String> {
        self.attach_storage(Arc::clone(job_store.storage()));
        let (entries, retired_before) = self.registry_state().await;
        let known = api::known_repo_names(job_store, &entries, &retired_before).await;

        let mut to_retire: BTreeMap<String, String> = BTreeMap::new();
        for raw in explicit_repos {
            let trimmed = raw.trim();
            if !is_safe_repo_name(trimmed) {
                continue;
            }
            if let Some((owner, repo)) = trimmed.split_once('/') {
                let key = repo_key(owner, repo);
                if !retired_before.contains_key(&key) || entries.contains_key(&key) {
                    let display = known
                        .get(&key)
                        .map(|(o, r)| format!("{o}/{r}"))
                        .unwrap_or_else(|| format!("{owner}/{repo}"));
                    to_retire.entry(key).or_insert(display);
                }
            }
        }

        if let Some(gh) = self.0.github.as_ref() {
            for (key, (owner, repo)) in &known {
                if to_retire.contains_key(key) {
                    continue;
                }
                if !gh.has_token() {
                    if let Some(entry) = entries.get(key) {
                        if matches!(
                            entry.visibility,
                            Some(Visibility::Private | Visibility::Internal)
                        ) {
                            continue;
                        }
                    }
                }
                if matches!(gh.get_repo(owner, repo).await, Err(GitHubError::NotFound)) {
                    to_retire.insert(key.clone(), format!("{owner}/{repo}"));
                }
            }
        }

        if to_retire.is_empty() {
            return Vec::new();
        }

        let (retired_list, event) = {
            let mut reg = self.0.registry.write().await;
            let now = Utc::now();
            let mut retired = Vec::new();
            let mut public_retired = Vec::new();
            let mut any_non_public = false;
            for (key, display) in to_retire {
                let is_pub = reg
                    .repos
                    .get(&key)
                    .map(RepoEntry::is_public)
                    .unwrap_or(false);
                if reg.retire_key(key, now) {
                    retired.push(display.clone());
                    if is_pub {
                        public_retired.push(display);
                    } else {
                        any_non_public = true;
                    }
                }
            }
            let event = if !retired.is_empty() {
                let rev = reg.bump();
                let any_public = !public_retired.is_empty();
                let data = json!({
                    "reason": "pruned",
                    "pruned_count": retired.len(),
                    "repos": retired,
                    "fabric_rev": rev,
                });
                let public_data = (any_public && any_non_public).then(|| {
                    json!({
                        "reason": "pruned",
                        "pruned_count": public_retired.len(),
                        "repos": public_retired,
                        "fabric_rev": rev,
                    })
                });
                Some((any_public, data, public_data))
            } else {
                None
            };
            (retired, event)
        };

        if let Some((public, data, public_data)) = event {
            self.emit_with_public_data(ConsoleEventKind::ReposChanged, public, data, public_data);
            self.persist().await;
        }
        retired_list
    }

    #[must_use]
    pub fn metadata_ttl(&self) -> Duration {
        self.0.cfg.metadata_ttl
    }

    fn emit(&self, kind: ConsoleEventKind, public: bool, data: Value) {
        self.emit_with_public_data(kind, public, data, None);
    }

    fn emit_with_public_data(
        &self,
        kind: ConsoleEventKind,
        public: bool,
        data: Value,
        public_data: Option<Value>,
    ) {
        let _ = self.0.events.send(ConsoleEvent {
            kind,
            public,
            data,
            public_data,
        });
    }

    async fn persist(&self) {
        self.persist_inner(false).await;
    }

    async fn persist_inner(&self, spawn_remote: bool) {
        let _guard = self.0.persist_lock.lock().await;
        let body = {
            let reg = self.0.registry.read().await;
            match serde_json::to_string_pretty(&*reg) {
                Ok(s) => s,
                Err(_) => return,
            }
        };
        let storage_opt = self.0.storage.read().ok().and_then(|g| g.clone());
        if let Some(db) = storage_opt {
            let seq = self
                .0
                .remote_persist_seq
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            if spawn_remote {
                let inner = Arc::clone(&self.0);
                let body_for_db = body.clone();
                tokio::task::spawn_blocking(move || {
                    let _remote_guard = inner.remote_persist_lock.lock().ok();
                    if inner
                        .remote_persist_seq
                        .load(std::sync::atomic::Ordering::SeqCst)
                        != seq
                    {
                        return;
                    }
                    db.save_console_registry(&body_for_db);
                });
            } else {
                let _remote_guard = self.0.remote_persist_lock.lock().ok();
                db.save_console_registry(&body);
            }
        }
        let Some(path) = self.0.cfg.cache_file.clone() else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = tokio::fs::create_dir_all(parent).await;
        }
        let tmp = path.with_extension("json.tmp");
        if tokio::fs::write(&tmp, body).await.is_ok() {
            if let Err(e) = tokio::fs::rename(&tmp, &path).await {
                warn!(error = %e, "Failed to persist console registry");
            }
        }
    }

    // ------------------------------------------------------------------
    // Webhook observation
    // ------------------------------------------------------------------

    /// Records repository metadata, branch lifecycle and pull-request state from an
    /// accepted (signature-verified, allow-listed) webhook. Never fails the webhook.
    pub async fn observe_webhook(&self, event: &str, payload: &Value, job_store: &JobStore) {
        self.observe_webhook_inner(event, payload, job_store, false)
            .await;
    }

    /// Variant of [`Self::observe_webhook`] that updates in-memory state and local cache
    /// synchronously while deferring blocking remote storage RPC replication off the HTTP path.
    pub async fn observe_webhook_deferred_remote_persist(
        &self,
        event: &str,
        payload: &Value,
        job_store: &JobStore,
    ) {
        self.observe_webhook_inner(event, payload, job_store, true)
            .await;
    }

    async fn observe_webhook_inner(
        &self,
        event: &str,
        payload: &Value,
        job_store: &JobStore,
        spawn_remote_persist: bool,
    ) {
        self.attach_storage(Arc::clone(job_store.storage()));
        let Some(full) = payload
            .pointer("/repository/full_name")
            .and_then(Value::as_str)
        else {
            return;
        };
        if !is_safe_repo_name(full) {
            return;
        }
        let Some((owner, repo)) = full.split_once('/') else {
            return;
        };
        let key = repo_key(owner, repo);
        let action = payload.get("action").and_then(Value::as_str).unwrap_or("");
        let repo_obj = payload.get("repository").cloned().unwrap_or(Value::Null);
        let visibility = Visibility::from_repository(&repo_obj);
        if event == "repository" && action == "deleted" {
            let _ = self
                .retire_repo_with_reason(owner, repo, "deleted", visibility)
                .await;
            return;
        }
        let renamed_from = if event == "repository" && action == "renamed" {
            payload
                .pointer("/changes/repository/name/from")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|old_name| {
                    !old_name.is_empty()
                        && !old_name.eq_ignore_ascii_case(repo)
                        && is_safe_repo_name(&format!("{owner}/{old_name}"))
                })
                .map(str::to_string)
        } else {
            None
        };

        let payload_default = repo_obj
            .get("default_branch")
            .and_then(Value::as_str)
            .or_else(|| payload.get("master_branch").and_then(Value::as_str))
            .or_else(|| repo_obj.get("master_branch").and_then(Value::as_str))
            .map(str::to_string);

        let should_unretire = matches!(event, "push" | "pull_request")
            || (event == "repository" && matches!(action, "created" | "unarchived" | "renamed"));

        let jobs = job_store.list_jobs().await;
        let mut pending: Vec<(ConsoleEventKind, bool, Value, Option<Value>)> = Vec::new();
        let mut refresh: Option<Option<String>> = None;
        let mut changed = false;

        {
            let mut reg = self.0.registry.write().await;
            let mut old_public = false;
            if let Some(ref old_name) = renamed_from {
                let old_key = repo_key(owner, old_name);
                old_public = reg
                    .repos
                    .get(&old_key)
                    .map(RepoEntry::is_public)
                    .unwrap_or(false);
                if reg.retire_key(old_key, Utc::now()) {
                    changed = true;
                }
            }
            let mut unretired = false;
            if reg.retired_repos.contains_key(&key) {
                if !should_unretire {
                    if changed {
                        drop(reg);
                        self.persist_inner(spawn_remote_persist).await;
                    }
                    return;
                }
                reg.retired_repos.remove(&key);
                changed = true;
                unretired = true;
            }
            let is_new_repo = !reg.repos.contains_key(&key);
            let prev_public = reg
                .repos
                .get(&key)
                .map(RepoEntry::is_public)
                .unwrap_or(false);
            let entry = reg
                .repos
                .entry(key)
                .or_insert_with(|| RepoEntry::new(owner, repo));
            if is_new_repo && event == "repository" {
                changed = true;
            }
            if visibility.is_some() && entry.visibility != visibility {
                entry.visibility = visibility;
                changed = true;
            }
            if payload_default.is_some() && entry.default_branch != payload_default {
                entry.default_branch = payload_default.clone();
                changed = true;
            }
            let now_public = entry.is_public();
            let entry_owner = entry.owner.clone();
            let entry_repo = entry.repo.clone();
            let default_branch = entry.default_branch().to_string();
            let fork_stage = main_line_station(&jobs, full, &default_branch);

            let repos_changed_event = if event == "repository" && action == "renamed" {
                changed = true;
                let mut data = json!({
                    "owner": entry_owner,
                    "repo": entry_repo,
                    "reason": "renamed",
                });
                if let Some(ref old_name) = renamed_from {
                    data["previous_repo"] = json!(old_name);
                }
                let (ev_public, public_data) = match (old_public, now_public) {
                    (true, true) => (true, None),
                    (false, false) => (false, None),
                    (false, true) => (
                        true,
                        Some(json!({
                            "owner": entry_owner,
                            "repo": entry_repo,
                            "reason": "renamed",
                        })),
                    ),
                    (true, false) => (true, Some(json!({ "reason": "catalog_updated" }))),
                };
                Some((ConsoleEventKind::ReposChanged, ev_public, data, public_data))
            } else if event == "repository" && action == "unarchived" {
                changed = true;
                Some((
                    ConsoleEventKind::ReposChanged,
                    now_public,
                    json!({
                        "owner": entry_owner,
                        "repo": entry_repo,
                        "reason": "unarchived",
                    }),
                    None,
                ))
            } else if event == "repository" && action == "created" {
                changed = true;
                Some((
                    ConsoleEventKind::ReposChanged,
                    now_public,
                    json!({
                        "owner": entry_owner,
                        "repo": entry_repo,
                        "reason": "created",
                    }),
                    None,
                ))
            } else if is_new_repo || unretired || prev_public != now_public {
                changed = true;
                let data = json!({
                    "owner": entry_owner,
                    "repo": entry_repo,
                    "reason": "discovered",
                });
                let (ev_public, public_data) = if !is_new_repo && prev_public && !now_public {
                    (true, Some(json!({ "reason": "catalog_updated" })))
                } else {
                    (now_public, None)
                };
                Some((ConsoleEventKind::ReposChanged, ev_public, data, public_data))
            } else {
                None
            };
            if let Some(ev) = repos_changed_event {
                pending.push(ev);
            }

            let mut branch_or_pr: Vec<(ConsoleEventKind, Value)> = Vec::new();
            match event {
                "create" | "delete" => {
                    let is_branch =
                        payload.get("ref_type").and_then(Value::as_str) == Some("branch");
                    if let (true, Some(r)) = (is_branch, payload.get("ref").and_then(Value::as_str))
                    {
                        let r = normalize_ref(r).to_string();
                        let ev = if event == "create" {
                            branch_created(entry, &r, &default_branch, None, fork_stage, None)
                        } else {
                            branch_deleted(entry, &r)
                        };
                        branch_or_pr.extend(ev);
                    }
                }
                "push" => {
                    let r = payload.get("ref").and_then(Value::as_str).unwrap_or("");
                    if let Some(branch) = r.strip_prefix("refs/heads/") {
                        let after = payload.get("after").and_then(Value::as_str).unwrap_or("");
                        let deleted = payload
                            .get("deleted")
                            .and_then(Value::as_bool)
                            .unwrap_or(false)
                            || after == ZERO_SHA;
                        if deleted {
                            branch_or_pr.extend(branch_deleted(entry, branch));
                        } else if branch == default_branch {
                            if push_touches_topology(payload, &entry.submodules)
                                || entry.submodules_ref.is_none()
                            {
                                refresh = Some(Some(after.to_string()).filter(|s| !s.is_empty()));
                            }
                        } else {
                            let created = payload
                                .get("created")
                                .and_then(Value::as_bool)
                                .unwrap_or(false);
                            let head = Some(after.to_string()).filter(|s| !s.is_empty());
                            if let Some(b) = entry.branches.get_mut(branch) {
                                b.head_sha = head;
                                b.deleted_at = None;
                                b.push_count = b.push_count.saturating_add(1);
                                b.updated_at = Utc::now();
                                changed = true;
                            } else if created || branch.starts_with("feat/") {
                                branch_or_pr.extend(branch_created(
                                    entry,
                                    branch,
                                    &default_branch,
                                    head,
                                    fork_stage,
                                    None,
                                ));
                            }
                        }
                    }
                }
                "pull_request" => {
                    branch_or_pr.extend(observe_pull_request(
                        entry,
                        payload,
                        full,
                        &default_branch,
                        fork_stage,
                    ));
                }
                _ => {}
            }

            if refresh.is_none() && entry.is_stale(self.0.cfg.metadata_ttl) {
                refresh = Some(None);
            }
            let entry_public = entry.is_public();
            for (kind, data) in branch_or_pr {
                pending.push((kind, entry_public, data, None));
                changed = true;
            }
            for (_, _, data, public_data) in pending.iter_mut() {
                let rev = reg.bump();
                data["fabric_rev"] = json!(rev);
                if let Some(pd) = public_data {
                    pd["fabric_rev"] = json!(rev);
                }
            }
        }

        for (kind, ev_public, data, public_data) in pending {
            debug!(kind = kind.as_str(), "Console event");
            self.emit_with_public_data(kind, ev_public, data, public_data);
        }
        if changed {
            self.persist_inner(spawn_remote_persist).await;
        }
        if let Some(sha) = refresh {
            self.schedule_refresh(owner, repo, sha);
        }
    }

    // ------------------------------------------------------------------
    // Metadata / submodule refresh
    // ------------------------------------------------------------------

    /// Spawns a deduplicated background refresh of repository metadata, submodules
    /// and workflow stations.
    pub fn schedule_refresh(&self, owner: &str, repo: &str, sha_hint: Option<String>) {
        let key = repo_key(owner, repo);
        {
            let Ok(mut set) = self.0.refreshing.lock() else {
                return;
            };
            if !set.insert(key.clone()) {
                return;
            }
        }
        let this = self.clone();
        let (owner, repo) = (owner.to_string(), repo.to_string());
        tokio::spawn(async move {
            this.refresh_repo(&owner, &repo, sha_hint).await;
            if let Ok(mut set) = this.0.refreshing.lock() {
                set.remove(&key);
            }
        });
    }

    /// Resolves visibility, default branch, `.gitmodules` (with gitlink SHAs) and the
    /// workflow stations, via the GitHub API first and the local CI clone second.
    pub async fn refresh_repo(&self, owner: &str, repo: &str, sha_hint: Option<String>) {
        let key = repo_key(owner, repo);
        if self.is_retired(owner, repo).await {
            let removed = {
                let mut reg = self.0.registry.write().await;
                let was_present = reg.repos.remove(&key).is_some();
                if was_present {
                    reg.bump();
                }
                was_present
            };
            if removed {
                self.persist().await;
            }
            return;
        }
        let (mut visibility, mut default_branch) = {
            let reg = self.0.registry.read().await;
            reg.repos
                .get(&key)
                .map(|e| (e.visibility, e.default_branch.clone()))
                .unwrap_or((None, None))
        };

        let mut repo_visible_via_api = false;
        if let Some(gh) = self.0.github.as_ref() {
            match gh.get_repo(owner, repo).await {
                Ok(meta) => {
                    visibility = Some(Visibility::from_metadata(&meta));
                    if meta.default_branch.is_some() {
                        default_branch = meta.default_branch.clone();
                    }
                    repo_visible_via_api = true;
                }
                Err(GitHubError::NotFound) if gh.has_token() => {
                    info!(
                        repo = %key,
                        "Repository returned 404 NotFound from authenticated GitHub API; retiring"
                    );
                    let _ = self.retire_repo(owner, repo).await;
                    return;
                }
                Err(GitHubError::NotFound) => {
                    debug!(repo = %key, "Repository metadata not visible to the API token");
                }
                Err(e) => warn!(repo = %key, error = %e, "Repository metadata lookup failed"),
            }
        }
        let default_ref = default_branch.clone().unwrap_or_else(|| "main".to_string());
        let git_ref = sha_hint.clone().unwrap_or_else(|| default_ref.clone());

        let gitmodules = self
            .fetch_file(
                owner,
                repo,
                ".gitmodules",
                &git_ref,
                &default_ref,
                repo_visible_via_api,
            )
            .await;

        let submodules = match gitmodules {
            Some(Some(content)) => {
                let mut subs = Vec::new();
                for e in gitmodules::parse_gitmodules(&content) {
                    let (sub_owner, sub_repo) = gitmodules::resolve_submodule_repo(
                        &e.url, owner, repo,
                    )
                    .unwrap_or_else(|| {
                        let base = e.path.rsplit('/').next().unwrap_or(&e.path);
                        (owner.to_string(), base.to_string())
                    });
                    let pinned_sha = self
                        .gitlink_sha(owner, repo, &e.path, &git_ref, &default_ref)
                        .await;
                    subs.push(SubmoduleRef {
                        path: e.path,
                        owner: sub_owner,
                        repo: sub_repo,
                        pinned_sha,
                    });
                }
                Some(subs)
            }
            Some(None) => Some(Vec::new()),
            None => None,
        };

        let mut stations: Option<Option<Vec<Station>>> = None;
        let candidates = [
            ".muci/mu-ci.yml",
            ".muci/mu-ci.yaml",
            ".muci/ActionRunner.yml",
            ".muci/ActionRunner.yaml",
            ".actionrunner/ActionRunner.yml",
            ".actionrunner/ActionRunner.yaml",
        ];
        for path in candidates {
            match self
                .fetch_file(
                    owner,
                    repo,
                    path,
                    &git_ref,
                    &default_ref,
                    repo_visible_via_api,
                )
                .await
            {
                Some(Some(content)) => {
                    stations = Some(ActionRunnerWorkflow::from_yaml(&content).ok().map(|wf| {
                        wf.stages
                            .iter()
                            .map(|s| Station {
                                id: s.id.clone(),
                                name: s.name.clone(),
                                depends_on: s.depends_on.clone(),
                            })
                            .collect()
                    }));
                    break;
                }
                Some(None) => stations = Some(None),
                None => {}
            }
        }

        let repo_full = format!("{owner}/{repo}");
        let mut reconciled_pulls: Option<Vec<github::PullSummary>> = None;
        let mut reconciled_branches: Option<(BTreeMap<String, String>, bool)> = None;
        if repo_visible_via_api {
            if let Some(gh) = self.0.github.as_ref() {
                let cached_pr_targets: Vec<u32> = {
                    let reg = self.0.registry.read().await;
                    reg.repos
                        .get(&key)
                        .map(|e| {
                            e.branches
                                .values()
                                .filter(|b| {
                                    matches!(b.pr_state, PrState::Open | PrState::Draft)
                                        || (b.is_live() && b.pr_state == PrState::None)
                                })
                                .filter_map(|b| b.pr_number)
                                .collect()
                        })
                        .unwrap_or_default()
                };
                let (pulls_res, branches_res) = tokio::join!(
                    gh.list_pulls_recent(owner, repo),
                    gh.list_branches(owner, repo)
                );
                match pulls_res {
                    Ok(mut pulls) => {
                        let seen_numbers: HashSet<u32> = pulls.iter().map(|p| p.number).collect();
                        for pr_num in cached_pr_targets {
                            if !seen_numbers.contains(&pr_num) {
                                match gh.get_pull(owner, repo, pr_num).await {
                                    Ok(pull) => pulls.push(pull),
                                    Err(e) => debug!(
                                        repo = %key,
                                        pr = pr_num,
                                        error = %e,
                                        "GitHub get_pull fallback failed"
                                    ),
                                }
                            }
                        }
                        reconciled_pulls = Some(pulls);
                    }
                    Err(e) => debug!(
                        repo = %key,
                        error = %e,
                        "GitHub pulls reconciliation lookup failed"
                    ),
                }
                match branches_res {
                    Ok(branches) => reconciled_branches = Some(branches),
                    Err(e) => debug!(
                        repo = %key,
                        error = %e,
                        "GitHub branches reconciliation lookup failed"
                    ),
                }
            }
        }
        let branch_reconcile_ok = reconciled_pulls.is_some() && reconciled_branches.is_some();

        let (retired_now, discovered_event, compare_ctx) = {
            let mut reg = self.0.registry.write().await;
            if reg.retired_repos.contains_key(&key) {
                let removed = reg.repos.remove(&key).is_some();
                if removed {
                    reg.bump();
                }
                (Some(removed), None, None)
            } else {
                let is_new_repo = !reg.repos.contains_key(&key);
                let prev_public = reg
                    .repos
                    .get(&key)
                    .map(RepoEntry::is_public)
                    .unwrap_or(false);
                let entry = reg
                    .repos
                    .entry(key.clone())
                    .or_insert_with(|| RepoEntry::new(owner, repo));
                if visibility.is_some() {
                    entry.visibility = visibility;
                }
                if default_branch.is_some() {
                    entry.default_branch = default_branch;
                }
                let mut graph_changed = false;
                if let Some(subs) = submodules {
                    graph_changed = entry.submodules != subs;
                    entry.submodules = subs;
                    entry.submodules_ref = Some(git_ref.clone());
                }
                if let Some(st) = stations {
                    graph_changed |= entry.stations != st;
                    entry.stations = st;
                }
                let now = Utc::now();
                entry.metadata_refreshed_at = Some(now);

                let mut branch_changed = reconcile_entry_branches(
                    entry,
                    &repo_full,
                    reconciled_pulls.as_deref(),
                    reconciled_branches.as_ref(),
                    now,
                );
                let compare_candidates: Vec<String> = if repo_visible_via_api {
                    reconciled_branches
                        .as_ref()
                        .map(|(remote_heads, _)| {
                            entry
                                .branches
                                .values()
                                .filter(|b| {
                                    b.is_live()
                                        && b.ref_name.starts_with("feat/")
                                        && b.pr_state == PrState::None
                                        && remote_heads.contains_key(&b.ref_name)
                                })
                                .map(|b| b.ref_name.clone())
                                .take(MAX_COMPARE_AHEAD_CHECKS)
                                .collect()
                        })
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                let compare_ctx = if compare_candidates.is_empty() {
                    branch_changed |= prune_archived_branches(entry, now);
                    if branch_reconcile_ok {
                        entry.branches_reconciled_at = Some(now);
                    }
                    None
                } else {
                    Some((entry.default_branch().to_string(), compare_candidates))
                };

                let now_public = entry.is_public();
                let entry_owner = entry.owner.clone();
                let entry_repo = entry.repo.clone();
                let discovered = is_new_repo || prev_public != now_public;
                let discovered_event = if discovered {
                    let rev = reg.bump();
                    let data = json!({
                        "owner": entry_owner,
                        "repo": entry_repo,
                        "reason": "discovered",
                        "fabric_rev": rev,
                    });
                    let (ev_public, public_data) = if !is_new_repo && prev_public && !now_public {
                        (
                            true,
                            Some(json!({
                                "reason": "catalog_updated",
                                "fabric_rev": rev,
                            })),
                        )
                    } else {
                        (now_public, None)
                    };
                    Some((ev_public, data, public_data))
                } else {
                    if graph_changed || branch_changed {
                        reg.bump();
                    }
                    None
                };
                (None, discovered_event, compare_ctx)
            }
        };
        if let Some(removed) = retired_now {
            if removed {
                self.persist().await;
            }
            return;
        }
        if let Some((compare_base, candidates)) = compare_ctx {
            let mut integrated_refs = Vec::new();
            if let Some(gh) = self.0.github.as_ref() {
                for head_ref in candidates {
                    match gh
                        .compare_ahead_by(owner, repo, &compare_base, &head_ref)
                        .await
                    {
                        Ok(0) => integrated_refs.push(head_ref),
                        Ok(_) => {}
                        Err(e) => debug!(
                            repo = %key,
                            branch = %head_ref,
                            error = %e,
                            "GitHub compare_ahead_by check failed"
                        ),
                    }
                }
            }
            let now = Utc::now();
            let mut reg = self.0.registry.write().await;
            if let Some(entry) = reg.repos.get_mut(&key) {
                let mut changed = false;
                for ref_name in integrated_refs {
                    if let Some(b) = entry.branches.get_mut(&ref_name) {
                        if b.is_live() && b.pr_state == PrState::None {
                            b.pr_state = PrState::Merged;
                            changed = true;
                        }
                    }
                }
                changed |= prune_archived_branches(entry, now);
                if branch_reconcile_ok {
                    entry.branches_reconciled_at = Some(now);
                }
                if changed {
                    reg.bump();
                }
            }
        }
        if let Some((public, data, public_data)) = discovered_event {
            self.emit_with_public_data(ConsoleEventKind::ReposChanged, public, data, public_data);
        }
        info!(repo = %key, git_ref = %git_ref, "Console repository metadata refreshed");
        self.persist().await;
    }

    /// `Some(Some(content))` = found, `Some(None)` = definitively absent,
    /// `None` = could not determine.
    async fn fetch_file(
        &self,
        owner: &str,
        repo: &str,
        path: &str,
        git_ref: &str,
        default_ref: &str,
        repo_visible: bool,
    ) -> Option<Option<String>> {
        if let Some(gh) = self.0.github.as_ref() {
            match gh.get_file(owner, repo, path, git_ref).await {
                Ok(c) => return Some(Some(c)),
                Err(GitHubError::NotFound) if repo_visible => return Some(None),
                Err(_) => {}
            }
        }
        let ws = self.local_clone(owner, repo)?;
        for rev in local_revs(git_ref, default_ref) {
            let out = tokio::process::Command::new("git")
                .arg("-C")
                .arg(&ws)
                .arg("show")
                .arg(format!("{rev}:{path}"))
                .output()
                .await
                .ok()?;
            if out.status.success() {
                return Some(String::from_utf8(out.stdout).ok());
            }
        }
        None
    }

    async fn gitlink_sha(
        &self,
        owner: &str,
        repo: &str,
        path: &str,
        git_ref: &str,
        default_ref: &str,
    ) -> Option<String> {
        if let Some(gh) = self.0.github.as_ref() {
            if let Ok(sha) = gh.get_gitlink_sha(owner, repo, path, git_ref).await {
                return Some(sha);
            }
        }
        let ws = self.local_clone(owner, repo)?;
        for rev in local_revs(git_ref, default_ref) {
            let out = tokio::process::Command::new("git")
                .arg("-C")
                .arg(&ws)
                .arg("ls-tree")
                .arg(&rev)
                .arg("--")
                .arg(path)
                .output()
                .await
                .ok()?;
            if out.status.success() {
                if let Some(sha) =
                    gitmodules::parse_ls_tree_gitlink(&String::from_utf8_lossy(&out.stdout))
                {
                    return Some(sha);
                }
            }
        }
        None
    }

    fn local_clone(&self, owner: &str, repo: &str) -> Option<PathBuf> {
        let ws = self.0.cfg.workspace_dir.as_deref()?;
        let p = ws.join("repos").join(owner).join(repo);
        p.join(".git")
            .exists()
            .then_some(p.clone())
            .or_else(|| p.join("HEAD").exists().then_some(p))
    }

    // ------------------------------------------------------------------
    // Job stage / node membership reconciliation
    // ------------------------------------------------------------------

    /// Diffs stage states and cluster membership against the previous pass and emits
    /// `job_stage_changed` / `node_membership_changed`. The first pass only records a
    /// baseline.
    pub async fn reconcile(&self, job_store: &JobStore, cluster: &ClusterRegistry) {
        let jobs = job_store.list_jobs().await;
        let nodes = cluster.list_nodes_view().await;
        let mut rs = self.0.reconcile.lock().await;

        let mut stage_now: HashMap<(String, String), (StageState, Option<String>)> = HashMap::new();
        let mut stage_events: Vec<(String, Value)> = Vec::new();
        for rec in &jobs {
            for st in &rec.stages {
                let state = stage_state(&st.status);
                let node = stage_node(st);
                let key = (rec.job.id.clone(), st.id.clone());
                let prev = rs.stages.get(&key).cloned();
                let prev_state = prev.as_ref().map(|p| p.0).unwrap_or(StageState::Pending);
                let prev_node = prev.and_then(|p| p.1);
                if rs.initialized && (prev_state != state || prev_node != node) {
                    stage_events.push((
                        rec.job.repo_name.clone(),
                        json!({
                            "owner": rec.job.repo_name.split_once('/').map(|(o, _)| o).unwrap_or(""),
                            "repo": rec.job.repo_name.split_once('/').map(|(_, r)| r).unwrap_or(""),
                            "job_id": rec.job.id,
                            "ref": normalize_ref(&rec.job.ref_name),
                            "stage": st.id,
                            "state": state,
                            "previous_state": prev_state,
                            "node_id": node,
                        }),
                    ));
                }
                stage_now.insert(key, (state, node));
            }
        }
        rs.stages = stage_now;

        let mut node_events: Vec<Value> = Vec::new();
        let now_nodes: HashMap<String, bool> = nodes
            .iter()
            .map(|n| (n.node_id.clone(), n.is_online))
            .collect();
        if rs.initialized {
            let online: Vec<&String> = {
                let mut v: Vec<&String> = now_nodes
                    .iter()
                    .filter(|(_, on)| **on)
                    .map(|(id, _)| id)
                    .collect();
                v.sort();
                v
            };
            let mut ids: Vec<&String> = now_nodes.keys().chain(rs.nodes.keys()).collect();
            ids.sort();
            ids.dedup();
            for id in ids {
                let change = match (rs.nodes.get(id), now_nodes.get(id)) {
                    (None, Some(_)) => "joined",
                    (Some(_), None) => "left",
                    (Some(false), Some(true)) => "online",
                    (Some(true), Some(false)) => "offline",
                    _ => continue,
                };
                node_events.push(json!({
                    "node_id": id,
                    "change": change,
                    "online_nodes": online,
                }));
            }
        }
        rs.nodes = now_nodes;
        rs.initialized = true;
        drop(rs);

        if stage_events.is_empty() && node_events.is_empty() {
            return;
        }
        let mut out: Vec<(ConsoleEventKind, bool, Value)> = Vec::new();
        {
            let mut reg = self.0.registry.write().await;
            for (repo_name, mut data) in stage_events {
                let key = repo_name.to_ascii_lowercase();
                if reg.retired_repos.contains_key(&key) {
                    continue;
                }
                let public = reg
                    .repos
                    .get(&key)
                    .map(RepoEntry::is_public)
                    .unwrap_or(false);
                data["fabric_rev"] = json!(reg.bump());
                out.push((ConsoleEventKind::JobStageChanged, public, data));
            }
            for mut data in node_events {
                data["fabric_rev"] = json!(reg.bump());
                out.push((ConsoleEventKind::NodeMembershipChanged, true, data));
            }
        }
        for (kind, public, data) in out {
            self.emit(kind, public, data);
        }
    }

    /// Schedules a refresh for every repository known from job history whose cached
    /// metadata is missing or stale.
    pub async fn warm_up(&self, job_store: &JobStore) {
        self.attach_storage(Arc::clone(job_store.storage()));
        let (entries, retired) = self.registry_state().await;
        let ttl = self.metadata_ttl();
        for (owner, repo) in api::known_repo_names(job_store, &entries, &retired)
            .await
            .into_values()
        {
            let stale = entries
                .get(&repo_key(&owner, &repo))
                .map(|e| e.is_stale(ttl))
                .unwrap_or(true);
            if stale {
                self.schedule_refresh(&owner, &repo, None);
            }
        }
    }

    /// Re-hydrates the console repository registry, branch sidings, and `fabric_rev`
    /// from [`crate::storage_backend::ControllerStorage`] (`#76`, `#82`).
    ///
    /// Called periodically while in `standby` mode (`bump_rev = false`) and immediately
    /// upon promotion to `leader` (`bump_rev = true`).
    pub async fn sync_from_storage(&self, job_store: &JobStore, bump_rev: bool) {
        self.attach_storage(Arc::clone(job_store.storage()));
        let remote_reg = job_store
            .storage()
            .load_console_registry()
            .and_then(|s| serde_json::from_str::<Registry>(&s).ok());
        let jobs = job_store.list_jobs().await;
        let branch_snaps = job_store.storage().load_branch_snapshots(None, None);

        {
            let mut reg = self.0.registry.write().await;
            if let Some(rem) = remote_reg {
                if rem.fabric_rev > reg.fabric_rev {
                    reg.fabric_rev = rem.fabric_rev;
                }
                for (k, retired_at) in rem.retired_repos {
                    let trimmed = k.trim();
                    if is_safe_repo_name(trimmed) {
                        let norm = trimmed.to_ascii_lowercase();
                        reg.retired_repos
                            .entry(norm)
                            .and_modify(|cur| {
                                if retired_at > *cur {
                                    *cur = retired_at;
                                }
                            })
                            .or_insert(retired_at);
                    }
                }
                for (k, rem_entry) in rem.repos {
                    let norm = k.to_ascii_lowercase();
                    if reg.retired_repos.contains_key(&norm) {
                        continue;
                    }
                    match reg.repos.get_mut(&norm) {
                        Some(existing) => {
                            if existing.visibility.is_none() && rem_entry.visibility.is_some() {
                                existing.visibility = rem_entry.visibility;
                            }
                            if existing.default_branch.is_none()
                                && rem_entry.default_branch.is_some()
                            {
                                existing.default_branch = rem_entry.default_branch.clone();
                            }
                            if existing.submodules.is_empty() && !rem_entry.submodules.is_empty() {
                                existing.submodules = rem_entry.submodules;
                                existing.submodules_ref = rem_entry.submodules_ref;
                            }
                            if existing.stations.is_none() && rem_entry.stations.is_some() {
                                existing.stations = rem_entry.stations;
                            }
                            if rem_entry.branches_reconciled_at > existing.branches_reconciled_at {
                                existing.branches_reconciled_at = rem_entry.branches_reconciled_at;
                            }
                            for (b_key, b_val) in rem_entry.branches {
                                existing.branches.insert(b_key, b_val);
                            }
                            for (d_key, d_val) in rem_entry.deleted_branches {
                                existing.deleted_branches.insert(d_key, d_val);
                            }
                        }
                        None => {
                            reg.repos.insert(norm, rem_entry);
                        }
                    }
                }
            }
            let reg_mut = &mut *reg;
            reg_mut
                .repos
                .retain(|k, _| !reg_mut.retired_repos.contains_key(&k.to_ascii_lowercase()));

            // Also synthesize RepoEntry and missing feat/** BranchEntry sidings from
            // branch_snapshots & jobs without resurrecting deleted/archived entries or
            // resetting retention timestamps.
            struct StorageBranchInfo {
                repo_full: String,
                records: BTreeMap<String, JobRecord>,
                fallback_ts: Option<DateTime<Utc>>,
            }
            let mut discovered_refs: BTreeMap<(String, String), StorageBranchInfo> =
                BTreeMap::new();
            for snap in &branch_snaps {
                if !is_safe_repo_name(&snap.repo_name) {
                    continue;
                }
                let Some((owner, repo)) = snap.repo_name.split_once('/') else {
                    continue;
                };
                let key = (
                    repo_key(owner, repo),
                    normalize_ref(&snap.ref_name).to_string(),
                );
                let info = discovered_refs
                    .entry(key)
                    .or_insert_with(|| StorageBranchInfo {
                        repo_full: snap.repo_name.clone(),
                        records: BTreeMap::new(),
                        fallback_ts: None,
                    });
                for raw in [
                    snap.latest_completed_json.as_deref(),
                    snap.latest_active_json.as_deref(),
                ]
                .into_iter()
                .flatten()
                {
                    if let Ok(rec) = serde_json::from_str::<JobRecord>(raw) {
                        info.records.insert(rec.job.id.clone(), rec);
                    }
                }
                for us in [
                    snap.latest_active_queued_us,
                    snap.latest_completed_queued_us,
                ]
                .into_iter()
                .flatten()
                {
                    if let Some(ts) = DateTime::from_timestamp_micros(us) {
                        info.fallback_ts = Some(info.fallback_ts.map_or(ts, |cur| cur.max(ts)));
                    }
                }
            }
            for rec in &jobs {
                if !is_safe_repo_name(&rec.job.repo_name) {
                    continue;
                }
                let Some((owner, repo)) = rec.job.repo_name.split_once('/') else {
                    continue;
                };
                let key = (
                    repo_key(owner, repo),
                    normalize_ref(&rec.job.ref_name).to_string(),
                );
                let info = discovered_refs
                    .entry(key)
                    .or_insert_with(|| StorageBranchInfo {
                        repo_full: rec.job.repo_name.clone(),
                        records: BTreeMap::new(),
                        fallback_ts: None,
                    });
                info.records.insert(rec.job.id.clone(), rec.clone());
            }

            let now = Utc::now();
            for ((r_key, ref_norm), info) in discovered_refs {
                if reg.retired_repos.contains_key(&r_key) {
                    continue;
                }
                let Some((owner, repo)) = info.repo_full.split_once('/') else {
                    continue;
                };
                let entry = reg
                    .repos
                    .entry(r_key)
                    .or_insert_with(|| RepoEntry::new(owner, repo));
                let default_branch = entry.default_branch().to_string();
                if ref_norm == default_branch
                    || !ref_norm.starts_with("feat/")
                    || entry.deleted_branches.contains_key(&ref_norm)
                {
                    continue;
                }
                let has_active_job = info
                    .records
                    .values()
                    .any(|r| matches!(r.status, JobStatus::Queued | JobStatus::Running { .. }));
                let latest_job = info.records.values().max_by_key(|r| r.job.queued_at);
                let sha_opt = latest_job
                    .map(|r| r.job.commit_sha.clone())
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        info.records
                            .values()
                            .filter(|r| !r.job.commit_sha.is_empty())
                            .max_by_key(|r| r.job.queued_at)
                            .map(|r| r.job.commit_sha.clone())
                    });
                let pr_number = latest_job
                    .and_then(|r| r.job.pr_number)
                    .or_else(|| {
                        info.records
                            .values()
                            .filter_map(|r| r.job.pr_number.map(|n| (r.job.queued_at, n)))
                            .max_by_key(|x| x.0)
                            .map(|x| x.1)
                    })
                    .and_then(|n| u32::try_from(n).ok());
                let job_ts = latest_job.map(|r| r.job.queued_at).or(info.fallback_ts);

                match entry.branches.entry(ref_norm) {
                    std::collections::btree_map::Entry::Occupied(mut occ) => {
                        let b = occ.get_mut();
                        if b.head_sha.is_none() && sha_opt.is_some() {
                            b.head_sha = sha_opt;
                        }
                    }
                    std::collections::btree_map::Entry::Vacant(vac) => {
                        let Some(ts) = job_ts else {
                            continue;
                        };
                        if !has_active_job && now - ts >= chrono::Duration::days(14) {
                            continue;
                        }
                        let fork_stage = main_line_station(&jobs, &info.repo_full, &default_branch);
                        let ref_name = vac.key().clone();
                        vac.insert(BranchEntry {
                            ref_name,
                            base_ref: default_branch,
                            fork_stage,
                            pr_state: PrState::None,
                            pr_number,
                            head_sha: sha_opt,
                            deleted_at: None,
                            push_count: 1,
                            created_at: ts,
                            updated_at: ts,
                        });
                    }
                }
            }

            if bump_rev {
                reg.bump();
            }
        }

        self.warm_up(job_store).await;
    }
}

/// Spawns the background reconciler that turns job / cluster changes into console
/// SSE events (woken by job-store notifications, with a 1 s fallback tick).
pub fn spawn_reconciler(
    console: ConsoleState,
    job_store: JobStore,
    cluster: ClusterRegistry,
) -> tokio::task::JoinHandle<()> {
    console.attach_storage(Arc::clone(job_store.storage()));
    tokio::spawn(async move {
        console.sync_from_storage(&job_store, false).await;
        loop {
            console.reconcile(&job_store, &cluster).await;
            tokio::select! {
                _ = job_store.wait_for_event() => {}
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
            }
        }
    })
}

// ============================================================================
// Helpers
// ============================================================================

fn pull_branch_key(pull: &github::PullSummary, repo_full: &str) -> String {
    let head_repo = pull
        .head
        .repo
        .as_ref()
        .and_then(|r| r.full_name.as_deref())
        .unwrap_or(repo_full);
    if !head_repo.eq_ignore_ascii_case(repo_full) {
        let head_owner = head_repo
            .split_once('/')
            .map(|(o, _)| o)
            .unwrap_or(head_repo);
        format!("{head_owner}:{}", pull.head.ref_name)
    } else {
        pull.head.ref_name.clone()
    }
}

fn pull_pr_state(pull: &github::PullSummary) -> PrState {
    if pull.merged_at.is_some() || pull.merged == Some(true) {
        PrState::Merged
    } else if pull.state.eq_ignore_ascii_case("closed") {
        PrState::Closed
    } else if pull.draft {
        PrState::Draft
    } else {
        PrState::Open
    }
}

fn pull_priority(pull: &github::PullSummary) -> (u8, Option<DateTime<Utc>>, u32) {
    let active_tier = u8::from(matches!(
        pull_pr_state(pull),
        PrState::Open | PrState::Draft
    ));
    let ts = pull.updated_at.or(pull.merged_at).or(pull.closed_at);
    (active_tier, ts, pull.number)
}

fn reconcile_entry_branches(
    entry: &mut RepoEntry,
    repo_full: &str,
    pulls: Option<&[github::PullSummary]>,
    branches: Option<&(BTreeMap<String, String>, bool)>,
    now: DateTime<Utc>,
) -> bool {
    let mut changed = false;

    if let Some(pull_list) = pulls {
        let mut by_key: HashMap<String, &github::PullSummary> = HashMap::new();
        let mut by_number: HashMap<u32, &github::PullSummary> = HashMap::new();
        for pull in pull_list {
            by_number.insert(pull.number, pull);
            let key = pull_branch_key(pull, repo_full);
            by_key
                .entry(key)
                .and_modify(|cur| {
                    if pull_priority(pull) > pull_priority(cur) {
                        *cur = pull;
                    }
                })
                .or_insert(pull);
        }

        for b in entry.branches.values_mut() {
            let key_match = by_key.get(&b.ref_name).copied();
            let num_match = b.pr_number.and_then(|n| by_number.get(&n).copied());
            let chosen = match (key_match, num_match) {
                (Some(k), Some(n)) => {
                    if pull_priority(k) >= pull_priority(n) {
                        Some(k)
                    } else {
                        Some(n)
                    }
                }
                (Some(k), None) => Some(k),
                (None, Some(n)) => Some(n),
                (None, None) => None,
            };
            let Some(pull) = chosen else {
                continue;
            };
            let new_state = pull_pr_state(pull);
            let prev_state = b.pr_state;
            if b.pr_number != Some(pull.number)
                || prev_state != new_state
                || b.base_ref != pull.base.ref_name
            {
                b.pr_number = Some(pull.number);
                b.base_ref = pull.base.ref_name.clone();
                b.pr_state = new_state;
                if matches!(new_state, PrState::Merged | PrState::Closed)
                    && !matches!(prev_state, PrState::Merged | PrState::Closed)
                {
                    b.updated_at = pull
                        .merged_at
                        .or(pull.closed_at)
                        .or(pull.updated_at)
                        .unwrap_or(now);
                }
                changed = true;
            }
            if b.head_sha.is_none() && !pull.head.sha.is_empty() {
                b.head_sha = Some(pull.head.sha.clone());
            }
        }
    }

    if let Some((remote_heads, is_complete)) = branches {
        if *is_complete {
            entry
                .deleted_branches
                .retain(|_, at| now - *at < chrono::Duration::days(1));
        }
        for b in entry.branches.values_mut() {
            if *is_complete
                && !b.ref_name.contains(':')
                && b.deleted_at.is_none()
                && !remote_heads.contains_key(&b.ref_name)
            {
                b.deleted_at = Some(b.updated_at);
                entry.deleted_branches.insert(b.ref_name.clone(), now);
                changed = true;
            } else if b.head_sha.is_none() {
                if let Some(sha) = remote_heads.get(&b.ref_name) {
                    b.head_sha = Some(sha.clone());
                }
            }
        }
    }

    changed
}

fn prune_archived_branches(entry: &mut RepoEntry, now: DateTime<Utc>) -> bool {
    let before = entry.branches.len();
    entry.branches.retain(|_, b| {
        let is_archived = b.deleted_at.is_some()
            || (matches!(b.pr_state, PrState::Merged | PrState::Closed)
                && now - b.updated_at >= chrono::Duration::days(14));
        b.is_listed_at(now) || !is_archived
    });
    entry.branches.len() != before
}

fn local_revs(git_ref: &str, default_ref: &str) -> Vec<String> {
    let mut revs = vec![git_ref.to_string()];
    let origin = format!("origin/{default_ref}");
    if !revs.contains(&origin) {
        revs.push(origin);
    }
    revs
}

fn push_touches_topology(payload: &Value, submodules: &[SubmoduleRef]) -> bool {
    let Some(commits) = payload.get("commits").and_then(Value::as_array) else {
        return true;
    };
    if commits.len() >= PUSH_COMMIT_LIST_CAP {
        return true;
    }
    let touches = |p: &str| {
        p == ".gitmodules"
            || p.starts_with(".actionrunner/")
            || p.starts_with(".muci/")
            || submodules.iter().any(|s| s.path == p)
    };
    commits.iter().any(|c| {
        ["added", "modified", "removed"].iter().any(|k| {
            c.get(*k)
                .and_then(Value::as_array)
                .map(|files| files.iter().filter_map(Value::as_str).any(touches))
                .unwrap_or(false)
        })
    })
}

fn branch_created(
    entry: &mut RepoEntry,
    ref_name: &str,
    base_ref: &str,
    head_sha: Option<String>,
    fork_stage: Option<String>,
    pr: Option<(u32, PrState)>,
) -> Option<(ConsoleEventKind, Value)> {
    if ref_name == entry.default_branch() {
        return None;
    }
    let now = Utc::now();
    entry.deleted_branches.remove(ref_name);
    if let Some(existing) = entry.branches.get_mut(ref_name) {
        existing.deleted_at?;
        // Revive an archived branch name when re-created upstream.
        existing.base_ref = base_ref.to_string();
        if fork_stage.is_some() {
            existing.fork_stage = fork_stage;
        }
        if head_sha.is_some() {
            existing.head_sha = head_sha;
        }
        if let Some((num, st)) = pr {
            existing.pr_number = Some(num);
            existing.pr_state = st;
        } else {
            existing.pr_number = None;
            existing.pr_state = PrState::None;
        }
        existing.deleted_at = None;
        existing.push_count = existing.push_count.saturating_add(1).max(1);
        existing.updated_at = now;
        let ev = existing.emits_events().then(|| {
            (
                ConsoleEventKind::BranchCreated,
                json!({
                    "owner": entry.owner,
                    "repo": entry.repo,
                    "ref": existing.ref_name,
                    "base_ref": existing.base_ref,
                    "fork_stage": existing.fork_stage,
                    "head_sha": existing.head_sha,
                }),
            )
        });
        return ev;
    }
    let b = BranchEntry {
        ref_name: ref_name.to_string(),
        base_ref: base_ref.to_string(),
        fork_stage,
        pr_state: pr.map(|p| p.1).unwrap_or_default(),
        pr_number: pr.map(|p| p.0),
        head_sha,
        deleted_at: None,
        push_count: 1,
        created_at: now,
        updated_at: now,
    };
    let ev = b.emits_events().then(|| {
        (
            ConsoleEventKind::BranchCreated,
            json!({
                "owner": entry.owner,
                "repo": entry.repo,
                "ref": b.ref_name,
                "base_ref": b.base_ref,
                "fork_stage": b.fork_stage,
                "head_sha": b.head_sha,
            }),
        )
    });
    entry.branches.insert(ref_name.to_string(), b);
    ev
}

fn branch_deleted(entry: &mut RepoEntry, ref_name: &str) -> Option<(ConsoleEventKind, Value)> {
    let now = Utc::now();
    entry
        .deleted_branches
        .retain(|_, at| now - *at < chrono::Duration::days(1));
    entry.deleted_branches.insert(ref_name.to_string(), now);
    // Prune archived branches older than 14 days so history stays bounded.
    entry.branches.retain(|_, b| {
        b.deleted_at
            .is_none_or(|at| now - at < chrono::Duration::days(14))
    });
    let b = entry.branches.get_mut(ref_name)?;
    if b.emits_events() {
        b.deleted_at = Some(now);
        b.updated_at = now;
        Some((
            ConsoleEventKind::BranchDeleted,
            json!({
                "owner": entry.owner,
                "repo": entry.repo,
                "ref": b.ref_name,
                "merged": b.pr_state == PrState::Merged,
            }),
        ))
    } else {
        entry.branches.remove(ref_name);
        None
    }
}

fn observe_pull_request(
    entry: &mut RepoEntry,
    payload: &Value,
    full: &str,
    default_branch: &str,
    fork_stage: Option<String>,
) -> Vec<(ConsoleEventKind, Value)> {
    let mut out = Vec::new();
    let Some(pr) = payload.get("pull_request") else {
        return out;
    };
    let action = payload.get("action").and_then(Value::as_str).unwrap_or("");
    let number = payload
        .get("number")
        .or_else(|| pr.get("number"))
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok());
    let Some(number) = number else {
        return out;
    };
    let Some(head_ref) = pr.pointer("/head/ref").and_then(Value::as_str) else {
        return out;
    };
    let head_repo = pr
        .pointer("/head/repo/full_name")
        .and_then(Value::as_str)
        .unwrap_or(full);
    let is_fork = !head_repo.eq_ignore_ascii_case(full);
    let key = if is_fork {
        let head_owner = head_repo
            .split_once('/')
            .map(|(o, _)| o)
            .unwrap_or(head_repo);
        format!("{head_owner}:{head_ref}")
    } else {
        head_ref.to_string()
    };
    let base_ref = pr
        .pointer("/base/ref")
        .and_then(Value::as_str)
        .unwrap_or(default_branch)
        .to_string();
    let head_sha = pr
        .pointer("/head/sha")
        .and_then(Value::as_str)
        .map(str::to_string);
    let draft = pr.get("draft").and_then(Value::as_bool).unwrap_or(false);
    let merged = pr.get("merged").and_then(Value::as_bool).unwrap_or(false);
    let new_state = match action {
        "closed" if merged => PrState::Merged,
        "closed" => PrState::Closed,
        _ if draft => PrState::Draft,
        _ => PrState::Open,
    };

    let missing_or_archived = entry
        .branches
        .get(&key)
        .is_none_or(|b| b.deleted_at.is_some());
    if missing_or_archived {
        if matches!(new_state, PrState::Merged | PrState::Closed)
            && !entry.branches.contains_key(&key)
        {
            return out;
        }
        if !matches!(new_state, PrState::Merged | PrState::Closed) {
            out.extend(branch_created(
                entry,
                &key,
                &base_ref,
                head_sha.clone(),
                fork_stage,
                Some((number, PrState::None)),
            ));
        }
    }
    let Some(b) = entry.branches.get_mut(&key) else {
        return out;
    };
    let previous = b.pr_state;
    b.pr_number = Some(number);
    b.base_ref = base_ref.clone();
    if head_sha.is_some() {
        b.head_sha = head_sha;
    }
    b.updated_at = Utc::now();
    if previous != new_state {
        b.pr_state = new_state;
        out.push((
            ConsoleEventKind::PrStateChanged,
            json!({
                "owner": entry.owner,
                "repo": entry.repo,
                "ref": key,
                "pr_number": number,
                "pr_state": new_state,
                "previous_state": previous,
                "base_ref": base_ref,
            }),
        ));
    }
    // Fork branches never receive `delete` webhooks: mark them archived once closed.
    if is_fork && matches!(new_state, PrState::Merged | PrState::Closed) {
        b.deleted_at = Some(Utc::now());
    }
    out
}

/// Station the main line's latest train is at (used as a new siding's `fork_stage`).
fn main_line_station(jobs: &[JobRecord], repo_full: &str, default_branch: &str) -> Option<String> {
    jobs.iter()
        .filter(|r| {
            r.job.repo_name.eq_ignore_ascii_case(repo_full)
                && normalize_ref(&r.job.ref_name) == default_branch
                && !matches!(r.status, JobStatus::Skipped { .. })
        })
        .max_by_key(|r| r.job.queued_at)
        .and_then(current_stage)
        .map(|s| s.id.clone())
}

#[must_use]
pub fn stage_state(s: &StageStatus) -> StageState {
    match s {
        StageStatus::Pending => StageState::Pending,
        StageStatus::Assigned { .. } | StageStatus::Running { .. } => StageState::Running,
        StageStatus::Completed { exit_code: 0, .. } => StageState::Passed,
        StageStatus::Completed { .. } | StageStatus::Failed { .. } => StageState::Failed,
        StageStatus::Skipped { .. } => StageState::Skipped,
    }
}

fn stage_node(s: &StageRecord) -> Option<String> {
    match &s.status {
        StageStatus::Assigned { node_id, .. } | StageStatus::Running { node_id, .. } => {
            Some(node_id.clone())
        }
        _ => s.assigned_node.clone(),
    }
}

/// The train's current station: the first running stage, else the first failed one,
/// else the first pending one, else the last stage.
#[must_use]
pub fn current_stage(rec: &JobRecord) -> Option<&StageRecord> {
    let by = |want: StageState| rec.stages.iter().find(|s| stage_state(&s.status) == want);
    by(StageState::Running)
        .or_else(|| by(StageState::Failed))
        .or_else(|| by(StageState::Pending))
        .or_else(|| rec.stages.last())
}

#[must_use]
pub fn job_state(status: &JobStatus) -> JobState {
    match status {
        JobStatus::Queued => JobState::Queued,
        JobStatus::Running { .. } => JobState::Running,
        JobStatus::Completed { exit_code: 0, .. } => JobState::Passed,
        JobStatus::Completed { .. } | JobStatus::Failed { .. } => JobState::Failed,
        JobStatus::Skipped { .. } => JobState::Skipped,
    }
}

/// Parses the first `<number> <unit>` duration in a benchmark summary into nanoseconds
/// (e.g. `"3 benches (14.2 µs/iter)"` -> `14200.0`).
#[must_use]
pub fn parse_bench_ns(summary: &str) -> Option<f64> {
    let chars: Vec<char> = summary.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i].is_ascii_digit() {
            let start = i;
            while i < chars.len() && (chars[i].is_ascii_digit() || chars[i] == '.') {
                i += 1;
            }
            let num: String = chars[start..i].iter().collect();
            let mut j = i;
            while j < chars.len() && chars[j] == ' ' {
                j += 1;
            }
            let rest: String = chars[j..chars.len().min(j + 3)].iter().collect();
            let factor = if rest.starts_with("ns") {
                Some(1.0)
            } else if rest.starts_with("µs") || rest.starts_with("us") {
                Some(1e3)
            } else if rest.starts_with("ms") {
                Some(1e6)
            } else if rest.starts_with('s')
                && !rest.starts_with("se")
                && rest
                    .chars()
                    .nth(1)
                    .map(|c| !c.is_alphabetic())
                    .unwrap_or(true)
            {
                Some(1e9)
            } else {
                None
            };
            if let (Some(f), Ok(v)) = (factor, num.parse::<f64>()) {
                return Some(v * f);
            }
        } else {
            i += 1;
        }
    }
    None
}

/// Location of the console registry cache inside a controller workspace.
#[must_use]
pub fn default_cache_file(workspace: &Path) -> PathBuf {
    workspace.join("logs").join("console_registry.json")
}

/// Mask private LAN and documentation IPv4 addresses (`10.x.y.z`, `172.16-31.x.y`,
/// RFC 1918 /16 private ranges, and RFC 5737 `192.0.2.x`) by replacing octet 3 with `###`.
fn mask_private_ipv4_octets(s: &mut String) {
    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut i = 0;
    let mut replacements = Vec::new();

    while i < len {
        if !bytes[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        if i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'/') {
            while i < len && bytes[i].is_ascii_alphanumeric() {
                i += 1;
            }
            continue;
        }

        let start = i;
        let mut octets = [0u32; 4];
        let mut oct_lens = [0usize; 4];
        let mut valid = true;

        for (oct_idx, oct_slot) in octets.iter_mut().enumerate() {
            let mut val = 0u32;
            let mut count = 0;
            while i < len && bytes[i].is_ascii_digit() && count < 3 {
                val = val * 10 + u32::from(bytes[i] - b'0');
                count += 1;
                i += 1;
            }
            if count == 0 || val > 255 {
                valid = false;
                break;
            }
            *oct_slot = val;
            oct_lens[oct_idx] = count;

            if oct_idx < 3 {
                if i < len && bytes[i] == b'.' {
                    i += 1;
                } else {
                    valid = false;
                    break;
                }
            }
        }

        if valid && (i == len || !bytes[i].is_ascii_alphanumeric()) {
            let o1 = octets[0];
            let o2 = octets[1];
            let is_match = (o1 == 10)
                || (o1 == 172 && (16..=31).contains(&o2))
                || (o1 == 192 && o2 == 168)
                || (o1 == 192 && o2 == 0);

            if is_match {
                let o3_start = start + oct_lens[0] + 1 + oct_lens[1] + 1;
                let o3_end = o3_start + oct_lens[2];
                replacements.push((o3_start, o3_end));
            }
        }
    }

    for (start, end) in replacements.into_iter().rev() {
        s.replace_range(start..end, "###");
    }
}

/// Sanitize a job log string (`log_init` or `log_chunk`) for viewers without
/// `ci:unredacted.read` (`#131`, `#280`):
/// - Applies optional hostname aliasing from `MU_REDACT_HOSTNAMES` (`from=to,from2=to2`);
/// - Strips internal domain suffixes (`.internal.local`, `.local`, `.internal`, `.lan`);
/// - Masks octet 3 of RFC 1918 and RFC 5737 IPv4 addresses (`192.0.###.42`);
/// - Scrubs `Bearer <token>`, `ghp_...`, `github_pat_...`, and `glpat-...` secrets;
/// - Truncates deep absolute filesystem paths (`/a/b/c/seg1/seg2` -> `.../seg1/seg2`).
#[must_use]
pub fn sanitize_log_text(raw: &str) -> String {
    sanitize_log_text_with_options(raw, true)
}

/// Scrubs credential tokens (`Bearer <token>`, `ghp_...`, `github_pat_...`, `glpat-...`)
/// unconditionally while preserving non-secret filesystem paths, hostnames, and IPv4 addresses
/// for viewers holding `ci:unredacted.read` / `system:unredacted.read` (`#280`).
#[must_use]
pub fn scrub_log_secrets(raw: &str) -> String {
    sanitize_log_text_with_options(raw, false)
}

fn sanitize_log_text_with_options(raw: &str, redact_topology: bool) -> String {
    let mut s = String::from(raw);

    if redact_topology {
        if let Ok(mappings) = std::env::var("MU_REDACT_HOSTNAMES") {
            for mapping in mappings.split(',') {
                if let Some((from, to)) = mapping.split_once('=') {
                    let f = from.trim();
                    let t = to.trim();
                    if !f.is_empty() {
                        s = s.replace(f, t);
                    }
                } else if let Some((from, to)) = mapping.split_once(':') {
                    let f = from.trim();
                    let t = to.trim();
                    if !f.is_empty() {
                        s = s.replace(f, t);
                    }
                }
            }
        }

        s = s
            .replace(".internal.local", "")
            .replace(".local", "")
            .replace(".internal", "")
            .replace(".lan", "");

        mask_private_ipv4_octets(&mut s);
    }

    let mut out = String::with_capacity(s.len());
    for line in s.split_inclusive('\n') {
        let (body, nl) = match line.strip_suffix('\n') {
            Some(b) => (b, "\n"),
            None => (line, ""),
        };
        let mut prev_bearer = false;
        for token in body.split_inclusive(' ') {
            let trimmed = token.trim_end_matches(' ');
            let trail = &token[trimmed.len()..];
            if prev_bearer && !trimmed.is_empty() {
                out.push_str("[REDACTED]");
                out.push_str(trail);
                prev_bearer = false;
                continue;
            }
            if trimmed.eq_ignore_ascii_case("Bearer") {
                prev_bearer = true;
                out.push_str(token);
                continue;
            }
            if trimmed.starts_with("ghp_")
                || trimmed.starts_with("github_pat_")
                || trimmed.starts_with("glpat-")
            {
                out.push_str("[REDACTED]");
                out.push_str(trail);
                continue;
            }
            let (lead_punct, core_tok) = match trimmed.chars().next() {
                Some(c @ ('(' | '[' | '"' | '\'')) => {
                    (&trimmed[..c.len_utf8()], &trimmed[c.len_utf8()..])
                }
                _ => ("", trimmed),
            };
            let (core_path, tail_punct) = match core_tok.chars().last() {
                Some(c @ (')' | ']' | '"' | '\'' | ',' | ';')) => {
                    let idx = core_tok.len() - c.len_utf8();
                    (&core_tok[..idx], &core_tok[idx..])
                }
                _ => (core_tok, ""),
            };
            if redact_topology && core_path.starts_with('/') && core_path.matches('/').count() >= 3
            {
                let parts: Vec<&str> = core_path.split('/').filter(|p| !p.is_empty()).collect();
                if parts.len() >= 3 {
                    out.push_str(&format!(
                        "{lead_punct}.../{}/{}{tail_punct}{trail}",
                        parts[parts.len() - 2],
                        parts[parts.len() - 1]
                    ));
                    continue;
                }
            }
            out.push_str(token);
        }
        out.push_str(nl);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bench_parsing() {
        assert_eq!(parse_bench_ns("3 benches (14.2 µs/iter)"), Some(14_200.0));
        assert_eq!(parse_bench_ns("1 benches (49.0 ns/iter)"), Some(49.0));
        assert_eq!(parse_bench_ns("2.5 ms"), Some(2_500_000.0));
        assert_eq!(parse_bench_ns("no numbers"), None);
        assert_eq!(parse_bench_ns("3 benches"), None);
    }

    #[test]
    fn visibility_from_payload() {
        assert_eq!(
            Visibility::from_repository(&json!({"private": false})),
            Some(Visibility::Public)
        );
        assert_eq!(
            Visibility::from_repository(&json!({"private": true})),
            Some(Visibility::Private)
        );
        assert_eq!(
            Visibility::from_repository(&json!({"visibility": "internal", "private": true})),
            Some(Visibility::Internal)
        );
        assert_eq!(Visibility::from_repository(&json!({})), None);
    }

    #[test]
    fn push_topology_detection() {
        let subs = vec![SubmoduleRef {
            path: "code/core".into(),
            owner: "o".into(),
            repo: "r".into(),
            pinned_sha: None,
        }];
        let p = json!({"commits": [{"added": [], "modified": ["src/lib.rs"], "removed": []}]});
        assert!(!push_touches_topology(&p, &subs));
        let p = json!({"commits": [{"modified": ["code/core"]}]});
        assert!(push_touches_topology(&p, &subs));
        let p = json!({"commits": [{"added": [".gitmodules"]}]});
        assert!(push_touches_topology(&p, &subs));
        let p = json!({});
        assert!(push_touches_topology(&p, &subs));
    }

    #[test]
    fn parse_retired_repos_normalizes_deduplicates_and_filters_invalid() {
        let parsed = parse_retired_repos(
            " LMA1980/ActionRunner-controller , lma1980/actionrunner-controller , , ../bad , LMA1980/k3-core ",
        );
        assert_eq!(
            parsed,
            vec![
                "LMA1980/ActionRunner-controller".to_string(),
                "LMA1980/k3-core".to_string(),
            ]
        );
    }

    #[test]
    fn registry_serde_defaults_retired_repos() {
        let legacy: Registry =
            serde_json::from_str(r#"{"fabric_rev": 7, "repos": {}}"#).expect("deserialize");
        assert_eq!(legacy.fabric_rev, 7);
        assert!(legacy.retired_repos.is_empty());

        let mut reg = Registry::default();
        reg.retired_repos
            .insert("lma1980/retired-repo".to_string(), Utc::now());
        let encoded = serde_json::to_string(&reg).expect("serialize");
        let decoded: Registry = serde_json::from_str(&encoded).expect("roundtrip");
        assert!(decoded.retired_repos.contains_key("lma1980/retired-repo"));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn github_client_has_token_reflects_non_empty_token() {
        let anon = GitHubClient::new("https://api.github.com", None).expect("client");
        assert!(!anon.has_token());
        let blank =
            GitHubClient::new("https://api.github.com", Some("   ".to_string())).expect("client");
        assert!(!blank.has_token());
        let authed = GitHubClient::new("https://api.github.com", Some("ghp_tok".to_string()))
            .expect("client");
        assert!(authed.has_token());
    }

    #[test]
    fn scrub_log_secrets_preserves_paths_and_hosts_while_redacting_tokens() {
        let raw = "build in /var/lib/mu-ci-controller/workspace/repo on worker-1.example.invalid (192.0.2.42) Bearer jwt-token-123 token ghp_secret12345";
        let scrubbed = scrub_log_secrets(raw);
        assert!(
            scrubbed.contains("/var/lib/mu-ci-controller/workspace/repo"),
            "unredacted scrub_log_secrets must keep workspace paths"
        );
        assert!(
            scrubbed.contains("worker-1.example.invalid (192.0.2.42)"),
            "unredacted scrub_log_secrets must keep hostnames and IPv4 addresses"
        );
        assert!(
            !scrubbed.contains("jwt-token-123")
                && !scrubbed.contains("ghp_secret12345")
                && scrubbed.contains("Bearer [REDACTED]"),
            "scrub_log_secrets must unconditionally scrub bearer and token secrets"
        );

        let redacted = sanitize_log_text(raw);
        assert!(
            redacted.contains(".../workspace/repo")
                && redacted.contains("192.0.###.42")
                && !redacted.contains("jwt-token-123")
                && !redacted.contains("ghp_secret12345"),
            "sanitize_log_text must redact deep paths, IPv4 octets, and secrets"
        );
    }

    #[test]
    fn merged_pr_branch_remains_listed_after_branch_deleted() {
        let mut entry = RepoEntry::new("LMA1980", "sample-repo");
        entry.default_branch = Some("main".into());
        let created = branch_created(
            &mut entry,
            "feat/3d-matrix",
            "main",
            Some("11111111".into()),
            Some("fmt-check".into()),
            Some((42, PrState::Open)),
        );
        assert!(created.is_some());
        let pr_close_payload = json!({
            "action": "closed",
            "number": 42,
            "pull_request": {
                "number": 42,
                "draft": false,
                "merged": true,
                "head": { "ref": "feat/3d-matrix", "sha": "22222222", "repo": { "full_name": "LMA1980/sample-repo" } },
                "base": { "ref": "main" }
            }
        });
        let pr_evs = observe_pull_request(
            &mut entry,
            &pr_close_payload,
            "LMA1980/sample-repo",
            "main",
            None,
        );
        assert_eq!(pr_evs.len(), 1);
        let del = branch_deleted(&mut entry, "feat/3d-matrix").expect("emit branch_deleted");
        assert_eq!(del.0, ConsoleEventKind::BranchDeleted);
        assert_eq!(del.1["merged"], true);

        let archived = entry
            .branches
            .get("feat/3d-matrix")
            .expect("merged PR branch retained");
        assert!(!archived.is_live());
        assert!(archived.is_listed());
        assert_eq!(archived.pr_state, PrState::Merged);
        assert_eq!(archived.pr_number, Some(42));
        assert!(archived.deleted_at.is_some());

        // Re-creating the same branch revives it cleanly with incremented push_count.
        let revived = branch_created(
            &mut entry,
            "feat/3d-matrix",
            "main",
            Some("33333333".into()),
            None,
            None,
        );
        assert!(revived.is_some());
        let b = entry
            .branches
            .get("feat/3d-matrix")
            .expect("revived branch");
        assert!(b.is_live());
        assert_eq!(b.push_count, 2);
        assert_eq!(b.pr_state, PrState::None);
    }

    #[test]
    fn reconcile_entry_branches_and_prune_unit() {
        let now = Utc::now();
        let mut entry = RepoEntry::new("LMA1980", "sample-repo");
        entry.default_branch = Some("main".into());
        entry.metadata_refreshed_at = Some(now);
        assert!(
            entry.is_stale(Duration::from_secs(3600)),
            "branches_reconciled_at == None must make entry stale"
        );
        entry.branches_reconciled_at = Some(now);
        assert!(!entry.is_stale(Duration::from_secs(3600)));

        entry.branches.insert(
            "feat/old-merged".into(),
            BranchEntry {
                ref_name: "feat/old-merged".into(),
                base_ref: "main".into(),
                fork_stage: None,
                pr_state: PrState::Open,
                pr_number: Some(91),
                head_sha: None,
                deleted_at: None,
                push_count: 1,
                created_at: now - chrono::Duration::days(25),
                updated_at: now,
            },
        );
        entry.branches.insert(
            "feat/recent-closed".into(),
            BranchEntry {
                ref_name: "feat/recent-closed".into(),
                base_ref: "main".into(),
                fork_stage: None,
                pr_state: PrState::Draft,
                pr_number: Some(92),
                head_sha: None,
                deleted_at: None,
                push_count: 1,
                created_at: now - chrono::Duration::days(5),
                updated_at: now,
            },
        );
        entry.branches.insert(
            "contrib:feat/fork".into(),
            BranchEntry {
                ref_name: "contrib:feat/fork".into(),
                base_ref: "main".into(),
                fork_stage: None,
                pr_state: PrState::Open,
                pr_number: Some(93),
                head_sha: None,
                deleted_at: None,
                push_count: 1,
                created_at: now - chrono::Duration::days(1),
                updated_at: now,
            },
        );

        let pulls = vec![
            github::PullSummary {
                number: 91,
                state: "closed".into(),
                draft: false,
                merged: Some(true),
                merged_at: Some(now - chrono::Duration::days(20)),
                closed_at: Some(now - chrono::Duration::days(20)),
                updated_at: Some(now - chrono::Duration::days(20)),
                head: github::PullBranchRef {
                    ref_name: "feat/old-merged".into(),
                    sha: "1111aaaa".into(),
                    repo: Some(github::PullRepoRef {
                        full_name: Some("LMA1980/sample-repo".into()),
                    }),
                },
                base: github::PullBranchRef {
                    ref_name: "main".into(),
                    sha: String::new(),
                    repo: None,
                },
            },
            github::PullSummary {
                number: 92,
                state: "closed".into(),
                draft: false,
                merged: Some(false),
                merged_at: None,
                closed_at: Some(now - chrono::Duration::days(3)),
                updated_at: Some(now - chrono::Duration::days(3)),
                head: github::PullBranchRef {
                    ref_name: "feat/recent-closed".into(),
                    sha: "2222bbbb".into(),
                    repo: Some(github::PullRepoRef {
                        full_name: Some("LMA1980/sample-repo".into()),
                    }),
                },
                base: github::PullBranchRef {
                    ref_name: "main".into(),
                    sha: String::new(),
                    repo: None,
                },
            },
        ];
        let mut remote_heads = BTreeMap::new();
        remote_heads.insert("main".into(), "0000".into());

        let changed = reconcile_entry_branches(
            &mut entry,
            "LMA1980/sample-repo",
            Some(&pulls),
            Some(&(remote_heads, true)),
            now,
        );
        assert!(changed);

        let old = entry.branches.get("feat/old-merged").unwrap();
        assert_eq!(old.pr_state, PrState::Merged);
        assert_eq!(old.deleted_at, Some(now - chrono::Duration::days(20)));
        assert!(!old.is_listed_at(now));

        let recent = entry.branches.get("feat/recent-closed").unwrap();
        assert_eq!(recent.pr_state, PrState::Closed);
        assert_eq!(recent.deleted_at, Some(now - chrono::Duration::days(3)));
        assert!(recent.is_listed_at(now));

        let fork = entry.branches.get("contrib:feat/fork").unwrap();
        assert!(
            fork.deleted_at.is_none(),
            "fork branch must not be marked deleted by remote_heads check"
        );

        assert!(prune_archived_branches(&mut entry, now));
        assert!(!entry.branches.contains_key("feat/old-merged"));
        assert!(entry.branches.contains_key("feat/recent-closed"));
    }

    #[tokio::test]
    #[cfg_attr(miri, ignore)]
    async fn sync_from_storage_does_not_resurrect_deleted_or_reset_updated_at() {
        let now = Utc::now();
        let three_days_ago = now - chrono::Duration::days(3);
        let twenty_days_ago = now - chrono::Duration::days(20);
        let four_days_ago = now - chrono::Duration::days(4);

        let job_store = JobStore::new(100, None);
        let mk_job = |id: &str, ref_name: &str, sha: &str, ts: DateTime<Utc>, pr: Option<u64>| {
            crate::job::Job {
                id: id.into(),
                event_type: "push".into(),
                repo_name: "LMA1980/sample-repo".into(),
                clone_url: String::new(),
                commit_sha: sha.into(),
                ref_name: ref_name.into(),
                sender: "LMA1980".into(),
                queued_at: ts,
                pr_number: pr,
            }
        };

        job_store
            .enqueue_job(
                mk_job(
                    "j-del",
                    "refs/heads/feat/recent-deleted",
                    "aaaa1111",
                    three_days_ago,
                    Some(91),
                ),
                PathBuf::from("logs/j-del.log"),
            )
            .await;
        let done = JobStatus::Completed {
            duration_secs: 10,
            exit_code: 0,
        };
        job_store.update_status("j-del", done.clone()).await;

        job_store
            .enqueue_job(
                mk_job(
                    "j-old",
                    "refs/heads/feat/ancient-completed",
                    "bbbb2222",
                    twenty_days_ago,
                    Some(67),
                ),
                PathBuf::from("logs/j-old.log"),
            )
            .await;
        job_store.update_status("j-old", done.clone()).await;

        job_store
            .enqueue_job(
                mk_job(
                    "j-act",
                    "refs/heads/feat/ancient-active",
                    "cccc3333",
                    twenty_days_ago,
                    Some(71),
                ),
                PathBuf::from("logs/j-act.log"),
            )
            .await;

        job_store
            .enqueue_job(
                mk_job(
                    "j-new",
                    "refs/heads/feat/new-from-job",
                    "dddd4444",
                    four_days_ago,
                    Some(99),
                ),
                PathBuf::from("logs/j-new.log"),
            )
            .await;
        job_store.update_status("j-new", done).await;

        let mut seed_entry = RepoEntry::new("LMA1980", "sample-repo");
        seed_entry.branches.insert(
            "feat/recent-deleted".into(),
            BranchEntry {
                ref_name: "feat/recent-deleted".into(),
                base_ref: "main".into(),
                fork_stage: None,
                pr_state: PrState::Merged,
                pr_number: Some(91),
                head_sha: None,
                deleted_at: Some(three_days_ago),
                push_count: 1,
                created_at: three_days_ago,
                updated_at: three_days_ago,
            },
        );
        let mut seed_reg = Registry::default();
        seed_reg
            .repos
            .insert(repo_key("LMA1980", "sample-repo"), seed_entry);
        let encoded = serde_json::to_string(&seed_reg).unwrap();
        job_store.storage().save_console_registry(&encoded);

        let console = ConsoleState::new(ConsoleConfig::default());
        console.sync_from_storage(&job_store, false).await;

        let entry = console.entry("LMA1980", "sample-repo").await.unwrap();
        let recent_del = entry.branches.get("feat/recent-deleted").unwrap();
        assert_eq!(recent_del.deleted_at, Some(three_days_ago));
        assert_eq!(recent_del.updated_at, three_days_ago);
        assert_eq!(recent_del.pr_state, PrState::Merged);
        assert_eq!(recent_del.head_sha.as_deref(), Some("aaaa1111"));

        assert!(
            !entry.branches.contains_key("feat/ancient-completed"),
            "historical completed ref >= 14 days old must not be resurrected"
        );

        let ancient_active = entry
            .branches
            .get("feat/ancient-active")
            .expect("active queued job ref must be retained");
        assert_eq!(ancient_active.pr_number, Some(71));
        assert_eq!(ancient_active.created_at, twenty_days_ago);

        let new_from_job = entry.branches.get("feat/new-from-job").unwrap();
        assert_eq!(new_from_job.pr_number, Some(99));
        assert_eq!(new_from_job.created_at, four_days_ago);
        assert_eq!(new_from_job.updated_at, four_days_ago);
    }
}
