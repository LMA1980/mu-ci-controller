//! Read-only GitHub REST client used to resolve repository metadata, `.gitmodules`,
//! gitlink SHAs and the `.actionrunner` workflow on the default branch.
//!
//! The base URL is configurable so tests can point it at a local mock server.

use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::time::Duration;

/// Errors that distinguish "definitely absent" (`NotFound`) from transport or
/// server failures, so callers can fall back to the local clone only when GitHub
/// could not answer.
#[derive(Debug, thiserror::Error)]
pub enum GitHubError {
    #[error("not found")]
    NotFound,
    #[error("GitHub API error: {0}")]
    Api(String),
}

/// Repository metadata subset returned by `GET /repos/{owner}/{repo}`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct RepoMetadata {
    #[serde(default)]
    pub full_name: Option<String>,
    #[serde(default)]
    pub private: bool,
    #[serde(default)]
    pub visibility: Option<String>,
    #[serde(default)]
    pub default_branch: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ContentEntry {
    #[serde(rename = "type")]
    kind: String,
    sha: String,
}

#[derive(Debug, Deserialize)]
struct BranchItem {
    name: String,
    commit: BranchCommit,
}

#[derive(Debug, Deserialize)]
struct BranchCommit {
    sha: String,
}

/// Head repository metadata subset inside a GitHub pull request ref.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct PullRepoRef {
    #[serde(default)]
    pub full_name: Option<String>,
}

/// Branch ref subset inside a GitHub pull request (`head` or `base`).
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct PullBranchRef {
    #[serde(rename = "ref")]
    pub ref_name: String,
    #[serde(default)]
    pub sha: String,
    #[serde(default)]
    pub repo: Option<PullRepoRef>,
}

/// Pull request metadata subset returned by `GET /repos/{owner}/{repo}/pulls`
/// and `GET /repos/{owner}/{repo}/pulls/{number}`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct PullSummary {
    pub number: u32,
    pub state: String,
    #[serde(default)]
    pub draft: bool,
    #[serde(default)]
    pub merged: Option<bool>,
    #[serde(default)]
    pub merged_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub closed_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub updated_at: Option<DateTime<Utc>>,
    pub head: PullBranchRef,
    pub base: PullBranchRef,
}

#[derive(Debug, Deserialize)]
struct CompareResponse {
    ahead_by: u32,
}

#[derive(Clone)]
pub struct GitHubClient {
    base_url: String,
    token: Option<String>,
    http: reqwest::Client,
}

impl GitHubClient {
    /// Builds a client. `token` is optional: public repositories resolve anonymously.
    pub fn new(base_url: &str, token: Option<String>) -> Result<Self, GitHubError> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| GitHubError::Api(e.to_string()))?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            token: token.filter(|t| !t.trim().is_empty()),
            http,
        })
    }

    /// Returns `true` when this client was configured with a non-empty bearer token.
    #[must_use]
    pub fn has_token(&self) -> bool {
        self.token.is_some()
    }

    fn request(&self, url: &str, accept: &str) -> reqwest::RequestBuilder {
        let mut req = self
            .http
            .get(url)
            .header("Accept", accept)
            .header("User-Agent", "ActionRunner-Controller/0.1.0")
            .header("X-GitHub-Api-Version", "2022-11-28");
        if let Some(ref t) = self.token {
            req = req.header("Authorization", format!("Bearer {}", t.trim()));
        }
        req
    }

    async fn send(&self, url: &str, accept: &str) -> Result<reqwest::Response, GitHubError> {
        let resp = self
            .request(url, accept)
            .send()
            .await
            .map_err(|e| GitHubError::Api(e.to_string()))?;
        match resp.status() {
            s if s.is_success() => Ok(resp),
            reqwest::StatusCode::NOT_FOUND => Err(GitHubError::NotFound),
            s => Err(GitHubError::Api(format!("HTTP {s} for {url}"))),
        }
    }

    /// `GET /repos/{owner}/{repo}`. Private repositories that the token cannot see,
    /// as well as renamed repositories whose canonical `full_name` no longer matches
    /// `{owner}/{repo}` after an HTTP 301 redirect, return [`GitHubError::NotFound`].
    pub async fn get_repo(&self, owner: &str, repo: &str) -> Result<RepoMetadata, GitHubError> {
        let url = format!("{}/repos/{}/{}", self.base_url, owner, repo);
        let meta = self
            .send(&url, "application/vnd.github+json")
            .await?
            .json::<RepoMetadata>()
            .await
            .map_err(|e| GitHubError::Api(e.to_string()))?;
        if let Some(actual) = meta.full_name.as_deref() {
            let trimmed = actual.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case(&format!("{owner}/{repo}")) {
                return Err(GitHubError::NotFound);
            }
        }
        Ok(meta)
    }

    /// Raw contents of `path` at `git_ref`.
    pub async fn get_file(
        &self,
        owner: &str,
        repo: &str,
        path: &str,
        git_ref: &str,
    ) -> Result<String, GitHubError> {
        let url = format!(
            "{}/repos/{}/{}/contents/{}?ref={}",
            self.base_url, owner, repo, path, git_ref
        );
        self.send(&url, "application/vnd.github.raw+json")
            .await?
            .text()
            .await
            .map_err(|e| GitHubError::Api(e.to_string()))
    }

    /// Gitlink SHA of the submodule at `path` on `git_ref`.
    pub async fn get_gitlink_sha(
        &self,
        owner: &str,
        repo: &str,
        path: &str,
        git_ref: &str,
    ) -> Result<String, GitHubError> {
        let url = format!(
            "{}/repos/{}/{}/contents/{}?ref={}",
            self.base_url, owner, repo, path, git_ref
        );
        let entry = self
            .send(&url, "application/vnd.github+json")
            .await?
            .json::<ContentEntry>()
            .await
            .map_err(|e| GitHubError::Api(e.to_string()))?;
        if entry.kind == "submodule" && entry.sha.chars().all(|c| c.is_ascii_hexdigit()) {
            Ok(entry.sha)
        } else {
            Err(GitHubError::NotFound)
        }
    }

    /// `GET /repos/{owner}/{repo}/branches?per_page=100&page=1..=5`.
    /// Returns `(branch_name -> head_sha, is_complete)` where `is_complete` is `true`
    /// when the final fetched page returned fewer than 100 items.
    pub async fn list_branches(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<(BTreeMap<String, String>, bool), GitHubError> {
        const PER_PAGE: usize = 100;
        const MAX_PAGES: u8 = 5;
        let mut heads = BTreeMap::new();
        let mut is_complete = false;
        for page in 1..=MAX_PAGES {
            let url = format!(
                "{}/repos/{}/{}/branches?per_page={}&page={}",
                self.base_url, owner, repo, PER_PAGE, page
            );
            let items = self
                .send(&url, "application/vnd.github+json")
                .await?
                .json::<Vec<BranchItem>>()
                .await
                .map_err(|e| GitHubError::Api(e.to_string()))?;
            let count = items.len();
            for item in items {
                heads.insert(item.name, item.commit.sha);
            }
            if count < PER_PAGE {
                is_complete = true;
                break;
            }
        }
        Ok((heads, is_complete))
    }

    /// `GET /repos/{owner}/{repo}/pulls?state=all&sort=updated&direction=desc&per_page=100`.
    pub async fn list_pulls_recent(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<Vec<PullSummary>, GitHubError> {
        let url = format!(
            "{}/repos/{}/{}/pulls?state=all&sort=updated&direction=desc&per_page=100",
            self.base_url, owner, repo
        );
        self.send(&url, "application/vnd.github+json")
            .await?
            .json::<Vec<PullSummary>>()
            .await
            .map_err(|e| GitHubError::Api(e.to_string()))
    }

    /// `GET /repos/{owner}/{repo}/pulls/{number}`.
    pub async fn get_pull(
        &self,
        owner: &str,
        repo: &str,
        number: u32,
    ) -> Result<PullSummary, GitHubError> {
        let url = format!(
            "{}/repos/{}/{}/pulls/{}",
            self.base_url, owner, repo, number
        );
        self.send(&url, "application/vnd.github+json")
            .await?
            .json::<PullSummary>()
            .await
            .map_err(|e| GitHubError::Api(e.to_string()))
    }

    /// `GET /repos/{owner}/{repo}/compare/{base}...{head}` returning `ahead_by`.
    pub async fn compare_ahead_by(
        &self,
        owner: &str,
        repo: &str,
        base: &str,
        head: &str,
    ) -> Result<u32, GitHubError> {
        let mut parsed =
            url::Url::parse(&self.base_url).map_err(|e| GitHubError::Api(e.to_string()))?;
        let basehead = format!("{base}...{head}");
        {
            let mut segs = parsed
                .path_segments_mut()
                .map_err(|()| GitHubError::Api("invalid base URL for compare".to_string()))?;
            segs.pop_if_empty();
            segs.extend(["repos", owner, repo, "compare", &basehead]);
        }
        let resp = self
            .send(parsed.as_str(), "application/vnd.github+json")
            .await?
            .json::<CompareResponse>()
            .await
            .map_err(|e| GitHubError::Api(e.to_string()))?;
        Ok(resp.ahead_by)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_metadata_deserializes_optional_full_name() {
        let legacy: RepoMetadata =
            serde_json::from_str(r#"{"private": false, "visibility": "public"}"#).unwrap();
        assert_eq!(legacy.full_name, None);

        let canonical: RepoMetadata =
            serde_json::from_str(r#"{"full_name": "LMA1980/mu-ci-controller", "private": false}"#)
                .unwrap();
        assert_eq!(
            canonical.full_name.as_deref(),
            Some("LMA1980/mu-ci-controller")
        );
    }

    #[test]
    fn pull_summary_deserializes_merged_and_deleted_fork() {
        let raw = r#"{
            "number": 91,
            "state": "closed",
            "draft": false,
            "merged_at": "2026-10-01T12:00:00Z",
            "closed_at": "2026-10-01T12:00:00Z",
            "updated_at": "2026-10-01T12:00:00Z",
            "head": { "ref": "feat/old", "sha": "abcdef", "repo": null },
            "base": { "ref": "main" }
        }"#;
        let pull: PullSummary = serde_json::from_str(raw).unwrap();
        assert_eq!(pull.number, 91);
        assert_eq!(pull.state, "closed");
        assert!(pull.merged_at.is_some());
        assert_eq!(pull.head.ref_name, "feat/old");
        assert!(pull.head.repo.is_none());
        assert_eq!(pull.base.ref_name, "main");
    }
}
