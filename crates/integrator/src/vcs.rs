/// [自前] Git ネイティブなセッション/チェックポイント。
///
/// - セッション  = git ブランチ（機能ライン）
/// - チェックポイント = git commit（修正ラウンド）＋その地点の解析状態スナップショット
///
/// ツールは commit を実行しない。ブランチ作成・作業ツリー復元・ログ参照のみを行い、
/// commit は必ずユーザーが行う。
use anyhow::{anyhow, Context, Result};
use chrono::Utc;
use serde_json::Value as Json;
use sqlx::{PgPool, Row};
use std::path::Path;
use std::process::Command;

/// 指定ディレクトリで git を実行し stdout(trim) を返す。
fn git(dir: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .with_context(|| format!("failed to spawn git {:?}", args))?;
    if !out.status.success() {
        return Err(anyhow!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

pub fn current_branch(dir: &Path) -> Result<String> {
    git(dir, &["rev-parse", "--abbrev-ref", "HEAD"])
}

pub fn head_sha(dir: &Path) -> Result<String> {
    git(dir, &["rev-parse", "HEAD"])
}

pub fn parent_sha(dir: &Path) -> Option<String> {
    git(dir, &["rev-parse", "HEAD~1"]).ok()
}

/// 現ブランチから新しい機能ライン用ブランチを作成して切り替える（＝セッションの fork）。
pub fn fork(dir: &Path, name: &str) -> Result<()> {
    git(dir, &["switch", "-c", name])?;
    Ok(())
}

/// 指定ブランチへ切り替える。
pub fn switch(dir: &Path, name: &str) -> Result<()> {
    git(dir, &["switch", name])?;
    Ok(())
}

/// 過去 commit のツリーを作業ツリーへ復元する（commit はしない）。他ブランチの ref には触れない。
pub fn restore_worktree(dir: &Path, sha: &str) -> Result<()> {
    git(dir, &["restore", "--source", sha, "--", "."])?;
    Ok(())
}

/// 現在の解析状態（findings / remediations / drift_alerts）を JSON スナップショット化する。
async fn snapshot_state(pool: &PgPool) -> Result<Json> {
    let findings: Json = sqlx::query("SELECT COALESCE(json_agg(f), '[]'::json) AS j FROM findings f")
        .fetch_one(pool)
        .await?
        .get("j");
    let remediations: Json =
        sqlx::query("SELECT COALESCE(json_agg(r), '[]'::json) AS j FROM remediations r")
            .fetch_one(pool)
            .await?
            .get("j");
    let drift: Json =
        sqlx::query("SELECT COALESCE(json_agg(d), '[]'::json) AS j FROM drift_alerts d")
            .fetch_one(pool)
            .await?
            .get("j");
    Ok(serde_json::json!({
        "findings": findings,
        "remediations": remediations,
        "drift_alerts": drift,
    }))
}

/// 現 HEAD をチェックポイントとして記録する。**ユーザーが commit した後**に実行する想定。
pub async fn record_checkpoint(
    pool: &PgPool,
    dir: &Path,
    label: Option<&str>,
) -> Result<i64> {
    let session = current_branch(dir)?;
    let sha = head_sha(dir)?;
    let parent = parent_sha(dir);
    let state = snapshot_state(pool).await?;

    let row = sqlx::query(
        "INSERT INTO checkpoints (session, git_sha, parent_sha, label, state, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (session, git_sha) DO UPDATE SET label = EXCLUDED.label, state = EXCLUDED.state \
         RETURNING id",
    )
    .bind(&session)
    .bind(&sha)
    .bind(parent)
    .bind(label)
    .bind(&state)
    .bind(Utc::now())
    .fetch_one(pool)
    .await?;
    Ok(row.get::<i64, _>("id"))
}

#[derive(Debug)]
pub struct CheckpointRow {
    pub id: i64,
    pub session: String,
    pub git_sha: String,
    pub label: Option<String>,
}

/// あるセッション（ブランチ）のチェックポイント一覧を新しい順で返す。
pub async fn list_checkpoints(pool: &PgPool, session: &str) -> Result<Vec<CheckpointRow>> {
    let rows = sqlx::query(
        "SELECT id, session, git_sha, label FROM checkpoints WHERE session = $1 ORDER BY id DESC",
    )
    .bind(session)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .iter()
        .map(|r| CheckpointRow {
            id: r.get("id"),
            session: r.get("session"),
            git_sha: r.get("git_sha"),
            label: r.try_get("label").unwrap_or(None),
        })
        .collect())
}

/// target（チェックポイント id / SHA接頭辞 / label）を解決して SHA を返す。
async fn resolve_checkpoint(pool: &PgPool, session: &str, target: &str) -> Result<String> {
    let cps = list_checkpoints(pool, session).await?;
    // id 一致
    if let Ok(id) = target.parse::<i64>() {
        if let Some(c) = cps.iter().find(|c| c.id == id) {
            return Ok(c.git_sha.clone());
        }
    }
    // SHA 接頭辞 / label 一致
    if let Some(c) = cps
        .iter()
        .find(|c| c.git_sha.starts_with(target) || c.label.as_deref() == Some(target))
    {
        return Ok(c.git_sha.clone());
    }
    Err(anyhow!(
        "checkpoint '{}' not found on session '{}'",
        target,
        session
    ))
}

/// 指定セッションを指定チェックポイントの地点まで巻き戻す（非破壊）。
///
/// 手順: 対象ブランチへ switch → 作業ツリーを対象 SHA のツリーに復元。
/// commit はユーザーが行う。他ブランチの ref には一切触れない。
pub async fn revert(pool: &PgPool, dir: &Path, session: &str, target: &str) -> Result<String> {
    let sha = resolve_checkpoint(pool, session, target).await?;
    switch(dir, session)?;
    restore_worktree(dir, &sha)?;
    Ok(sha)
}

/// あるチェックポイントの解析状態スナップショットを取得する（API/表示用）。
pub async fn get_checkpoint_state(pool: &PgPool, session: &str, target: &str) -> Result<Json> {
    let sha = resolve_checkpoint(pool, session, target).await?;
    let row = sqlx::query("SELECT state FROM checkpoints WHERE session = $1 AND git_sha = $2")
        .bind(session)
        .bind(&sha)
        .fetch_one(pool)
        .await?;
    Ok(row.get::<Json, _>("state"))
}
