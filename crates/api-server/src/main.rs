use anyhow::Result;
use axum::{
    extract::{Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Json, Router,
};
use clap::Parser;
use serde::{Deserialize, Serialize};
use sqlx::{postgres::PgPoolOptions, PgPool, Row};
use std::sync::Arc;
use tower_http::cors::CorsLayer;
use tracing::info;

#[derive(Parser, Debug)]
#[command(name = "api-server", about = "k8s-sec-analyzer REST API")]
struct Args {
    /// PostgreSQL接続URL
    #[arg(long, env = "DATABASE_URL")]
    db: String,

    /// Listen address
    #[arg(long, default_value = "0.0.0.0:8080")]
    listen: String,
}

type AppState = Arc<PgPool>;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    let args = Args::parse();

    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&args.db)
        .await?;

    let state: AppState = Arc::new(pool);

    let app = Router::new()
        .route("/api/findings", get(list_findings))
        .route("/api/findings/:id", get(get_finding))
        .route("/api/findings/:id/remediation", get(get_remediation))
        .route("/api/findings/:id/remediation/apply", post(apply_remediation))
        .route("/api/remediation/apply-cluster", post(apply_cluster))
        .route("/api/drift", get(list_drift))
        .route("/api/runtime", get(list_runtime_events))
        .route("/api/scan", post(trigger_scan))
        .route("/api/report", get(get_report))
        .layer(CorsLayer::permissive())
        .with_state(state);

    info!("Listening on {}", args.listen);
    let listener = tokio::net::TcpListener::bind(&args.listen).await?;
    axum::serve(listener, app).await?;
    Ok(())
}

#[derive(Debug, Deserialize)]
struct FindingFilter {
    severity: Option<String>,
    source: Option<String>,
    namespace: Option<String>,
    page: Option<i64>,
    per_page: Option<i64>,
}

#[derive(Debug, Serialize)]
struct FindingRow {
    id: i64,
    source: String,
    severity: String,
    resource_kind: Option<String>,
    resource_name: Option<String>,
    namespace: Option<String>,
    rule_id: Option<String>,
    title: String,
    risk_score: Option<f32>,
}

async fn list_findings(
    State(pool): State<AppState>,
    Query(filter): Query<FindingFilter>,
) -> impl IntoResponse {
    let page = filter.page.unwrap_or(1).max(1);
    let per_page = filter.per_page.unwrap_or(50).clamp(1, 200);
    let offset = (page - 1) * per_page;

    let rows = sqlx::query(
        r#"
        SELECT id, source, severity, resource_kind, resource_name, namespace, rule_id, title, risk_score
        FROM findings
        WHERE ($1::TEXT IS NULL OR severity = $1)
          AND ($2::TEXT IS NULL OR source = $2)
          AND ($3::TEXT IS NULL OR namespace = $3)
        ORDER BY COALESCE(risk_score, 0) DESC, id DESC
        LIMIT $4 OFFSET $5
        "#,
    )
    .bind(&filter.severity)
    .bind(&filter.source)
    .bind(&filter.namespace)
    .bind(per_page)
    .bind(offset)
    .fetch_all(pool.as_ref())
    .await;

    match rows {
        Ok(data) => {
            let findings: Vec<FindingRow> = data
                .iter()
                .map(|r| FindingRow {
                    id: r.get("id"),
                    source: r.get("source"),
                    severity: r.get("severity"),
                    resource_kind: r.get("resource_kind"),
                    resource_name: r.get("resource_name"),
                    namespace: r.get("namespace"),
                    rule_id: r.get("rule_id"),
                    title: r.get("title"),
                    risk_score: r.get("risk_score"),
                })
                .collect();
            Json(serde_json::json!({ "data": findings, "page": page, "per_page": per_page }))
                .into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {}", e)).into_response(),
    }
}

async fn get_finding(State(pool): State<AppState>, Path(id): Path<i64>) -> impl IntoResponse {
    let row = sqlx::query("SELECT id, source, severity, resource_kind, resource_name, namespace, rule_id, title, detail, risk_score, scanned_at FROM findings WHERE id = $1")
        .bind(id)
        .fetch_optional(pool.as_ref())
        .await;

    match row {
        Ok(Some(r)) => Json(serde_json::json!({
            "id": r.get::<i64, _>("id"),
            "source": r.get::<String, _>("source"),
            "severity": r.get::<String, _>("severity"),
            "resource_kind": r.get::<Option<String>, _>("resource_kind"),
            "resource_name": r.get::<Option<String>, _>("resource_name"),
            "namespace": r.get::<Option<String>, _>("namespace"),
            "rule_id": r.get::<Option<String>, _>("rule_id"),
            "title": r.get::<String, _>("title"),
            "detail": r.get::<Option<serde_json::Value>, _>("detail"),
            "risk_score": r.get::<Option<f32>, _>("risk_score"),
        }))
        .into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "Finding not found").into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{}", e)).into_response(),
    }
}

async fn get_remediation(State(pool): State<AppState>, Path(id): Path<i64>) -> impl IntoResponse {
    let row = sqlx::query(
        "SELECT id, finding_id, remed_type, yaml_patch, diff_summary, generated_at FROM remediations WHERE finding_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(id)
    .fetch_optional(pool.as_ref())
    .await;

    match row {
        Ok(Some(r)) => Json(serde_json::json!({
            "id": r.get::<i64, _>("id"),
            "finding_id": r.get::<Option<i64>, _>("finding_id"),
            "remed_type": r.get::<String, _>("remed_type"),
            "yaml_patch": r.get::<String, _>("yaml_patch"),
            "diff_summary": r.get::<Option<String>, _>("diff_summary"),
        }))
        .into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "No remediation found").into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{}", e)).into_response(),
    }
}

async fn list_drift(State(pool): State<AppState>) -> impl IntoResponse {
    let rows = sqlx::query(
        "SELECT id, drift_type, description, risk_score, detected_at FROM drift_alerts ORDER BY detected_at DESC LIMIT 100",
    )
    .fetch_all(pool.as_ref())
    .await;

    match rows {
        Ok(data) => Json(
            data.iter()
                .map(|r| {
                    serde_json::json!({
                        "id": r.get::<i64, _>("id"),
                        "drift_type": r.get::<String, _>("drift_type"),
                        "description": r.get::<String, _>("description"),
                        "risk_score": r.get::<Option<f32>, _>("risk_score"),
                    })
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{}", e)).into_response(),
    }
}

async fn list_runtime_events(State(pool): State<AppState>) -> impl IntoResponse {
    let rows = sqlx::query(
        "SELECT id, pod_name, namespace, event_type, port, protocol, remote_ip, process_name, observed_at FROM runtime_events ORDER BY observed_at DESC LIMIT 100",
    )
    .fetch_all(pool.as_ref())
    .await;

    match rows {
        Ok(data) => Json(
            data.iter()
                .map(|r| {
                    serde_json::json!({
                        "id": r.get::<i64, _>("id"),
                        "pod_name": r.get::<String, _>("pod_name"),
                        "namespace": r.get::<String, _>("namespace"),
                        "event_type": r.get::<String, _>("event_type"),
                        "port": r.get::<Option<i32>, _>("port"),
                        "protocol": r.get::<Option<String>, _>("protocol"),
                        "remote_ip": r.get::<Option<String>, _>("remote_ip"),
                        "process_name": r.get::<Option<String>, _>("process_name"),
                    })
                })
                .collect::<Vec<_>>(),
        )
        .into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("{}", e)).into_response(),
    }
}

/// 修正提案を作業ツリーへ書き戻す（commit はしない）。
/// 対象ディレクトリは環境変数 MANIFESTS_DIR で指定する。
async fn apply_remediation(State(pool): State<AppState>, Path(id): Path<i64>) -> impl IntoResponse {
    let dir = match std::env::var("MANIFESTS_DIR") {
        Ok(d) => std::path::PathBuf::from(d),
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                "MANIFESTS_DIR env var is not set on the server",
            )
                .into_response()
        }
    };
    match remediation::apply::apply_remediations(pool.as_ref(), &dir, Some(id), None, false).await {
        Ok(n) => Json(serde_json::json!({
            "status": "applied",
            "count": n,
            "note": "変更は作業ツリーにあります。git commit で確定してください（サーバは commit しません）"
        }))
        .into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("apply failed: {e}")).into_response(),
    }
}

#[derive(Debug, Deserialize)]
struct ApplyClusterQuery {
    /// true で本適用（既定は false = --dry-run=client）。
    #[serde(default)]
    apply: bool,
}

/// 修正済みマニフェスト（MANIFESTS_DIR）を実クラスタへ適用する。既定はドライラン。
/// 本適用（apply=true）は作業ツリーが commit 済みの場合のみ許可される。
async fn apply_cluster(Query(q): Query<ApplyClusterQuery>) -> impl IntoResponse {
    let dir = match std::env::var("MANIFESTS_DIR") {
        Ok(d) => std::path::PathBuf::from(d),
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                "MANIFESTS_DIR env var is not set on the server",
            )
                .into_response()
        }
    };
    match remediation::cluster::apply_to_cluster(&dir, &[], q.apply) {
        Ok(out) => Json(serde_json::json!({
            "status": if q.apply { "applied" } else { "dry-run" },
            "output": out,
        }))
        .into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("apply-cluster failed: {e}")).into_response(),
    }
}

async fn trigger_scan() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "scan triggered", "message": "Use the CLI to run scans" }))
}

async fn get_report() -> impl IntoResponse {
    (
        StatusCode::NOT_IMPLEMENTED,
        "HTML report generation not yet implemented",
    )
}
