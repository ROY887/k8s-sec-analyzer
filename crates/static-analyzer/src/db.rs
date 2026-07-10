use anyhow::Result;
use chrono::Utc;
use serde_json::Value as JsonValue;
use sqlx::PgPool;

/// Represents a finding to be inserted into the `findings` table.
#[derive(Debug, Clone)]
pub struct Finding {
    pub source: String,
    pub severity: String,
    pub resource_kind: Option<String>,
    pub resource_name: Option<String>,
    pub namespace: Option<String>,
    pub rule_id: Option<String>,
    pub title: String,
    pub detail: Option<JsonValue>,
    pub risk_score: Option<f32>,
}

/// Insert a single finding, returning the new row id.
pub async fn insert_finding(pool: &PgPool, f: &Finding) -> Result<i64> {
    let row = sqlx::query(
        r#"
        INSERT INTO findings
            (source, severity, resource_kind, resource_name, namespace, rule_id, title, detail, risk_score, scanned_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        RETURNING id
        "#,
    )
    .bind(&f.source)
    .bind(&f.severity)
    .bind(&f.resource_kind)
    .bind(&f.resource_name)
    .bind(&f.namespace)
    .bind(&f.rule_id)
    .bind(&f.title)
    .bind(&f.detail)
    .bind(f.risk_score)
    .bind(Utc::now())
    .fetch_one(pool)
    .await?;

    use sqlx::Row;
    Ok(row.get::<i64, _>("id"))
}

/// Insert multiple findings, returning the count inserted.
pub async fn insert_findings(pool: &PgPool, findings: &[Finding]) -> Result<usize> {
    let mut count = 0usize;
    for f in findings {
        insert_finding(pool, f).await?;
        count += 1;
    }
    Ok(count)
}

/// Check whether a finding with the same (source, rule_id, resource_name, namespace) already exists.
pub async fn finding_exists(
    pool: &PgPool,
    source: &str,
    rule_id: &str,
    resource_name: Option<&str>,
    namespace: Option<&str>,
) -> Result<bool> {
    use sqlx::Row;
    let row = sqlx::query(
        r#"
        SELECT EXISTS (
            SELECT 1 FROM findings
            WHERE source = $1
              AND rule_id = $2
              AND (resource_name = $3 OR ($3 IS NULL AND resource_name IS NULL))
              AND (namespace = $4 OR ($4 IS NULL AND namespace IS NULL))
        ) AS "exists"
        "#,
    )
    .bind(source)
    .bind(rule_id)
    .bind(resource_name)
    .bind(namespace)
    .fetch_one(pool)
    .await?;

    Ok(row.get::<bool, _>("exists"))
}
