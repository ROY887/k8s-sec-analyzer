/// [自前] Static definition × runtime port divergence detection.
use anyhow::Result;
use chrono::Utc;
use sqlx::{PgPool, Row};

/// Detect undeclared port LISTEN events and insert into drift_alerts.
///
/// Compares ports declared in findings against ports observed in runtime_events.
pub async fn detect_undeclared_ports(pool: &PgPool) -> Result<usize> {
    let rows = sqlx::query(
        r#"
        WITH declared AS (
            SELECT
                f.resource_name AS pod_name,
                f.namespace,
                jsonb_array_elements_text(f.detail->'ports')::int AS port
            FROM findings f
            WHERE f.source = 'static-manifest'
              AND f.resource_kind IN ('Pod', 'Deployment')
              AND f.detail ? 'ports'
        ),
        observed AS (
            SELECT id, pod_name, namespace, port
            FROM runtime_events
            WHERE event_type = 'port_listen'
              AND port IS NOT NULL
        )
        INSERT INTO drift_alerts (finding_id, event_id, drift_type, description, risk_score, detected_at)
        SELECT 
            NULL::BIGINT,
            o.id,
            'undeclared_port',
            format('Pod %s/%s is listening on undeclared port %s', o.namespace, o.pod_name, o.port),
            7.5,
            $1
        FROM observed o
        LEFT JOIN declared d
          ON d.pod_name = o.pod_name
         AND d.namespace = o.namespace
         AND d.port = o.port
        WHERE d.port IS NULL
        RETURNING id
        "#,
    )
    .bind(Utc::now())
    .fetch_all(pool)
    .await?;

    Ok(rows.len())
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "integration")]
    #[tokio::test]
    async fn drift_t01_undeclared_port() {
        use sqlx::PgPool;
        let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
        let pool = PgPool::connect(&database_url).await.unwrap();

        sqlx::query(
            "INSERT INTO findings (source, severity, resource_kind, resource_name, namespace, title, detail, scanned_at)
             VALUES ('static-manifest', 'INFO', 'Pod', 'test-pod', 'default', 'Port declaration', '{\"ports\": [\"8080\"]}', now())"
        )
        .execute(&pool)
        .await
        .unwrap();

        sqlx::query(
            "INSERT INTO runtime_events (pod_name, namespace, event_type, port, observed_at)
             VALUES ('test-pod', 'default', 'port_listen', 9090, now())"
        )
        .execute(&pool)
        .await
        .unwrap();

        let count = super::detect_undeclared_ports(&pool).await.unwrap();
        assert!(count >= 1, "Expected at least 1 undeclared_port drift alert");
    }
}
