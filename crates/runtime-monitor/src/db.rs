use crate::falco::FalcoEvent;
use anyhow::Result;
use chrono::{DateTime, Utc};
use sqlx::{PgPool, Row};

/// Insert a Falco event into the runtime_events table.
pub async fn insert_runtime_event(pool: &PgPool, event: &FalcoEvent) -> Result<i64> {
    let fields = event.output_fields.as_ref().cloned().unwrap_or_default();
    let pod_name = fields.pod_name.as_deref().unwrap_or("unknown").to_string();
    let namespace = fields.namespace.as_deref().unwrap_or("default").to_string();
    let event_type = event.event_type_str().to_string();
    let port = event.port();
    let protocol = fields.protocol.clone();
    let remote_ip = fields.remote_ip.clone();
    let process_name = fields.process_name.clone();
    let raw = serde_json::to_value(event).ok();

    let observed_at: DateTime<Utc> = event
        .time
        .as_ref()
        .and_then(|t| t.parse().ok())
        .unwrap_or_else(Utc::now);

    let row = sqlx::query(
        r#"
        INSERT INTO runtime_events
            (pod_name, namespace, event_type, port, protocol, remote_ip, process_name, observed_at, raw)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        RETURNING id
        "#,
    )
    .bind(&pod_name)
    .bind(&namespace)
    .bind(&event_type)
    .bind(port)
    .bind(&protocol)
    .bind(&remote_ip)
    .bind(&process_name)
    .bind(observed_at)
    .bind(&raw)
    .fetch_one(pool)
    .await?;

    Ok(row.get::<i64, _>("id"))
}
