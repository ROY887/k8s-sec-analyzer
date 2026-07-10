mod db;
mod falco;

use anyhow::Result;
use sqlx::postgres::PgPoolOptions;
use tokio::io::{AsyncBufReadExt, BufReader};
use tracing::{error, info, warn};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();

    let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&database_url)
        .await?;

    info!("runtime-monitor: reading Falco events from stdin...");

    let stdin = tokio::io::stdin();
    let reader = BufReader::new(stdin);
    let mut lines = reader.lines();

    let mut inserted = 0usize;
    let mut skipped = 0usize;

    while let Some(line) = lines.next_line().await? {
        let line = line.trim().to_string();
        if line.is_empty() {
            continue;
        }

        match falco::parse_falco_line(&line) {
            Some(event) => {
                match db::insert_runtime_event(&pool, &event).await {
                    Ok(id) => {
                        inserted += 1;
                        info!("Inserted runtime event id={} type={}", id, event.event_type_str());
                    }
                    Err(e) => {
                        error!("Failed to insert event: {}", e);
                    }
                }
            }
            None => {
                warn!("Skipping invalid JSON line: {}", &line[..line.len().min(80)]);
                skipped += 1;
            }
        }
    }

    info!("Done: {} inserted, {} skipped", inserted, skipped);
    Ok(())
}
