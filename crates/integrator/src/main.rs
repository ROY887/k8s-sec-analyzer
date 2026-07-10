mod drift;
mod scoring;

use anyhow::Result;
use clap::{Parser, Subcommand};
use sqlx::postgres::PgPoolOptions;
use std::path::PathBuf;
use tracing::info;

#[derive(Parser, Debug)]
#[command(name = "integrator", about = "Drift detection and risk scoring engine")]
struct Args {
    /// PostgreSQL connection URL
    #[arg(long, env = "DATABASE_URL")]
    db: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Detect drift between static findings and runtime events
    Drift,
    /// Run risk scoring on all findings
    Score {
        /// Path to scoring_weights.toml
        #[arg(long, default_value = "rules/scoring_weights.toml")]
        weights: PathBuf,
    },
    /// Run both drift detection and scoring
    All {
        #[arg(long, default_value = "rules/scoring_weights.toml")]
        weights: PathBuf,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    let args = Args::parse();

    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&args.db)
        .await?;

    match args.command {
        Command::Drift => {
            let n = drift::detect_undeclared_ports(&pool).await?;
            info!("Drift detection: {} undeclared_port alerts inserted", n);
        }
        Command::Score { weights } => {
            let w = scoring::load_scoring_weights(&weights)?;
            let n = scoring::run_scoring(&pool, &w).await?;
            info!("Scoring: {} findings updated", n);
        }
        Command::All { weights } => {
            let n = drift::detect_undeclared_ports(&pool).await?;
            info!("Drift: {} alerts", n);
            let w = scoring::load_scoring_weights(&weights)?;
            let m = scoring::run_scoring(&pool, &w).await?;
            info!("Scoring: {} findings updated", m);
        }
    }

    Ok(())
}
