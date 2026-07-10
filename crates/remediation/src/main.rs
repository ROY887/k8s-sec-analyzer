mod netpol;
mod rbac_fix;

use anyhow::Result;
use clap::{Parser, Subcommand};
use sqlx::postgres::PgPoolOptions;
use tracing::info;

#[derive(Parser, Debug)]
#[command(name = "remediation", about = "Generate YAML fix proposals for security findings")]
struct Args {
    /// PostgreSQL connection URL
    #[arg(long, env = "DATABASE_URL")]
    db: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Generate NetworkPolicy remediations from runtime observations
    Netpol,
    /// Generate RBAC fix proposals
    Rbac,
    /// Generate all remediations
    All,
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
        Command::Netpol => {
            let n = netpol::generate_remediations(&pool).await?;
            info!("NetworkPolicy remediations: {} generated", n);
        }
        Command::Rbac => {
            let n = rbac_fix::generate_rbac_remediations(&pool).await?;
            info!("RBAC remediations: {} generated", n);
        }
        Command::All => {
            let n = netpol::generate_remediations(&pool).await?;
            info!("NetworkPolicy: {} remediations", n);
            let m = rbac_fix::generate_rbac_remediations(&pool).await?;
            info!("RBAC: {} remediations", m);
        }
    }

    Ok(())
}
