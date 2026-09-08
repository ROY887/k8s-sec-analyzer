use anyhow::Result;
use clap::{Parser, Subcommand};
use remediation::{apply, cluster, netpol, rbac_fix};
use sqlx::postgres::PgPoolOptions;
use std::path::PathBuf;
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
    /// Apply generated remediations into the manifest working tree (does NOT commit).
    Apply {
        /// Manifest working tree directory (git repo).
        #[arg(long)]
        dir: PathBuf,
        /// Only apply remediations for this finding id (default: all).
        #[arg(long)]
        finding_id: Option<i64>,
        /// この risk_score 以上の finding の修正だけを対象にする（高リスク優先・ノイズ抑制）。
        #[arg(long)]
        min_score: Option<f32>,
        /// Show diffs without writing files.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// 修正済みマニフェストを実クラスタへ適用する（既定はドライラン）。
    ApplyCluster {
        /// Manifest working tree directory (git repo).
        #[arg(long)]
        dir: PathBuf,
        /// 本適用する（未指定なら --dry-run=client のみ）。本適用には commit 済みが必要。
        #[arg(long, default_value_t = false)]
        apply: bool,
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
        Command::Apply {
            dir,
            finding_id,
            min_score,
            dry_run,
        } => {
            let n = apply::apply_remediations(&pool, &dir, finding_id, min_score, dry_run).await?;
            info!("Apply: {} remediations processed", n);
        }
        Command::ApplyCluster { dir, apply } => {
            let out = cluster::apply_to_cluster(&dir, &[], apply)?;
            if !out.trim().is_empty() {
                println!("{}", out.trim());
            }
        }
    }

    Ok(())
}
