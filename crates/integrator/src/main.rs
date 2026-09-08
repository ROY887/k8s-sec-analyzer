mod drift;
mod scoring;
mod vcs;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};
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

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
enum DriftKind {
    All,
    UndeclaredPort,
    UnknownProcess,
    PolicyViolation,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// 乖離検知（記述側ベースライン × 実挙動の差集合）
    Drift {
        /// 検知する乖離の種別
        #[arg(long, value_enum, default_value_t = DriftKind::All)]
        r#type: DriftKind,
    },

    Score {
       
        #[arg(long, default_value = "rules/scoring_weights.toml")]
        weights: PathBuf,
    },
    /// Run both drift detection and scoring
    All {
        #[arg(long, default_value = "rules/scoring_weights.toml")]
        weights: PathBuf,
    },

    /// Fork a new feature-line branch in the manifest working tree (＝セッションを fork).
    Fork {
        #[arg(long)]
        dir: PathBuf,
        /// New branch name.
        name: String,
    },
    /// Record the current HEAD as a checkpoint (run AFTER you git commit).
    Checkpoint {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        label: Option<String>,
    },
    /// List checkpoints of a session (branch).
    Log {
        /// Session (branch) name.
        session: String,
    },
    /// Revert a session to a past checkpoint (restores working tree; you then git commit).
    Revert {
        #[arg(long)]
        dir: PathBuf,
        /// Session (branch) name.
        session: String,
        /// Checkpoint id / SHA prefix / label to revert to.
        target: String,
    },
}

/// 乖離検知を実行し、種別ごとの件数と未解決イベント数を表示する。
async fn run_drift(pool: &sqlx::PgPool, kind: DriftKind) -> Result<()> {
    match kind {
        DriftKind::All => {
            let c = drift::detect_all(pool).await?;
            info!(
                "乖離検知: 合計 {} 件（undeclared_port={} / unknown_process={} / policy_violation={}）",
                c.total(),
                c.undeclared_port,
                c.unknown_process,
                c.policy_violation
            );
            if c.unresolved_events > 0 {
                tracing::warn!(
                    "記述側ベースラインが見つからず判定対象外になった観測イベント: {} 件。\
                     static-analyzer を --baseline 有効で実行し、対象マニフェストを読み込ませてください。",
                    c.unresolved_events
                );
            }
        }
        DriftKind::UndeclaredPort => {
            let n = drift::detect_undeclared_ports(pool).await?;
            info!("乖離検知: undeclared_port {} 件", n);
        }
        DriftKind::UnknownProcess => {
            let n = drift::detect_unknown_processes(pool).await?;
            info!("乖離検知: unknown_process {} 件", n);
        }
        DriftKind::PolicyViolation => {
            let n = drift::detect_policy_violations(pool).await?;
            info!("乖離検知: policy_violation {} 件", n);
        }
    }
    Ok(())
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
        Command::Drift { r#type } => {
            run_drift(&pool, r#type).await?;
        }
        Command::Score { weights } => {
            let w = scoring::load_scoring_weights(&weights)?;
            let n = scoring::run_scoring(&pool, &w).await?;
            info!("Scoring: {} findings updated", n);
        }
        Command::All { weights } => {
            run_drift(&pool, DriftKind::All).await?;
            let w = scoring::load_scoring_weights(&weights)?;
            let m = scoring::run_scoring(&pool, &w).await?;
            info!("Scoring: {} findings updated", m);
        }
        Command::Fork { dir, name } => {
            vcs::fork(&dir, &name)?;
            info!("Forked feature line '{}' from current branch", name);
        }
        Command::Checkpoint { dir, label } => {
            let id = vcs::record_checkpoint(&pool, &dir, label.as_deref()).await?;
            let sha = vcs::head_sha(&dir)?;
            info!("Checkpoint #{} recorded at {} on '{}'", id, &sha[..sha.len().min(8)], vcs::current_branch(&dir)?);
        }
        Command::Log { session } => {
            let cps = vcs::list_checkpoints(&pool, &session).await?;
            if cps.is_empty() {
                println!("session '{}' にチェックポイントはありません", session);
            }
            for c in &cps {
                println!(
                    "#{:<4} {} {}",
                    c.id,
                    &c.git_sha[..c.git_sha.len().min(8)],
                    c.label.as_deref().unwrap_or("")
                );
            }
        }
        Command::Revert {
            dir,
            session,
            target,
        } => {
            let sha = vcs::revert(&pool, &dir, &session, &target).await?;
            println!(
                "✅ '{}' の作業ツリーを {} の地点へ復元しました（他ブランチは無影響）。",
                session,
                &sha[..sha.len().min(8)]
            );
            println!("内容を確認のうえ commit してください:");
            println!("    cd {}", dir.display());
            println!("    git add -A && git commit -m \"revert {} to {}\"", session, &sha[..sha.len().min(8)]);
            println!("その後、解析状態も確定するには:  integrator checkpoint --dir {} --label \"revert to {}\"", dir.display(), target);
        }
    }

    Ok(())
}
