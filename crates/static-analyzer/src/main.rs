mod db;
mod manifest;
mod rules;
mod wrappers;

use anyhow::Result;
use clap::{Parser, ValueEnum};
use manifest::load_manifests_from_dir;
use rules::{label, port, rbac, secret};
use sqlx::postgres::PgPoolOptions;
use std::path::PathBuf;
use tracing::info;

#[derive(Parser, Debug)]
#[command(name = "k8s-sec-analyzer", version, about = "Kubernetes security misconfiguration detector")]
struct Args {
    /// Manifest directory to scan
    #[arg(long)]
    manifests: Option<PathBuf>,

    /// Run Trivy scan
    #[arg(long, default_value_t = false)]
    trivy: bool,

    /// Run kube-bench scan
    #[arg(long, default_value_t = false)]
    kube_bench: bool,

    /// Output format
    #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
    output: OutputFormat,

    /// PostgreSQL connection URL
    #[arg(long, env = "DATABASE_URL")]
    db: Option<String>,

    /// Path to secret_patterns.toml (default: rules/secret_patterns.toml)
    #[arg(long, default_value = "rules/secret_patterns.toml")]
    secret_patterns: PathBuf,
}

#[derive(ValueEnum, Debug, Clone)]
enum OutputFormat {
    Json,
    Text,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt::init();
    let args = Args::parse();

    let pool = match &args.db {
        Some(url) => Some(
            PgPoolOptions::new()
                .max_connections(5)
                .connect(url)
                .await?,
        ),
        None => None,
    };

    let manifest_dir = args.manifests.as_deref();

    // Load manifests
    let resources = if let Some(dir) = manifest_dir {
        info!("Loading manifests from {:?}", dir);
        load_manifests_from_dir(dir)?
    } else {
        vec![]
    };
    info!("Loaded {} resources", resources.len());

    // Run Trivy
    if args.trivy {
        if let (Some(dir), Some(pool)) = (manifest_dir, &pool) {
            info!("Running Trivy scan...");
            let n = wrappers::trivy::run_trivy_scan(dir, pool).await?;
            info!("Trivy inserted {} findings", n);
        }
    }

    // Run kube-bench
    if args.kube_bench {
        if let Some(pool) = &pool {
            info!("Running kube-bench...");
            let n = wrappers::kubebench::run_kubebench(pool).await?;
            info!("kube-bench inserted {} findings", n);
        }
    }

    // Custom rules (require manifest + DB)
    if !resources.is_empty() {
        if let Some(pool) = &pool {
            // Secret patterns
            if args.secret_patterns.exists() {
                let patterns = secret::load_patterns(&args.secret_patterns)?;
                let n = secret::scan_secrets(&resources, &patterns, pool).await?;
                info!("Custom secret scan: {} findings", n);
            }

            // Port/NetworkPolicy
            let n = port::scan_port_policy(&resources, pool).await?;
            info!("Port policy scan: {} findings", n);

            // Label collision
            let n = label::scan_label_collisions(&resources, pool).await?;
            info!("Label collision scan: {} findings", n);

            // RBAC graph
            let n = rbac::scan_rbac(&resources, pool).await?;
            info!("RBAC graph scan: {} findings", n);
        } else {
            // No DB — print to stdout
            let label_findings = label::collect_label_findings(&resources);
            let port_findings = port::collect_port_findings(&resources);
            let rbac_findings = rbac::collect_rbac_findings(&resources);

            match args.output {
                OutputFormat::Json => {
                    let all = serde_json::json!({
                        "label_collision": label_findings.iter().map(|f| serde_json::json!({
                            "rule_id": f.rule_id,
                            "severity": f.severity,
                            "title": f.title,
                            "namespace": f.namespace,
                        })).collect::<Vec<_>>(),
                        "port_policy": port_findings.iter().map(|f| serde_json::json!({
                            "rule_id": f.rule_id,
                            "severity": f.severity,
                            "title": f.title,
                        })).collect::<Vec<_>>(),
                        "rbac": rbac_findings.iter().map(|f| serde_json::json!({
                            "rule_id": f.rule_id,
                            "severity": f.severity,
                            "description": f.description,
                        })).collect::<Vec<_>>(),
                    });
                    println!("{}", serde_json::to_string_pretty(&all)?);
                }
                OutputFormat::Text => {
                    for f in &label_findings {
                        println!("[{}] {} — {}", f.severity, f.rule_id.as_deref().unwrap_or("?"), f.title);
                    }
                    for f in &port_findings {
                        println!(
                            "[{}] {} — {}",
                            f.severity,
                            f.rule_id.as_deref().unwrap_or("?"),
                            f.title
                        );
                    }
                    for f in &rbac_findings {
                        println!("[{}] {} — {}", f.severity, f.rule_id, f.description);
                    }
                }
            }
        }
    }

    Ok(())
}
