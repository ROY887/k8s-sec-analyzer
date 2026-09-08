mod db;
mod manifest;
mod rules;
mod wrappers;

use anyhow::Result;
use clap::{Parser, ValueEnum};
use manifest::{build_origin_index, collect_images, load_manifests_with_origin, resources_only};
use rules::{baseline, label, port, rbac, secret};
use sqlx::postgres::PgPoolOptions;
use std::path::PathBuf;
use tracing::info;

#[derive(Parser, Debug)]
#[command(name = "k8s-sec-analyzer", version, about = "Kubernetes security misconfiguration detector")]
struct Args {
    /// Manifest directory to scan
    #[arg(long)]
    manifests: Option<PathBuf>,  /// --manifest に path を指定するときの受け皿



    /// Trivy scan
    #[arg(long, default_value_t = false)]
    trivy: bool,

    /// kube-bench scan
    #[arg(long, default_value_t = false)]
    kube_bench: bool,

    /// 制御プレーンのバージョン → 既知 CVE 照合（kubectl 経由でクラスタに接続）
    #[arg(long, default_value_t = false)]
    control_plane: bool,

    /// Path to k8s_cve.toml (制御プレーン診断用の CVE 表)
    #[arg(long, default_value = "rules/k8s_cve.toml")]
    cve_table: PathBuf,

    /// マニフェスト由来のコンテナイメージを trivy image で脆弱性スキャン（マルウェア解析ではない）
    #[arg(long, default_value_t = false)]
    image_scan: bool,

    /// Output format
    #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
    output: OutputFormat,

    /// PostgreSQL connection URL
    #[arg(long, env = "DATABASE_URL")]
    db: Option<String>,

    /// Path to secret_patterns.toml (default: rules/secret_patterns.toml)
    #[arg(long, default_value = "rules/secret_patterns.toml")]
    secret_patterns: PathBuf,

    /// 乖離検知（フェーズ3）が参照する「記述側ベースライン」を findings へ記録する。
    /// これが無いと乖離判定の対象が存在しなくなるため、既定で有効。
    #[arg(long, default_value_t = true)]
    baseline: bool,

    /// Path to process_baseline.toml（unknown_process 判定用の想定プロセス表）
    #[arg(long, default_value = "rules/process_baseline.toml")]
    process_baseline: PathBuf,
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

    // Load manifests (with file provenance)
    let loaded = if let Some(dir) = manifest_dir {
        info!("Loading manifests from {:?}", dir);
        load_manifests_with_origin(dir)?
    } else {
        vec![]
    };
    let resources = resources_only(&loaded);
    let origins = build_origin_index(&loaded);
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

    // 制御プレーン診断: バージョン → CVE 照合
    if args.control_plane {
        if let Some(pool) = &pool {
            info!("Running control-plane version → CVE check...");
            match wrappers::version_cve::run_version_cve(&args.cve_table, pool).await {
                Ok(n) => info!("control-plane CVE check inserted {} findings", n),
                Err(e) => tracing::warn!("control-plane CVE check skipped: {}", e),
            }
        }
    }

    // イメージ検査: マニフェスト由来のイメージを trivy image でスキャン
    if args.image_scan {
        if let Some(pool) = &pool {
            let images = collect_images(&resources);
            info!("Scanning {} unique image(s) with trivy image...", images.len());
            let mut total = 0usize;
            for image in &images {
                match wrappers::trivy::run_trivy_image_scan(image, pool).await {
                    Ok(n) => total += n,
                    Err(e) => tracing::warn!("trivy image scan failed for {}: {}", image, e),
                }
            }
            info!("trivy image inserted {} vulnerability findings", total);
        }
    }

    // Custom rules (require manifest + DB)
    if !resources.is_empty() {
        if let Some(pool) = &pool {
            // Secret patterns
            if args.secret_patterns.exists() {
                let patterns = secret::load_patterns(&args.secret_patterns)?;
                let n = secret::scan_secrets(&resources, &patterns, &origins, pool).await?;
                info!("Custom secret scan: {} findings", n);
            }

            // Port/NetworkPolicy
            let n = port::scan_port_policy(&resources, &origins, pool).await?;
            info!("Port policy scan: {} findings", n);

            // Label collision
            let n = label::scan_label_collisions(&resources, &origins, pool).await?;
            info!("Label collision scan: {} findings", n);

            // RBAC graph
            let n = rbac::scan_rbac(&resources, &origins, pool).await?;
            info!("RBAC graph scan: {} findings", n);

            // 記述側ベースライン（乖離検知の前提。違反ではなく基準の記録）
            if args.baseline {
                let procs = baseline::load_process_baseline(&args.process_baseline)?;
                let n = baseline::scan_baseline(&resources, &origins, &procs, pool).await?;
                info!("Declared baseline: {} records (severity=INFO, 検出件数には含めない)", n);
            }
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
