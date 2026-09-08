/// [委託] Trivy CLI wrapper — manifest scan + DB storage.
use crate::db::{insert_finding, Finding};
use anyhow::{Context, Result};
use serde::Deserialize;
use sqlx::PgPool;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Deserialize)]
struct TrivyReport {
    #[serde(rename = "Results", default)]
    results: Vec<TrivyResult>,
}

#[derive(Debug, Deserialize)]
struct TrivyResult {
    #[serde(rename = "Target")]
    target: Option<String>,
    #[serde(rename = "Misconfigurations", default)]
    misconfigurations: Vec<TrivyMisconfig>,
    #[serde(rename = "Secrets", default)]
    secrets: Vec<TrivySecret>,
    #[serde(rename = "Vulnerabilities", default)]
    vulnerabilities: Vec<TrivyVuln>,
}

#[derive(Debug, Deserialize)]
struct TrivyVuln {
    #[serde(rename = "VulnerabilityID")]
    vulnerability_id: Option<String>,
    #[serde(rename = "PkgName")]
    pkg_name: Option<String>,
    #[serde(rename = "InstalledVersion")]
    installed_version: Option<String>,
    #[serde(rename = "FixedVersion")]
    fixed_version: Option<String>,
    #[serde(rename = "Severity")]
    severity: Option<String>,
    #[serde(rename = "Title")]
    title: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TrivyMisconfig {
    #[serde(rename = "ID")]
    id: Option<String>,
    #[serde(rename = "Title")]
    title: Option<String>,
    #[serde(rename = "Severity")]
    severity: Option<String>,
    #[serde(rename = "Description")]
    description: Option<String>,
    #[serde(rename = "Message")]
    message: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TrivySecret {
    #[serde(rename = "RuleID")]
    rule_id: Option<String>,
    #[serde(rename = "Title")]
    title: Option<String>,
    #[serde(rename = "Severity")]
    severity: Option<String>,
}

/// Run `trivy fs --scanners misconfig,secret --format json <dir>` and insert results.
pub async fn run_trivy_scan(manifest_dir: &Path, pool: &PgPool) -> Result<usize> {
    let output = Command::new("trivy")
        .args([
            "fs",
            "--scanners",
            "misconfig,secret",
            "--format",
            "json",
            "--quiet",
            manifest_dir
                .to_str()
                .context("Invalid manifest directory path")?,
        ])
        .output()
        .context("Failed to execute trivy — is it installed?")?;

    if !output.status.success() && output.stdout.is_empty() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("trivy exited with error: {}", stderr);
    }

    let report: TrivyReport =
        serde_json::from_slice(&output.stdout).context("Failed to parse trivy JSON output")?;

    let mut count = 0usize;
    for result in &report.results {
        let target = result.target.as_deref().unwrap_or("");

        for mc in &result.misconfigurations {
            let title = mc
                .title
                .as_deref()
                .or(mc.message.as_deref())
                .unwrap_or("Unknown")
                .to_string();
            let finding = Finding {
                source: "trivy".to_string(),
                severity: mc
                    .severity
                    .as_deref()
                    .unwrap_or("UNKNOWN")
                    .to_uppercase(),
                resource_kind: None,
                resource_name: Some(target.to_string()),
                namespace: None,
                rule_id: mc.id.clone(),
                title,
                detail: mc
                    .description
                    .as_ref()
                    .map(|d| serde_json::json!({ "description": d })),
                risk_score: None,
                source_file: None,
                doc_index: None,
            };
            insert_finding(pool, &finding).await?;
            count += 1;
        }

        for secret in &result.secrets {
            let title = secret
                .title
                .as_deref()
                .unwrap_or("Secret detected")
                .to_string();
            let finding = Finding {
                source: "trivy".to_string(),
                severity: secret
                    .severity
                    .as_deref()
                    .unwrap_or("HIGH")
                    .to_uppercase(),
                resource_kind: None,
                resource_name: Some(target.to_string()),
                namespace: None,
                rule_id: secret.rule_id.clone(),
                title,
                detail: None,
                risk_score: None,
                source_file: None,
                doc_index: None,
            };
            insert_finding(pool, &finding).await?;
            count += 1;
        }
    }

    Ok(count)
}

/// `trivy image --scanners vuln --format json <image>` を実行し、脆弱性 findings を格納する。
///
/// 注意: これはイメージの**脆弱性スキャン**であり、署名ベースのマルウェア/AV 解析ではない。
pub async fn run_trivy_image_scan(image: &str, pool: &PgPool) -> Result<usize> {
    let output = Command::new("trivy")
        .args([
            "image",
            "--scanners",
            "vuln",
            "--format",
            "json",
            "--quiet",
            image,
        ])
        .output()
        .context("Failed to execute trivy — is it installed?")?;

    if !output.status.success() && output.stdout.is_empty() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("trivy image exited with error: {}", stderr);
    }

    let report: TrivyReport =
        serde_json::from_slice(&output.stdout).context("Failed to parse trivy image JSON output")?;

    let mut count = 0usize;
    for result in &report.results {
        for v in &result.vulnerabilities {
            let vid = v.vulnerability_id.as_deref().unwrap_or("UNKNOWN");
            let pkg = v.pkg_name.as_deref().unwrap_or("");
            let title = match v.title.as_deref() {
                Some(t) if !t.is_empty() => format!("{vid}: {t}"),
                _ => format!("{vid} in {pkg}"),
            };
            let finding = Finding {
                source: "trivy-image".to_string(),
                severity: v.severity.as_deref().unwrap_or("UNKNOWN").to_uppercase(),
                resource_kind: Some("Image".to_string()),
                resource_name: Some(image.to_string()),
                namespace: None,
                rule_id: v.vulnerability_id.clone(),
                title,
                detail: Some(serde_json::json!({
                    "package": pkg,
                    "installed_version": v.installed_version,
                    "fixed_version": v.fixed_version,
                })),
                risk_score: None,
                source_file: None,
                doc_index: None,
            };
            insert_finding(pool, &finding).await?;
            count += 1;
        }
    }

    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_trivy_report_deserialization() {
        let json = r#"{
            "Results": [
                {
                    "Target": "test/privileged_pod.yaml",
                    "Misconfigurations": [
                        {
                            "ID": "KSV001",
                            "Title": "Process can elevate its own privileges",
                            "Severity": "MEDIUM",
                            "Description": "A program inside the container can elevate its own privileges."
                        }
                    ]
                }
            ]
        }"#;
        let report: TrivyReport = serde_json::from_str(json).unwrap();
        assert_eq!(report.results.len(), 1);
        assert_eq!(report.results[0].misconfigurations.len(), 1);
        assert_eq!(
            report.results[0].misconfigurations[0].severity.as_deref(),
            Some("MEDIUM")
        );
    }

    #[test]
    fn test_trivy_image_vuln_deserialization() {
        let json = r#"{
            "Results": [
                {
                    "Target": "nginx:1.20 (debian 11)",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2021-3711",
                            "PkgName": "libssl1.1",
                            "InstalledVersion": "1.1.1k-1",
                            "FixedVersion": "1.1.1l-1",
                            "Severity": "CRITICAL",
                            "Title": "openssl: SM2 Decryption Buffer Overflow"
                        }
                    ]
                }
            ]
        }"#;
        let report: TrivyReport = serde_json::from_str(json).unwrap();
        assert_eq!(report.results[0].vulnerabilities.len(), 1);
        assert_eq!(
            report.results[0].vulnerabilities[0].severity.as_deref(),
            Some("CRITICAL")
        );
    }

    #[cfg(feature = "integration")]
    #[tokio::test]
    async fn test_trivy_scan_privileged_pod() {
        let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
        let pool = sqlx::PgPool::connect(&database_url).await.unwrap();
        let testdata = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/bad");
        let count = run_trivy_scan(&testdata, &pool).await.unwrap();
        assert!(count >= 1, "Expected at least one CRITICAL finding");
    }
}
