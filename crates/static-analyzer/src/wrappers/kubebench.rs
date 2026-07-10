/// [委託] kube-bench wrapper — CIS Benchmark check results + DB storage.
use crate::db::{insert_finding, Finding};
use anyhow::{Context, Result};
use serde::Deserialize;
use sqlx::PgPool;
use std::process::Command;

#[derive(Debug, Deserialize)]
struct KubeBenchReport {
    #[serde(rename = "Controls", default)]
    controls: Vec<KubeBenchControl>,
}

#[derive(Debug, Deserialize)]
struct KubeBenchControl {
    id: Option<String>,
    #[serde(rename = "Tests", default)]
    tests: Vec<KubeBenchTest>,
}

#[derive(Debug, Deserialize)]
struct KubeBenchTest {
    section: Option<String>,
    #[serde(rename = "Results", default)]
    results: Vec<KubeBenchResult>,
}

#[derive(Debug, Deserialize)]
struct KubeBenchResult {
    status: Option<String>,
    #[serde(rename = "test_number")]
    test_number: Option<String>,
    #[serde(rename = "test_desc")]
    test_desc: Option<String>,
    scored: Option<bool>,
}

/// Run `kube-bench --json` and insert FAIL results into the findings table.
pub async fn run_kubebench(pool: &PgPool) -> Result<usize> {
    let output = Command::new("kube-bench")
        .arg("--json")
        .output()
        .context("Failed to execute kube-bench — is it installed?")?;

    if !output.status.success() && output.stdout.is_empty() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("kube-bench exited with error: {}", stderr);
    }

    let report: KubeBenchReport =
        serde_json::from_slice(&output.stdout).context("Failed to parse kube-bench JSON output")?;

    let mut count = 0usize;
    for control in &report.controls {
        let control_id = control.id.as_deref().unwrap_or("");
        for test in &control.tests {
            let section = test.section.as_deref().unwrap_or("");
            let rule_id = format!("{}.{}", control_id, section);
            for result in &test.results {
                if result.status.as_deref() != Some("FAIL") {
                    continue;
                }
                let title = result
                    .test_desc
                    .as_deref()
                    .unwrap_or("CIS check failed")
                    .to_string();
                let finding = Finding {
                    source: "kube-bench".to_string(),
                    severity: "HIGH".to_string(),
                    resource_kind: None,
                    resource_name: None,
                    namespace: None,
                    rule_id: Some(rule_id.clone()),
                    title,
                    detail: result
                        .test_number
                        .as_ref()
                        .map(|n| serde_json::json!({ "test_number": n })),
                    risk_score: None,
                };
                insert_finding(pool, &finding).await?;
                count += 1;
            }
        }
    }

    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_kubebench_deserialization() {
        let json = r#"{
            "Controls": [
                {
                    "id": "1",
                    "Tests": [
                        {
                            "section": "1.1",
                            "Results": [
                                {
                                    "status": "FAIL",
                                    "test_number": "1.1.1",
                                    "test_desc": "Ensure that the API server pod specification file permissions are set to 644 or more restrictive"
                                }
                            ]
                        }
                    ]
                }
            ]
        }"#;
        let report: KubeBenchReport = serde_json::from_str(json).unwrap();
        assert_eq!(report.controls.len(), 1);
        assert_eq!(
            report.controls[0].tests[0].results[0].status.as_deref(),
            Some("FAIL")
        );
    }

    #[cfg(feature = "integration")]
    #[tokio::test]
    async fn test_kubebench_integration() {
        let database_url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
        let pool = sqlx::PgPool::connect(&database_url).await.unwrap();
        let count = run_kubebench(&pool).await.unwrap();
        println!("kube-bench inserted {} findings", count);
    }
}
