/// [補完] Custom secret pattern detection — TOML rule extension.
use crate::db::{finding_exists, insert_finding, Finding};
use crate::manifest::K8sResource;
use anyhow::{Context, Result};
use regex::Regex;
use serde::Deserialize;
use sqlx::PgPool;
use std::path::Path;

#[derive(Debug, Deserialize, Clone)]
pub struct SecretPattern {
    pub id: String,
    pub description: String,
    pub env_key_regex: Option<String>,
    pub env_value_regex: Option<String>,
    pub severity: String,
}

#[derive(Debug, Deserialize)]
struct SecretPatternFile {
    #[serde(default)]
    patterns: Vec<SecretPattern>,
}

/// Load secret patterns from a TOML file.
pub fn load_patterns(path: &Path) -> Result<Vec<SecretPattern>> {
    let content =
        std::fs::read_to_string(path).with_context(|| format!("Failed to read {}", path.display()))?;
    let file: SecretPatternFile = toml::from_str(&content).context("Failed to parse secret_patterns.toml")?;
    Ok(file.patterns)
}

/// Scan resources for custom secret patterns and insert findings.
pub async fn scan_secrets(
    resources: &[K8sResource],
    patterns: &[SecretPattern],
    origins: &crate::manifest::OriginIndex,
    pool: &PgPool,
) -> Result<usize> {
    let compiled: Vec<(Option<Regex>, Option<Regex>, &SecretPattern)> = patterns
        .iter()
        .map(|p| {
            let key_re = p
                .env_key_regex
                .as_ref()
                .map(|r| Regex::new(r))
                .transpose()
                .with_context(|| format!("Invalid env_key_regex in pattern {}", p.id))?;
            let val_re = p
                .env_value_regex
                .as_ref()
                .map(|r| Regex::new(r))
                .transpose()
                .with_context(|| format!("Invalid env_value_regex in pattern {}", p.id))?;
            Ok((key_re, val_re, p))
        })
        .collect::<Result<Vec<_>>>()?;

    let mut count = 0usize;
    for resource in resources {
        let (containers, meta) = match resource {
            K8sResource::Pod(r) => {
                let containers = r.spec.as_ref().map(|s| s.containers.as_slice()).unwrap_or(&[]);
                (containers, &r.metadata)
            }
            K8sResource::Deployment(r) => {
                let containers = r
                    .spec
                    .as_ref()
                    .and_then(|s| s.template.as_ref())
                    .and_then(|t| t.spec.as_ref())
                    .map(|s| s.containers.as_slice())
                    .unwrap_or(&[]);
                (containers, &r.metadata)
            }
            K8sResource::DaemonSet(r) => {
                let containers = r
                    .spec
                    .as_ref()
                    .and_then(|s| s.template.as_ref())
                    .and_then(|t| t.spec.as_ref())
                    .map(|s| s.containers.as_slice())
                    .unwrap_or(&[]);
                (containers, &r.metadata)
            }
            K8sResource::StatefulSet(r) => {
                let containers = r
                    .spec
                    .as_ref()
                    .and_then(|s| s.template.as_ref())
                    .and_then(|t| t.spec.as_ref())
                    .map(|s| s.containers.as_slice())
                    .unwrap_or(&[]);
                (containers, &r.metadata)
            }
            _ => continue,
        };

        for container in containers {
            for env_var in &container.env {
                // Skip if env var uses secretKeyRef (handled by Trivy / correct usage)
                if env_var
                    .value_from
                    .as_ref()
                    .map(|vf| vf.secret_key_ref.is_some())
                    .unwrap_or(false)
                {
                    continue;
                }

                let value = env_var.value.as_deref().unwrap_or("");
                let name = &env_var.name;

                for (key_re, val_re, pattern) in &compiled {
                    let matched = match (key_re, val_re) {
                        (Some(kr), None) => kr.is_match(name),
                        (None, Some(vr)) => vr.is_match(value),
                        (Some(kr), Some(vr)) => kr.is_match(name) || vr.is_match(value),
                        (None, None) => false,
                    };

                    if !matched {
                        continue;
                    }

                    let resource_name = meta.name.as_deref();
                    let namespace = meta.namespace.as_deref();

                    // De-duplicate: skip if Trivy already reported the same key
                    if finding_exists(
                        pool,
                        "trivy",
                        &format!("ENV:{}", name),
                        resource_name,
                        namespace,
                    )
                    .await
                    .unwrap_or(false)
                    {
                        continue;
                    }

                    // Avoid inserting duplicate custom-secret findings
                    if finding_exists(
                        pool,
                        "custom-secret",
                        &pattern.id,
                        resource_name,
                        namespace,
                    )
                    .await
                    .unwrap_or(false)
                    {
                        continue;
                    }

                    let mut finding = Finding {
                        source: "custom-secret".to_string(),
                        severity: pattern.severity.to_uppercase(),
                        resource_kind: Some(resource_kind_name(resource).to_string()),
                        resource_name: resource_name.map(String::from),
                        namespace: namespace.map(String::from),
                        rule_id: Some(pattern.id.clone()),
                        title: format!(
                            "{}: env var '{}' matches pattern '{}'",
                            pattern.id, name, pattern.description
                        ),
                        detail: Some(serde_json::json!({
                            "env_key": name,
                            "env_value_redacted": if value.len() > 4 { &value[..4] } else { value },
                            "pattern_description": pattern.description,
                        })),
                        risk_score: None,
                        source_file: None,
                        doc_index: None,
                    };
                    finding.attach_origin(origins);
                    insert_finding(pool, &finding).await?;
                    count += 1;
                }
            }
        }
    }
    Ok(count)
}

fn resource_kind_name(r: &K8sResource) -> &'static str {
    match r {
        K8sResource::Pod(_) => "Pod",
        K8sResource::Deployment(_) => "Deployment",
        K8sResource::DaemonSet(_) => "DaemonSet",
        K8sResource::StatefulSet(_) => "StatefulSet",
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::parse_yaml_str;

    fn default_patterns() -> Vec<SecretPattern> {
        vec![
            SecretPattern {
                id: "SEC-001".to_string(),
                description: "汎用パスワードキー".to_string(),
                env_key_regex: Some("(?i)(password|passwd|pwd)".to_string()),
                env_value_regex: None,
                severity: "HIGH".to_string(),
            },
            SecretPattern {
                id: "SEC-002".to_string(),
                description: "カスタム認証情報キー".to_string(),
                env_key_regex: Some(
                    "(?i)(credential|secret|token|apikey|api_key)".to_string(),
                ),
                env_value_regex: None,
                severity: "MEDIUM".to_string(),
            },
            SecretPattern {
                id: "SEC-003".to_string(),
                description: "Base64 エンコード値の直書き".to_string(),
                env_key_regex: None,
                env_value_regex: Some(r"^[A-Za-z0-9+/]{20,}={0,2}$".to_string()),
                severity: "MEDIUM".to_string(),
            },
        ]
    }

    /// Helper: collect findings without DB (dry run mode).
    fn collect_findings_dry(
        resources: &[K8sResource],
        patterns: &[SecretPattern],
    ) -> Vec<(String, String)> {
        let compiled: Vec<(Option<Regex>, Option<Regex>, &SecretPattern)> = patterns
            .iter()
            .map(|p| {
                let key_re = p.env_key_regex.as_ref().map(|r| Regex::new(r).unwrap());
                let val_re = p.env_value_regex.as_ref().map(|r| Regex::new(r).unwrap());
                (key_re, val_re, p)
            })
            .collect();

        let mut findings = Vec::new();
        for resource in resources {
            let containers = match resource {
                K8sResource::Pod(r) => r.spec.as_ref().map(|s| s.containers.clone()).unwrap_or_default(),
                _ => continue,
            };
            for container in &containers {
                for env_var in &container.env {
                    if env_var.value_from.as_ref().map(|vf| vf.secret_key_ref.is_some()).unwrap_or(false) {
                        continue;
                    }
                    let value = env_var.value.as_deref().unwrap_or("");
                    let name = &env_var.name;
                    for (key_re, val_re, pattern) in &compiled {
                        let matched = match (key_re, val_re) {
                            (Some(kr), None) => kr.is_match(name),
                            (None, Some(vr)) => vr.is_match(value),
                            (Some(kr), Some(vr)) => kr.is_match(name) || vr.is_match(value),
                            (None, None) => false,
                        };
                        if matched {
                            findings.push((pattern.id.clone(), pattern.severity.clone()));
                        }
                    }
                }
            }
        }
        findings
    }

    /// SEC-T01: env: name: MY_APP_TOKEN value: secret123 → SEC-002 MEDIUM
    #[test]
    fn sec_t01_custom_token_key() {
        let yaml = r#"
apiVersion: v1
kind: Pod
metadata:
  name: test-pod
spec:
  containers:
  - name: app
    image: nginx
    env:
    - name: MY_APP_TOKEN
      value: secret123
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let patterns = default_patterns();
        let findings = collect_findings_dry(&resources, &patterns);
        assert!(
            findings.iter().any(|(id, _)| id == "SEC-002"),
            "Expected SEC-002 finding, got: {:?}",
            findings
        );
    }

    /// SEC-T02: valueFrom: secretKeyRef → 0 findings
    #[test]
    fn sec_t02_secret_key_ref_no_finding() {
        let yaml = r#"
apiVersion: v1
kind: Pod
metadata:
  name: test-pod
spec:
  containers:
  - name: app
    image: nginx
    env:
    - name: MY_TOKEN
      valueFrom:
        secretKeyRef:
          name: my-secret
          key: token
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let patterns = default_patterns();
        let findings = collect_findings_dry(&resources, &patterns);
        assert!(
            findings.is_empty(),
            "Expected 0 findings for secretKeyRef, got: {:?}",
            findings
        );
    }

    /// SEC-T03: Base64 value直書き → SEC-003 MEDIUM
    #[test]
    fn sec_t03_base64_value() {
        let yaml = r#"
apiVersion: v1
kind: Pod
metadata:
  name: test-pod
spec:
  containers:
  - name: app
    image: nginx
    env:
    - name: CONFIG_DATA
      value: dGVzdHZhbHVldGVzdHZhbHVl
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let patterns = default_patterns();
        let findings = collect_findings_dry(&resources, &patterns);
        assert!(
            findings.iter().any(|(id, _)| id == "SEC-003"),
            "Expected SEC-003 finding for Base64 value, got: {:?}",
            findings
        );
    }
}
