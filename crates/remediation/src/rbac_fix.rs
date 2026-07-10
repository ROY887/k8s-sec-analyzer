/// Excessive RBAC → ClusterRoleBinding demotion + minimal verb set proposal YAML.
use anyhow::Result;
use chrono::Utc;
use similar::{ChangeTag, TextDiff};
use sqlx::{PgPool, Row};

/// Generate RBAC remediation YAML for a given rule_id and role YAML.
pub fn generate_rbac_fix(rule_id: &str, original_yaml: &str) -> Result<(String, String)> {
    let original: serde_yaml::Value = serde_yaml::from_str(original_yaml)?;
    let mut fixed = original.clone();

    match rule_id {
        "RBAC-001" => {
            if let Some(rules) = fixed.get_mut("rules") {
                if let Some(rules_seq) = rules.as_sequence_mut() {
                    for rule in rules_seq.iter_mut() {
                        if let Some(verbs) = rule.get_mut("verbs") {
                            if let Some(verbs_seq) = verbs.as_sequence() {
                                if verbs_seq.iter().any(|v| v.as_str() == Some("*")) {
                                    *verbs = serde_yaml::to_value(vec!["get", "list", "watch"])?;
                                }
                            }
                        }
                    }
                }
            }
        }
        "RBAC-002" => {
            if let Some(kind) = fixed.get_mut("kind") {
                *kind = serde_yaml::Value::String("RoleBinding".to_string());
            }
        }
        "RBAC-003" => {
            if let Some(rules) = fixed.get_mut("rules") {
                if let Some(rules_seq) = rules.as_sequence_mut() {
                    for rule in rules_seq.iter_mut() {
                        if let Some(verbs) = rule.get_mut("verbs") {
                            if let Some(verbs_seq) = verbs.as_sequence() {
                                let filtered: Vec<serde_yaml::Value> = verbs_seq
                                    .iter()
                                    .filter(|v| {
                                        v.as_str() != Some("escalate") && v.as_str() != Some("bind")
                                    })
                                    .cloned()
                                    .collect();
                                *verbs = serde_yaml::Value::Sequence(filtered);
                            }
                        }
                    }
                }
            }
        }
        _ => {}
    }

    let fixed_yaml = serde_yaml::to_string(&fixed)?;
    let diff = compute_diff(original_yaml, &fixed_yaml);

    Ok((fixed_yaml, diff))
}

fn compute_diff(original: &str, fixed: &str) -> String {
    let diff = TextDiff::from_lines(original, fixed);
    let mut output = String::new();
    for change in diff.iter_all_changes() {
        let sign = match change.tag() {
            ChangeTag::Delete => "-",
            ChangeTag::Insert => "+",
            ChangeTag::Equal => " ",
        };
        output.push_str(&format!("{}{}", sign, change));
    }
    output
}

/// Generate RBAC remediations for all rbac-graph findings and insert into remediations table.
pub async fn generate_rbac_remediations(pool: &PgPool) -> Result<usize> {
    let findings = sqlx::query(
        "SELECT id, rule_id, resource_name, namespace FROM findings WHERE source = 'rbac-graph' AND rule_id IN ('RBAC-001', 'RBAC-002', 'RBAC-003')"
    )
    .fetch_all(pool)
    .await?;

    let mut count = 0usize;
    for finding in &findings {
        let id: i64 = finding.get("id");
        let rule_id: Option<String> = finding.get("rule_id");
        let rule_id = match rule_id {
            Some(r) => r,
            None => continue,
        };

        let role_name: Option<String> = finding.get("resource_name");
        let role_name = role_name.as_deref().unwrap_or("unknown-role");
        let namespace: Option<String> = finding.get("namespace");
        let namespace = namespace.as_deref().unwrap_or("default");

        let placeholder_yaml = format!(
            "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: {}\n  namespace: {}\nrules:\n- apiGroups: [\"*\"]\n  resources: [\"*\"]\n  verbs: [\"*\"]\n",
            role_name, namespace
        );

        let (fixed_yaml, diff_summary) = match generate_rbac_fix(&rule_id, &placeholder_yaml) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("Failed to generate fix for {}: {}", rule_id, e);
                continue;
            }
        };

        let remed_type = match rule_id.as_str() {
            "RBAC-002" => "rbac_downgrade",
            _ => "rbac_min_verbs",
        };

        sqlx::query(
            "INSERT INTO remediations (finding_id, remed_type, yaml_patch, diff_summary, generated_at) VALUES ($1, $2, $3, $4, $5)"
        )
        .bind(id)
        .bind(remed_type)
        .bind(&fixed_yaml)
        .bind(&diff_summary)
        .bind(Utc::now())
        .execute(pool)
        .await?;
        count += 1;
    }

    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rbac_fix_001_replaces_wildcard() {
        let yaml = "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: super-role\nrules:\n- apiGroups:\n  - '*'\n  resources:\n  - '*'\n  verbs:\n  - '*'\n";
        let (fixed, diff) = generate_rbac_fix("RBAC-001", yaml).unwrap();
        assert!(fixed.contains("get"), "Fixed YAML should contain 'get'");
        assert!(fixed.contains("list"), "Fixed YAML should contain 'list'");
        assert!(fixed.contains("watch"), "Fixed YAML should contain 'watch'");
        assert!(!diff.is_empty(), "Diff should not be empty");
    }

    #[test]
    fn rbac_fix_002_downgrade_to_rolebinding() {
        let yaml = "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nmetadata:\n  name: admin-binding\n";
        let (fixed, _diff) = generate_rbac_fix("RBAC-002", yaml).unwrap();
        assert!(fixed.contains("RoleBinding"), "Fixed YAML should contain RoleBinding");
        assert!(!fixed.contains("ClusterRoleBinding"), "Fixed YAML should not contain ClusterRoleBinding");
    }

    #[test]
    fn rbac_fix_003_removes_escalate_bind() {
        let yaml = "apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata:\n  name: escalator\nrules:\n- apiGroups:\n  - rbac.authorization.k8s.io\n  resources:\n  - clusterroles\n  verbs:\n  - get\n  - list\n  - escalate\n  - bind\n";
        let (fixed, _diff) = generate_rbac_fix("RBAC-003", yaml).unwrap();
        assert!(!fixed.contains("escalate"), "Fixed YAML should not contain 'escalate'");
        assert!(!fixed.contains("bind"), "Fixed YAML should not contain 'bind'");
        assert!(fixed.contains("get"), "Fixed YAML should retain 'get'");
    }
}
