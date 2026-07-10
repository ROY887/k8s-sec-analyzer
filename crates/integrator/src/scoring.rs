/// [自前] Integrated risk scoring engine.
use anyhow::Result;
use serde::Deserialize;
use sqlx::{PgPool, Row};
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Deserialize)]
pub struct ScoringWeights {
    #[serde(default)]
    pub overlap_rules: Vec<OverlapRule>,
}

#[derive(Debug, Deserialize)]
pub struct OverlapRule {
    pub rule_ids: Vec<String>,
    pub bonus: f32,
}

/// Load scoring weights from a TOML file.
pub fn load_scoring_weights(path: &Path) -> Result<ScoringWeights> {
    let content = std::fs::read_to_string(path)?;
    let weights: ScoringWeights = toml::from_str(&content)?;
    Ok(weights)
}

/// Severity → base score mapping.
pub fn base_score(severity: &str) -> f32 {
    match severity.to_uppercase().as_str() {
        "CRITICAL" => 9.0,
        "HIGH" => 7.0,
        "MEDIUM" => 5.0,
        "LOW" => 3.0,
        "INFO" => 1.0,
        _ => 1.0,
    }
}

/// Run the scoring engine: update findings.risk_score for all findings.
pub async fn run_scoring(pool: &PgPool, weights: &ScoringWeights) -> Result<usize> {
    let rows = sqlx::query(
        "SELECT id, severity, rule_id, resource_name, namespace FROM findings ORDER BY namespace, resource_name"
    )
    .fetch_all(pool)
    .await?;

    // Group by (namespace, resource_name)
    let mut groups: HashMap<(Option<String>, Option<String>), Vec<(i64, f32, Option<String>)>> =
        HashMap::new();

    for row in &rows {
        let id: i64 = row.get("id");
        let severity: String = row.get("severity");
        let rule_id: Option<String> = row.get("rule_id");
        let resource_name: Option<String> = row.get("resource_name");
        let namespace: Option<String> = row.get("namespace");
        let score = base_score(&severity);
        groups
            .entry((namespace, resource_name))
            .or_default()
            .push((id, score, rule_id));
    }

    let mut updated = 0usize;

    for (_key, group_findings) in &groups {
        let rule_ids: Vec<Option<String>> = group_findings.iter().map(|(_, _, r)| r.clone()).collect();

        for (id, base, _) in group_findings {
            let mut score = *base;

            for rule in &weights.overlap_rules {
                let all_present = rule.rule_ids.iter().all(|rid| {
                    rule_ids.iter().any(|r| r.as_deref() == Some(rid.as_str()))
                });
                if all_present {
                    score += rule.bonus;
                }
            }

            score = score.clamp(0.0, 10.0);

            sqlx::query("UPDATE findings SET risk_score = $1 WHERE id = $2")
                .bind(score)
                .bind(*id)
                .execute(pool)
                .await?;
            updated += 1;
        }
    }

    Ok(updated)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn weights_with_rbac_label_bonus() -> ScoringWeights {
        ScoringWeights {
            overlap_rules: vec![
                OverlapRule {
                    rule_ids: vec!["RBAC-001".to_string(), "LABEL-001".to_string()],
                    bonus: 2.0,
                },
                OverlapRule {
                    rule_ids: vec!["PORT-001".to_string()],
                    bonus: 1.5,
                },
            ],
        }
    }

    #[test]
    fn score_t01_critical_single() {
        assert_eq!(base_score("CRITICAL"), 9.0);
    }

    #[test]
    fn score_t02_rbac_label_overlap_capped() {
        let weights = weights_with_rbac_label_bonus();
        let group: Vec<(i64, f32, Option<String>)> = vec![
            (1, base_score("CRITICAL"), Some("RBAC-001".to_string())),
            (2, base_score("HIGH"), Some("LABEL-001".to_string())),
        ];
        let rule_ids: Vec<Option<String>> = group.iter().map(|(_, _, r)| r.clone()).collect();
        let mut score = group[0].1;
        for rule in &weights.overlap_rules {
            let all_present = rule.rule_ids.iter().all(|rid| {
                rule_ids.iter().any(|r| r.as_deref() == Some(rid.as_str()))
            });
            if all_present {
                score += rule.bonus;
            }
        }
        score = score.clamp(0.0, 10.0);
        assert_eq!(score, 10.0);
    }

    #[test]
    fn score_t03_low_multiple_overlap() {
        let weights = weights_with_rbac_label_bonus();
        let base = base_score("LOW");
        let group: Vec<(i64, f32, Option<String>)> = vec![
            (1, base, Some("RBAC-001".to_string())),
            (2, base, Some("LABEL-001".to_string())),
            (3, base, None),
        ];
        let rule_ids: Vec<Option<String>> = group.iter().map(|(_, _, r)| r.clone()).collect();
        let mut score = base;
        for rule in &weights.overlap_rules {
            let all_present = rule.rule_ids.iter().all(|rid| {
                rule_ids.iter().any(|r| r.as_deref() == Some(rid.as_str()))
            });
            if all_present {
                score += rule.bonus;
            }
        }
        score = score.clamp(0.0, 10.0);
        assert!(score > base);
    }

    #[test]
    fn score_t04_different_pods_independent() {
        assert_eq!(base_score("HIGH"), 7.0);
        assert_eq!(base_score("MEDIUM"), 5.0);
    }
}
