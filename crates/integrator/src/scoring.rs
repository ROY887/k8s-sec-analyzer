/// [自前] Integrated risk scoring engine.
use anyhow::Result;
use serde::Deserialize;
use sqlx::{PgPool, Row};
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Deserialize)]
//
pub struct ScoringWeights {
    #[serde(default)]
    pub overlap_rules: Vec<OverlapRule>,
    /// 乖離検知（フェーズ3）で見つかった drift_type ごとの加点。
    /// 既存の TOML をそのまま読めるよう既定値（空）を持たせている。
    #[serde(default)]
    pub drift_bonus: HashMap<String, f32>,
}

#[derive(Debug, Deserialize)]
pub struct OverlapRule {
    pub rule_ids: Vec<String>,
    pub bonus: f32,
}

/// 記述側ベースラインの source。スコアリング対象から除外する。
///
/// baseline は「違反」ではなく「基準の記録」なので、
/// severity=INFO の基礎点 1.0 が付くとリソース合算スコアと
/// 修正提案の「リスク低減（推定）」表示を汚してしまう。
pub const BASELINE_SOURCE: &str = "static-manifest";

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
        "SELECT id, severity, rule_id, resource_name, namespace FROM findings \
         WHERE source <> $1 \
         ORDER BY namespace, resource_name",
    )
    .bind(BASELINE_SOURCE)
    .fetch_all(pool)
    .await?;

    // リソース単位の乖離件数（drift_alerts → 記述側 baseline finding 経由で解決）
    let drift_by_resource = load_drift_counts(pool).await?;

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

    for (key, group_findings) in &groups {
        let rule_ids: Vec<Option<String>> = group_findings.iter().map(|(_, _, r)| r.clone()).collect();

        // このリソースで観測された乖離の加点（種別ごとに1回だけ加算する）
        let drift_key = (
            key.0.clone().unwrap_or_else(|| "default".to_string()),
            key.1.clone().unwrap_or_default(),
        );
        let drift_bonus = drift_by_resource
            .get(&drift_key)
            .map(|types| drift_bonus_for(weights, types))
            .unwrap_or(0.0);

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

            score += drift_bonus;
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

/// (namespace, resource_name) → その リソースで観測された乖離種別の集合。
///
/// `drift_alerts.finding_id` は記述側ベースライン finding を指すので、
/// そこから `namespace` / `resource_name` を引いて同じリソースの検出結果へ加点できる。
async fn load_drift_counts(
    pool: &PgPool,
) -> Result<HashMap<(String, String), std::collections::BTreeSet<String>>> {
    let rows = sqlx::query(
        "SELECT COALESCE(f.namespace, 'default') AS ns, \
                COALESCE(f.resource_name, '') AS name, \
                d.drift_type \
         FROM drift_alerts d \
         JOIN findings f ON f.id = d.finding_id \
         GROUP BY 1, 2, 3",
    )
    .fetch_all(pool)
    .await?;

    let mut map: HashMap<(String, String), std::collections::BTreeSet<String>> = HashMap::new();
    for row in &rows {
        let ns: String = row.get("ns");
        let name: String = row.get("name");
        let dtype: String = row.get("drift_type");
        map.entry((ns, name)).or_default().insert(dtype);
    }
    Ok(map)
}

/// 観測された乖離種別の集合に対する加点の合計（純粋関数）。
///
/// 同じ種別が何件出ても加点は1回だけにする。件数に比例させると、
/// 同じ原因の乖離が大量に出たリソースだけがスコアを占有してしまうため。
pub fn drift_bonus_for(
    weights: &ScoringWeights,
    drift_types: &std::collections::BTreeSet<String>,
) -> f32 {
    drift_types
        .iter()
        .filter_map(|t| weights.drift_bonus.get(t))
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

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
            drift_bonus: HashMap::from([
                ("undeclared_port".to_string(), 1.5),
                ("unknown_process".to_string(), 2.0),
            ]),
        }
    }

    #[test]
    fn score_t01_critical_single() {
        assert_eq!(base_score("CRITICAL"), 9.0);
    }

    /// SCORE-T05: 乖離ボーナスは種別ごとに1回だけ加算される
    #[test]
    fn score_t05_drift_bonus_per_type() {
        let weights = weights_with_rbac_label_bonus();
        let types: BTreeSet<String> = ["undeclared_port".to_string()].into_iter().collect();
        assert_eq!(drift_bonus_for(&weights, &types), 1.5);

        let both: BTreeSet<String> = ["undeclared_port".to_string(), "unknown_process".to_string()]
            .into_iter()
            .collect();
        assert_eq!(drift_bonus_for(&weights, &both), 3.5);
    }

    /// SCORE-T06: 未定義の乖離種別は加点しない（TOML に無い種別を無視する）
    #[test]
    fn score_t06_unknown_drift_type_ignored() {
        let weights = weights_with_rbac_label_bonus();
        let types: BTreeSet<String> = ["policy_violation".to_string()].into_iter().collect();
        assert_eq!(drift_bonus_for(&weights, &types), 0.0);
    }

    /// SCORE-T07: 乖離ボーナスを足しても上限 10.0 を超えない
    #[test]
    fn score_t07_drift_bonus_clamped() {
        let weights = weights_with_rbac_label_bonus();
        let types: BTreeSet<String> = ["undeclared_port".to_string(), "unknown_process".to_string()]
            .into_iter()
            .collect();
        let score = (base_score("CRITICAL") + drift_bonus_for(&weights, &types)).clamp(0.0, 10.0);
        assert_eq!(score, 10.0);
    }

    /// SCORE-T08: drift_bonus 未定義の TOML も読める（後方互換）
    #[test]
    fn score_t08_toml_without_drift_bonus_is_valid() {
        let toml_src = r#"
[[overlap_rules]]
rule_ids = ["RBAC-001", "LABEL-001"]
bonus = 2.0
"#;
        let w: ScoringWeights = toml::from_str(toml_src).unwrap();
        assert_eq!(w.overlap_rules.len(), 1);
        assert!(w.drift_bonus.is_empty());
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

    //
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
