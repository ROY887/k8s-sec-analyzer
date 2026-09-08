/// [自前] 承認された修正提案を作業ツリーへ書き戻す（commit はユーザーが行う）。
use anyhow::{anyhow, Result};
use similar::{ChangeTag, TextDiff};
use sqlx::{PgPool, Row};
use std::cmp::Ordering;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// 適用対象の1件（remediation + 由来 finding のスコア/リソース情報）。
#[derive(Debug, Clone)]
pub struct ApplyTarget {
    pub rid: i64,
    pub remed_type: String,
    pub yaml_patch: String,
    pub source_file: Option<String>,
    pub doc_index: Option<i32>,
    pub resource_name: Option<String>,
    pub namespace: Option<String>,
    pub risk_score: Option<f32>,
}

/// スコア駆動の適用計画（純粋関数・DB 非依存）。
///
/// 1. `min_score` 指定時は、その値未満（およびスコア無し）の対象を除外＝高リスクのみ提案（ノイズ抑制）。
/// 2. **リソース単位の合算スコア**（同一 namespace/resource_name の risk_score 合計）が大きい順に並べる。
///    共起ボーナスでスコアが1リソースに集中するため、合算最大のリソースを先に直すとリスク削減効果が最大。
/// 3. 同一リソース内は finding のスコア降順、最後に rid 昇順で安定化。
pub fn plan_apply_order(mut targets: Vec<ApplyTarget>, min_score: Option<f32>) -> Vec<ApplyTarget> {
    if let Some(min) = min_score {
        targets.retain(|t| t.risk_score.map(|s| s >= min).unwrap_or(false));
    }

    // リソース（namespace, resource_name）ごとの合算スコア
    let mut totals: HashMap<(Option<String>, Option<String>), f32> = HashMap::new();
    for t in &targets {
        *totals
            .entry((t.namespace.clone(), t.resource_name.clone()))
            .or_default() += t.risk_score.unwrap_or(0.0);
    }

    targets.sort_by(|a, b| {
        let ta = totals[&(a.namespace.clone(), a.resource_name.clone())];
        let tb = totals[&(b.namespace.clone(), b.resource_name.clone())];
        tb.partial_cmp(&ta)
            .unwrap_or(Ordering::Equal)
            .then_with(|| {
                b.risk_score
                    .unwrap_or(0.0)
                    .partial_cmp(&a.risk_score.unwrap_or(0.0))
                    .unwrap_or(Ordering::Equal)
            })
            .then_with(|| a.rid.cmp(&b.rid))
    });
    targets
}

/// 多ドキュメント YAML の n 番目のドキュメントだけを置換し、他は保持する（純粋関数・DB非依存）。
///
/// ドキュメント境界は「行全体が `---` の行」で判定する。先頭の `---` は
/// serde_yaml と同様、最初のドキュメントの開始マーカーとして扱う。
pub fn replace_nth_document(content: &str, n: usize, replacement: &str) -> Result<String> {
    let leading_sep = content.trim_start().starts_with("---");

    // セパレータ行で生セグメントに分割
    let mut segments: Vec<String> = Vec::new();
    let mut cur = String::new();
    for line in content.lines() {
        if line.trim() == "---" {
            segments.push(std::mem::take(&mut cur));
        } else {
            cur.push_str(line);
            cur.push('\n');
        }
    }
    segments.push(cur);

    // 空セグメント（先頭/末尾セパレータ由来）を除いた実ドキュメントの位置
    let doc_positions: Vec<usize> = segments
        .iter()
        .enumerate()
        .filter(|(_, s)| !s.trim().is_empty())
        .map(|(i, _)| i)
        .collect();

    let target = *doc_positions
        .get(n)
        .ok_or_else(|| anyhow!("document index {} out of range ({} docs)", n, doc_positions.len()))?;

    // 置換 YAML から先頭の `---` を除いておく（結合時に付与する）
    let rep_clean = replacement.trim().trim_start_matches("---").trim();
    segments[target] = format!("{}\n", rep_clean);

    let joined = doc_positions
        .iter()
        .map(|&i| segments[i].trim_end().to_string())
        .collect::<Vec<_>>()
        .join("\n---\n");

    let out = if leading_sep {
        format!("---\n{}\n", joined)
    } else {
        format!("{}\n", joined)
    };
    Ok(out)
}

/// unified 風の差分文字列を作る。
fn unified_diff(before: &str, after: &str) -> String {
    let diff = TextDiff::from_lines(before, after);
    let mut out = String::new();
    for c in diff.iter_all_changes() {
        let sign = match c.tag() {
            ChangeTag::Delete => "-",
            ChangeTag::Insert => "+",
            ChangeTag::Equal => " ",
        };
        out.push_str(sign);
        out.push_str(&c.to_string());
    }
    out
}

/// remediations を作業ツリーへ反映する。commit は行わない。
///
/// - `finding_id` を指定するとその finding の remediation のみ、None なら全件。
/// - `min_score` 指定時は、その値以上の risk_score を持つ finding の修正のみを対象にする（高リスク優先）。
/// - 反映順は **リソース合算スコアが高い順**（`plan_apply_order`）。
/// - `dry_run` の場合はファイルを書き換えず diff のみ表示。
pub async fn apply_remediations(
    pool: &PgPool,
    dir: &Path,
    finding_id: Option<i64>,
    min_score: Option<f32>,
    dry_run: bool,
) -> Result<usize> {
    let rows = if let Some(fid) = finding_id {
        sqlx::query(
            "SELECT r.id AS rid, r.remed_type, r.yaml_patch, f.source_file, f.doc_index, f.resource_name, f.namespace, f.risk_score \
             FROM remediations r LEFT JOIN findings f ON r.finding_id = f.id WHERE f.id = $1",
        )
        .bind(fid)
        .fetch_all(pool)
        .await?
    } else {
        sqlx::query(
            "SELECT r.id AS rid, r.remed_type, r.yaml_patch, f.source_file, f.doc_index, f.resource_name, f.namespace, f.risk_score \
             FROM remediations r LEFT JOIN findings f ON r.finding_id = f.id",
        )
        .fetch_all(pool)
        .await?
    };

    // 行を ApplyTarget に写し、スコア駆動で並べ替え/フィルタ（純粋関数）
    let targets: Vec<ApplyTarget> = rows
        .iter()
        .map(|row| ApplyTarget {
            rid: row.get("rid"),
            remed_type: row.get("remed_type"),
            yaml_patch: row.get("yaml_patch"),
            source_file: row.try_get("source_file").unwrap_or(None),
            doc_index: row.try_get("doc_index").unwrap_or(None),
            resource_name: row.try_get("resource_name").unwrap_or(None),
            namespace: row.try_get("namespace").unwrap_or(None),
            risk_score: row.try_get("risk_score").unwrap_or(None),
        })
        .collect();
    // finding_id 明示時は単一なので閾値フィルタは適用しない
    let effective_min = if finding_id.is_some() { None } else { min_score };
    let targets = plan_apply_order(targets, effective_min);

    // 効果測定（#4）: 適用前の合計リスク
    let before_total = total_risk(pool).await.unwrap_or(0.0);

    let mut applied = 0usize;
    let mut touched_new_files: Vec<PathBuf> = Vec::new();

    for target in &targets {
        let rid = target.rid;
        let remed_type = target.remed_type.clone();
        let yaml_patch = target.yaml_patch.clone();
        let source_file = target.source_file.clone();
        let doc_index = target.doc_index;
        let resource_name = target.resource_name.clone();
        let risk_str = target
            .risk_score
            .map(|s| format!("risk {:.1}", s))
            .unwrap_or_else(|| "risk -".into());

        if remed_type == "network_policy" {
            // 新規ファイルとして生成
            let gen_dir = dir.join("generated");
            let name = resource_name.clone().unwrap_or_else(|| format!("netpol-{}", rid));
            let path = gen_dir.join(format!("{}-netpol.yaml", name));
            println!("── remediation #{rid} [network_policy] ({risk_str}) → {}", path.display());
            println!("{}", unified_diff("", &yaml_patch));
            if !dry_run {
                std::fs::create_dir_all(&gen_dir)?;
                std::fs::write(&path, &yaml_patch)?;
                mark_applied(pool, rid).await?;
                touched_new_files.push(path);
            }
            applied += 1;
            continue;
        }

        // 既存マニフェスト編集（RBAC 等）
        let (Some(file), Some(idx)) = (source_file, doc_index) else {
            eprintln!("⚠ remediation #{rid} [{remed_type}] はファイル来歴が無いためスキップ（source_file/doc_index 未記録）");
            continue;
        };
        let path = resolve_path(dir, &file);
        let original = match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("⚠ remediation #{rid}: {} を読めません: {e}", path.display());
                continue;
            }
        };
        let patched = replace_nth_document(&original, idx as usize, &yaml_patch)?;
        println!("── remediation #{rid} [{remed_type}] ({risk_str}) → {} (doc {idx})", path.display());
        println!("{}", unified_diff(&original, &patched));
        if !dry_run {
            std::fs::write(&path, &patched)?;
            mark_applied(pool, rid).await?;
        }
        applied += 1;
    }

    if dry_run {
        println!("\n[dry-run] {} 件の修正候補を表示しました（ファイルは未変更）。", applied);
    } else if applied > 0 {
        // 効果測定（#4）: 適用済み finding を除いた残余リスクとの差分を提示
        let after_total = remaining_risk(pool).await.unwrap_or(before_total);
        let delta = (before_total - after_total).max(0.0);
        println!(
            "\n📉 リスク低減（推定）: 合計 {:.1} → {:.1}（-{:.1}）",
            before_total, after_total, delta
        );
        println!("\n✅ {} 件を作業ツリーに反映しました。内容を確認のうえ commit してください:", applied);
        println!("    cd {}", dir.display());
        println!("    git add -A");
        println!("    git commit -m \"apply k8s-sec-analyzer remediations\"");
    } else {
        println!("反映対象の remediation はありませんでした（閾値やフィルタで除外された可能性があります）。");
    }

    Ok(applied)
}

/// 記述側ベースライン（乖離検知の基準記録）の source。リスク合計から除外する。
const BASELINE_SOURCE: &str = "static-manifest";

/// 全 findings の risk_score 合計（適用前の総リスク）。
/// ベースライン記録は違反ではないので集計に含めない。
async fn total_risk(pool: &PgPool) -> Result<f64> {
    let row = sqlx::query(
        "SELECT COALESCE(SUM(risk_score), 0)::float8 AS total FROM findings WHERE source <> $1",
    )
    .bind(BASELINE_SOURCE)
    .fetch_one(pool)
    .await?;
    Ok(row.get::<f64, _>("total"))
}

/// 修正が適用（status='applied'）された finding を除いた残余リスク合計（適用後の推定リスク）。
async fn remaining_risk(pool: &PgPool) -> Result<f64> {
    let row = sqlx::query(
        "SELECT COALESCE(SUM(f.risk_score), 0)::float8 AS total FROM findings f \
         WHERE f.source <> $1 \
           AND f.id NOT IN (SELECT finding_id FROM remediations \
                            WHERE status = 'applied' AND finding_id IS NOT NULL)",
    )
    .bind(BASELINE_SOURCE)
    .fetch_one(pool)
    .await?;
    Ok(row.get::<f64, _>("total"))
}

/// source_file が絶対パスならそのまま、相対なら dir 起点で解決。
fn resolve_path(dir: &Path, source_file: &str) -> PathBuf {
    let p = Path::new(source_file);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        dir.join(p)
    }
}

async fn mark_applied(pool: &PgPool, remediation_id: i64) -> Result<()> {
    sqlx::query("UPDATE remediations SET status = 'applied' WHERE id = $1")
        .bind(remediation_id)
        .execute(pool)
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(rid: i64, ns: &str, name: &str, score: Option<f32>) -> ApplyTarget {
        ApplyTarget {
            rid,
            remed_type: "rbac".into(),
            yaml_patch: String::new(),
            source_file: Some("x.yaml".into()),
            doc_index: Some(0),
            resource_name: Some(name.into()),
            namespace: Some(ns.into()),
            risk_score: score,
        }
    }

    #[test]
    fn orders_by_resource_aggregate_then_finding_score() {
        // payment: 9 + 7 = 16（合算最大） / web: 9（単独）
        let targets = vec![
            t(3, "default", "web", Some(9.0)),
            t(1, "default", "payment", Some(7.0)),
            t(2, "default", "payment", Some(9.0)),
        ];
        let ordered = plan_apply_order(targets, None);
        let ids: Vec<i64> = ordered.iter().map(|x| x.rid).collect();
        // payment（合算16）を先に、その中はスコア降順 → 2(9), 1(7)、最後に web 3(9)
        assert_eq!(ids, vec![2, 1, 3]);
    }

    #[test]
    fn min_score_filters_low_risk() {
        let targets = vec![
            t(1, "default", "payment", Some(7.0)),
            t(2, "default", "payment", Some(9.0)),
            t(3, "default", "web", None),
        ];
        let ordered = plan_apply_order(targets, Some(8.0));
        let ids: Vec<i64> = ordered.iter().map(|x| x.rid).collect();
        // 9.0 のみ残る（7.0 と None は除外）
        assert_eq!(ids, vec![2]);
    }

    #[test]
    fn no_min_score_keeps_unscored() {
        let targets = vec![t(1, "default", "np", None), t(2, "default", "np", None)];
        let ordered = plan_apply_order(targets, None);
        assert_eq!(ordered.len(), 2);
    }

    #[test]
    fn replaces_single_document() {
        let c = "kind: ClusterRole\nmetadata:\n  name: r\n";
        let out = replace_nth_document(c, 0, "kind: ClusterRole\nmetadata:\n  name: fixed\n").unwrap();
        assert!(out.contains("name: fixed"));
        assert!(!out.contains("name: r\n"));
    }

    #[test]
    fn replaces_nth_preserving_others() {
        let c = "kind: Service\nmetadata:\n  name: svc-a\n---\nkind: Service\nmetadata:\n  name: svc-b\n";
        let out = replace_nth_document(c, 1, "kind: Service\nmetadata:\n  name: svc-b-fixed\n").unwrap();
        assert!(out.contains("name: svc-a"), "first doc must be preserved: {out}");
        assert!(out.contains("name: svc-b-fixed"), "second doc must be replaced: {out}");
        assert!(!out.contains("name: svc-b\n"), "old second doc must be gone: {out}");
        assert!(out.contains("\n---\n"), "separator must remain: {out}");
    }

    #[test]
    fn handles_leading_separator() {
        let c = "---\nkind: Pod\nmetadata:\n  name: p\n";
        let out = replace_nth_document(c, 0, "kind: Pod\nmetadata:\n  name: p2\n").unwrap();
        assert!(out.starts_with("---\n"), "leading separator preserved: {out}");
        assert!(out.contains("name: p2"));
    }

    #[test]
    fn out_of_range_errors() {
        let c = "kind: Pod\nmetadata:\n  name: p\n";
        assert!(replace_nth_document(c, 3, "x: 1\n").is_err());
    }
}
