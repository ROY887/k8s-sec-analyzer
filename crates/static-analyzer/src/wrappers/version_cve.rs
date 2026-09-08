/// [自前] 制御プレーンのバージョン → 既知 CVE 照合。
///
/// `kubectl version -o json` から server の GitVersion を取得し、同梱の CVE 表
/// （`rules/k8s_cve.toml`）の各エントリの [introduced, fixed) 範囲と突き合わせて
/// 該当する Finding を生成する。バージョン比較ロジックは DB 非依存の純粋関数として
/// 切り出し、ユニットテスト可能にしている。
use crate::db::{insert_finding, Finding};
use anyhow::{Context, Result};
use serde::Deserialize;
use sqlx::PgPool;
use std::path::Path;
use std::process::Command;

/// (major, minor, patch)。プレリリース/ビルドメタデータは無視する。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u32, pub u32, pub u32);

/// "v1.27.3" / "1.27.3+abcd" / "v1.28.0-rc.1" などを (1,27,3) 等に解釈する。
pub fn parse_version(s: &str) -> Option<Version> {
    let s = s.trim().trim_start_matches('v');
    // ビルド/プレリリース区切りを落とす
    let core = s.split(['+', '-']).next().unwrap_or("");
    let mut it = core.split('.');
    let major = it.next()?.parse().ok()?;
    let minor = it.next().unwrap_or("0").parse().ok()?;
    let patch = it.next().unwrap_or("0").parse().ok()?;
    Some(Version(major, minor, patch))
}

#[derive(Debug, Clone, Deserialize)]
pub struct CveEntry {
    pub id: String,
    pub title: String,
    pub severity: String,
    pub introduced: String,
    pub fixed: String,
}

#[derive(Debug, Deserialize)]
struct CveTable {
    #[serde(default)]
    cve: Vec<CveEntry>,
}

/// introduced <= v < fixed のとき該当（脆弱）。範囲がパースできない場合は非該当。
pub fn is_affected(v: &Version, entry: &CveEntry) -> bool {
    match (parse_version(&entry.introduced), parse_version(&entry.fixed)) {
        (Some(lo), Some(hi)) => *v >= lo && *v < hi,
        _ => false,
    }
}

/// server バージョンと CVE 表から Finding 群を組み立てる（純粋関数・DB 非依存）。
pub fn evaluate(server_version: &str, table: &[CveEntry]) -> Vec<Finding> {
    let Some(v) = parse_version(server_version) else {
        return Vec::new();
    };
    table
        .iter()
        .filter(|e| is_affected(&v, e))
        .map(|e| Finding {
            source: "k8s-version".to_string(),
            severity: e.severity.to_uppercase(),
            resource_kind: Some("ControlPlane".to_string()),
            resource_name: Some(format!("kube-apiserver {}", server_version)),
            namespace: None,
            rule_id: Some(e.id.clone()),
            title: format!("{} — {}", e.id, e.title),
            detail: Some(serde_json::json!({
                "server_version": server_version,
                "introduced": e.introduced,
                "fixed": e.fixed,
            })),
            risk_score: None,
            source_file: None,
            doc_index: None,
        })
        .collect()
}

/// CVE 表 TOML を読み込む。
pub fn load_cve_table(path: &Path) -> Result<Vec<CveEntry>> {
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read CVE table {}", path.display()))?;
    let table: CveTable = toml::from_str(&content).context("Failed to parse k8s_cve.toml")?;
    Ok(table.cve)
}

#[derive(Debug, Deserialize)]
struct KubectlVersion {
    #[serde(rename = "serverVersion")]
    server_version: Option<ServerVersion>,
}

#[derive(Debug, Deserialize)]
struct ServerVersion {
    #[serde(rename = "gitVersion")]
    git_version: Option<String>,
}

/// `kubectl version -o json` を実行して server の GitVersion を取得する。
pub fn detect_server_version() -> Result<String> {
    let output = Command::new("kubectl")
        .args(["version", "-o", "json"])
        .output()
        .context("Failed to execute kubectl — is it installed and configured?")?;
    // 新しめの kubectl は接続不能でも client 情報を出す。stdout を優先してパースする。
    let parsed: KubectlVersion =
        serde_json::from_slice(&output.stdout).context("Failed to parse kubectl version JSON")?;
    parsed
        .server_version
        .and_then(|s| s.git_version)
        .context("kubectl から serverVersion.gitVersion を取得できませんでした（クラスタ未接続の可能性）")
}

/// 制御プレーンのバージョン → CVE 照合を実行し、findings を DB へ格納する。
pub async fn run_version_cve(cve_table_path: &Path, pool: &PgPool) -> Result<usize> {
    let table = load_cve_table(cve_table_path)?;
    let version = detect_server_version()?;
    let findings = evaluate(&version, &table);
    let mut count = 0usize;
    for f in &findings {
        insert_finding(pool, f).await?;
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_various_version_strings() {
        assert_eq!(parse_version("v1.27.3"), Some(Version(1, 27, 3)));
        assert_eq!(parse_version("1.28.0+k3s1"), Some(Version(1, 28, 0)));
        assert_eq!(parse_version("v1.29.0-rc.1"), Some(Version(1, 29, 0)));
        assert_eq!(parse_version("1.30"), Some(Version(1, 30, 0)));
        assert_eq!(parse_version("garbage"), None);
    }

    fn entry(introduced: &str, fixed: &str) -> CveEntry {
        CveEntry {
            id: "CVE-TEST".into(),
            title: "t".into(),
            severity: "high".into(),
            introduced: introduced.into(),
            fixed: fixed.into(),
        }
    }

    #[test]
    fn affected_range_is_half_open() {
        let e = entry("1.24.0", "1.27.2");
        assert!(is_affected(&Version(1, 27, 1), &e)); // 範囲内
        assert!(is_affected(&Version(1, 24, 0), &e)); // 下端は含む
        assert!(!is_affected(&Version(1, 27, 2), &e)); // 上端（fixed）は含まない
        assert!(!is_affected(&Version(1, 23, 9), &e)); // 範囲外（下）
    }

    #[test]
    fn evaluate_builds_findings_for_matches_only() {
        let table = vec![entry("1.0.0", "1.28.5"), entry("1.29.0", "1.30.0")];
        let fs = evaluate("v1.27.3", &table);
        assert_eq!(fs.len(), 1);
        assert_eq!(fs[0].source, "k8s-version");
        assert_eq!(fs[0].resource_kind.as_deref(), Some("ControlPlane"));
    }

    #[test]
    fn evaluate_unparseable_version_yields_nothing() {
        let table = vec![entry("1.0.0", "9.9.9")];
        assert!(evaluate("not-a-version", &table).is_empty());
    }
}
