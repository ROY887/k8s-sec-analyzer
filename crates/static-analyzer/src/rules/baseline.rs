//! [自前] 記述側ベースラインの記録。
//!
//! 乖離検知（フェーズ3）は「マニフェストに記述された基準」と「実際に観測された挙動」の
//! 差集合を取る。本モジュールはその **記述側の集合** を findings テーブルへ書き出す。
//!
//! ここで出力するのは違反ではなく「基準の記録」なので、
//! `severity = "INFO"` / `rule_id = None` / `risk_score = Some(0.0)` とし、
//! 検出件数やリスク合計に混ざらないようにしている。
//!
//! # 設計上の原則: 基準が定まらないならキーを出さない
//!
//! 各キー（`ports` / `processes` / `egress`）は、基準が確定した場合にのみ出力する。
//! 乖離検知側の SQL は `detail ? '<key>'` で対象を絞るため、キーが無ければ
//! そのワークロードはその種別の判定対象から外れる。
//! 「基準を知らないものを違反とは言わない」という原則であり、
//! 基準不在のまま観測イベントを全件アラート化する事故を構造的に防いでいる。

use crate::db::{insert_finding, Finding};
use crate::manifest::{
    pod_labels, resource_kind_str, resource_name_opt, resource_namespace_opt, K8sResource,
    NetworkPolicyResource, PodLike, PodSpec,
};
use anyhow::{Context, Result};
use serde::Deserialize;
use sqlx::PgPool;
use std::collections::{BTreeSet, HashMap};
use std::path::Path;

/// `rules/process_baseline.toml` の内容。
#[derive(Debug, Clone, Deserialize, Default)]
pub struct ProcessBaseline {
    /// どの `images` エントリにも当たらなかったイメージに適用する既定値。
    #[serde(default)]
    pub default_processes: Vec<String>,
    #[serde(default)]
    pub images: Vec<ImageProcesses>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ImageProcesses {
    /// イメージ参照の部分一致パターン。
    #[serde(rename = "match")]
    pub matcher: String,
    pub processes: Vec<String>,
}

impl ProcessBaseline {
    /// イメージ参照に対応する許可プロセス名（純粋関数）。
    ///
    /// 複数エントリに当たる場合は和集合を取る。
    /// `default_processes` は**イメージが一致したかどうかに関わらず常に含める**。
    /// これらは sandbox（`pause`）や起動ラッパ（`tini` / `docker-entrypoint.s`）など、
    /// どのコンテナにも現れうる基盤プロセスであり、イメージ固有の許可リストとは別物である。
    /// 以前はイメージが一致した場合に既定値を落としていたため、
    /// 観測側が execve 全般を拾うようになると `pause` が unknown_process として
    /// 誤検知される状態だった。
    pub fn processes_for(&self, image: &str) -> Vec<String> {
        let mut allowed: BTreeSet<String> = self.default_processes.iter().cloned().collect();
        for entry in &self.images {
            if !entry.matcher.is_empty() && image.contains(&entry.matcher) {
                allowed.extend(entry.processes.iter().cloned());
            }
        }
        allowed.into_iter().collect()
    }
}

/// `rules/process_baseline.toml` を読み込む。
///
/// ファイルが存在しない場合は空のベースラインを返す（エラーにしない）。
/// 空のベースラインでは `processes` キーが出力されないため、
/// unknown_process の判定が黙って無効になるだけで、誤検知は起きない。
pub fn load_process_baseline(path: &Path) -> Result<ProcessBaseline> {
    if !path.exists() {
        tracing::warn!(
            "process baseline {:?} が見つかりません。unknown_process の判定は無効になります。",
            path
        );
        return Ok(ProcessBaseline::default());
    }
    let content = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read {}", path.display()))?;
    let parsed: ProcessBaseline = toml::from_str(&content)
        .with_context(|| format!("Failed to parse {}", path.display()))?;
    Ok(parsed)
}

/// 記述側ベースラインを findings へ書き込む。
pub async fn scan_baseline(
    resources: &[K8sResource],
    origins: &crate::manifest::OriginIndex,
    procs: &ProcessBaseline,
    pool: &PgPool,
) -> Result<usize> {
    let findings = collect_baseline_findings(resources, procs);
    let mut count = 0usize;
    for mut f in findings {
        f.attach_origin(origins);
        insert_finding(pool, &f).await?;
        count += 1;
    }
    Ok(count)
}

/// 純粋ロジック（DB 非依存）— Pod 系ワークロード1件につき Finding を1件返す。
pub fn collect_baseline_findings(
    resources: &[K8sResource],
    procs: &ProcessBaseline,
) -> Vec<Finding> {
    let netpols: Vec<&NetworkPolicyResource> = resources
        .iter()
        .filter_map(|r| match r {
            K8sResource::NetworkPolicy(np) => Some(np),
            _ => None,
        })
        .collect();

    let mut findings = Vec::new();

    for r in resources {
        let spec = match pod_like_spec(r) {
            Some(s) => s,
            None => continue,
        };
        let kind = match resource_kind_str(r) {
            Some(k) => k,
            None => continue,
        };
        let name = match resource_name_opt(r) {
            Some(n) => n,
            None => continue,
        };
        let namespace = resource_namespace_opt(r).unwrap_or_else(|| "default".to_string());
        let labels = pod_labels(r).unwrap_or_default();

        let mut detail = serde_json::Map::new();

        // ── ports: containers[] / initContainers[] の containerPort ──
        let ports = collect_declared_ports(spec);
        if !ports.is_empty() {
            detail.insert(
                "ports".to_string(),
                serde_json::Value::Array(
                    ports
                        .iter()
                        .map(|p| serde_json::Value::from(*p as u64))
                        .collect(),
                ),
            );
        }

        // ── processes: イメージ → 許可プロセス名 ──
        let processes = collect_expected_processes(spec, procs);
        if !processes.is_empty() {
            detail.insert(
                "processes".to_string(),
                serde_json::Value::Array(
                    processes
                        .iter()
                        .map(|p| serde_json::Value::from(p.clone()))
                        .collect(),
                ),
            );
        }

        // ── egress: 適用される NetworkPolicy の許可先 ──
        match resolve_egress_allowlist(&labels, &namespace, &netpols) {
            EgressBaseline::Unrestricted => {
                detail.insert("egress_restricted".to_string(), serde_json::Value::Bool(false));
            }
            EgressBaseline::Unevaluable => {
                // セレクタ参照など CIDR に落とせない規則がある。
                // 誤検知を避けるため制限なし扱いとし、egress キーは出さない。
                detail.insert("egress_restricted".to_string(), serde_json::Value::Bool(false));
                detail.insert("egress_unevaluable".to_string(), serde_json::Value::Bool(true));
            }
            EgressBaseline::Restricted(entries) => {
                detail.insert("egress_restricted".to_string(), serde_json::Value::Bool(true));
                detail.insert(
                    "egress".to_string(),
                    serde_json::Value::Array(
                        entries
                            .iter()
                            .map(|e| {
                                let mut m = serde_json::Map::new();
                                m.insert("cidr".to_string(), serde_json::Value::from(e.cidr.clone()));
                                m.insert(
                                    "port".to_string(),
                                    match e.port {
                                        Some(p) => serde_json::Value::from(p as u64),
                                        None => serde_json::Value::Null,
                                    },
                                );
                                serde_json::Value::Object(m)
                            })
                            .collect(),
                    ),
                );
            }
        }

        findings.push(Finding {
            source: "static-manifest".to_string(),
            severity: "INFO".to_string(),
            resource_kind: Some(kind.to_string()),
            resource_name: Some(name.clone()),
            namespace: Some(namespace),
            rule_id: None,
            title: format!("Declared baseline for {}/{}", kind, name),
            detail: Some(serde_json::Value::Object(detail)),
            risk_score: Some(0.0),
            source_file: None,
            doc_index: None,
        });
    }

    findings
}

/// Pod 系リソースの実効 PodSpec（Pod は spec、ワークロードは spec.template.spec）。
fn pod_like_spec(r: &K8sResource) -> Option<&PodSpec> {
    match r {
        K8sResource::Pod(x) => x.effective_spec(),
        K8sResource::Deployment(x) => x.effective_spec(),
        K8sResource::DaemonSet(x) => x.effective_spec(),
        K8sResource::StatefulSet(x) => x.effective_spec(),
        _ => None,
    }
}

/// 記述された containerPort を重複排除・昇順で収集する（純粋関数）。
pub fn collect_declared_ports(spec: &PodSpec) -> Vec<u16> {
    let mut ports: BTreeSet<u16> = BTreeSet::new();
    for c in spec.containers.iter().chain(spec.init_containers.iter()) {
        for p in &c.ports {
            if p.container_port != 0 {
                ports.insert(p.container_port);
            }
        }
    }
    ports.into_iter().collect()
}

/// コンテナイメージ群から想定プロセス名を収集する（純粋関数）。
pub fn collect_expected_processes(spec: &PodSpec, procs: &ProcessBaseline) -> Vec<String> {
    let mut names: BTreeSet<String> = BTreeSet::new();
    for c in spec.containers.iter().chain(spec.init_containers.iter()) {
        let image = c.image.as_deref().unwrap_or("");
        names.extend(procs.processes_for(image));
    }
    names.into_iter().collect()
}

/// egress 許可の1エントリ。`port = None` は全ポート許可を意味する。
#[derive(Debug, Clone, PartialEq)]
pub struct EgressAllow {
    pub cidr: String,
    pub port: Option<u16>,
}

/// egress 基準の判定結果。
#[derive(Debug, Clone, PartialEq)]
pub enum EgressBaseline {
    /// Egress を制限する NetworkPolicy が無い（Kubernetes 既定で全許可）。
    Unrestricted,
    /// 制限はあるが CIDR へ落とせない規則を含み、機械的に評価できない。
    Unevaluable,
    /// 許可先の集合が確定した。
    Restricted(Vec<EgressAllow>),
}

/// Pod ラベルに適用される Egress NetworkPolicy を解決し、許可先集合を求める（純粋関数）。
///
/// ラベルセレクタの解決を静的解析時にここで済ませることで、
/// 乖離検知側の SQL はワークロード名だけを見ればよくなる。
pub fn resolve_egress_allowlist(
    labels: &HashMap<String, String>,
    namespace: &str,
    netpols: &[&NetworkPolicyResource],
) -> EgressBaseline {
    let mut allows: Vec<EgressAllow> = Vec::new();
    let mut applied = false;
    let mut unevaluable = false;

    for np in netpols {
        let np_ns = np.metadata.namespace.as_deref().unwrap_or("default");
        if np_ns != namespace {
            continue;
        }
        let spec = match &np.spec {
            Some(s) => s,
            None => continue,
        };

        // podSelector がこのワークロードの Pod ラベルに一致するか
        match selector_matches(spec.pod_selector.as_ref(), labels) {
            SelectorMatch::No => continue,
            SelectorMatch::Unevaluable => {
                unevaluable = true;
                continue;
            }
            SelectorMatch::Yes => {}
        }

        // Egress を制御するポリシか（policyTypes 省略時は egress 規則の有無で判断）
        let controls_egress = if spec.policy_types.is_empty() {
            !spec.egress.is_empty()
        } else {
            spec.policy_types.iter().any(|t| t == "Egress")
        };
        if !controls_egress {
            continue;
        }
        applied = true;

        for rule in &spec.egress {
            let ports: Vec<Option<u16>> = if rule.ports.is_empty() {
                vec![None] // ポート指定なし = 全ポート許可
            } else {
                rule.ports.iter().map(|p| netpol_port_number(&p.port)).collect()
            };

            if rule.to.is_empty() {
                // 宛先指定なし = 全宛先許可
                for port in &ports {
                    allows.push(EgressAllow {
                        cidr: "0.0.0.0/0".to_string(),
                        port: *port,
                    });
                }
                continue;
            }

            for peer in &rule.to {
                match &peer.ip_block {
                    Some(b) => {
                        for port in &ports {
                            allows.push(EgressAllow {
                                cidr: b.cidr.clone(),
                                port: *port,
                            });
                        }
                    }
                    None => {
                        // podSelector / namespaceSelector 参照は CIDR に落とせない
                        unevaluable = true;
                    }
                }
            }
        }
    }

    if unevaluable {
        return EgressBaseline::Unevaluable;
    }
    if !applied {
        return EgressBaseline::Unrestricted;
    }
    allows.sort_by(|a, b| a.cidr.cmp(&b.cidr).then(a.port.cmp(&b.port)));
    allows.dedup();
    EgressBaseline::Restricted(allows)
}

#[derive(Debug, PartialEq)]
enum SelectorMatch {
    Yes,
    No,
    Unevaluable,
}

/// LabelSelector が labels に一致するか。
/// `podSelector: {}`（空）は namespace 内の全 Pod を選択する（Kubernetes の仕様）。
fn selector_matches(
    selector: Option<&crate::manifest::LabelSelector>,
    labels: &HashMap<String, String>,
) -> SelectorMatch {
    let sel = match selector {
        Some(s) => s,
        None => return SelectorMatch::Yes, // podSelector 省略も全選択
    };
    if !sel.match_expressions.is_empty() {
        return SelectorMatch::Unevaluable;
    }
    if sel.match_labels.is_empty() {
        return SelectorMatch::Yes;
    }
    let all = sel
        .match_labels
        .iter()
        .all(|(k, v)| labels.get(k).map(|lv| lv == v).unwrap_or(false));
    if all {
        SelectorMatch::Yes
    } else {
        SelectorMatch::No
    }
}

/// NetworkPolicy の port（数値または名前付きポート）から数値を取り出す。
fn netpol_port_number(v: &Option<serde_yaml::Value>) -> Option<u16> {
    match v {
        Some(serde_yaml::Value::Number(n)) => n.as_u64().map(|x| x as u16),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::parse_yaml_str;

    fn procs() -> ProcessBaseline {
        ProcessBaseline {
            default_processes: vec!["pause".to_string(), "sh".to_string()],
            images: vec![ImageProcesses {
                matcher: "nginx".to_string(),
                processes: vec!["nginx".to_string(), "nginx-debug".to_string()],
            }],
        }
    }

    fn detail_of(f: &Finding) -> &serde_json::Map<String, serde_json::Value> {
        f.detail.as_ref().unwrap().as_object().unwrap()
    }

    /// BASE-T01: 複数コンテナ + initContainer の containerPort を重複排除・昇順で集約する
    #[test]
    fn base_t01_ports_deduped_and_sorted() {
        let yaml = r#"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: api-server
  namespace: default
spec:
  template:
    metadata:
      labels:
        app: api
    spec:
      initContainers:
      - name: init
        image: busybox
        ports:
        - containerPort: 8080
      containers:
      - name: a
        image: nginx:1.25
        ports:
        - containerPort: 8443
        - containerPort: 8080
      - name: b
        image: nginx:1.25
        ports:
        - containerPort: 9000
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let findings = collect_baseline_findings(&resources, &procs());
        assert_eq!(findings.len(), 1);
        let d = detail_of(&findings[0]);
        assert_eq!(
            d.get("ports").unwrap(),
            &serde_json::json!([8080, 8443, 9000])
        );
        assert_eq!(findings[0].severity, "INFO");
        assert_eq!(findings[0].source, "static-manifest");
        assert_eq!(findings[0].risk_score, Some(0.0));
        assert_eq!(findings[0].resource_kind.as_deref(), Some("Deployment"));
    }

    /// BASE-T02: containerPort が皆無なら ports キー自体を出さない
    #[test]
    fn base_t02_no_ports_key_when_undeclared() {
        let yaml = r#"
apiVersion: v1
kind: Pod
metadata:
  name: quiet
  namespace: default
spec:
  containers:
  - name: a
    image: nginx:1.25
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let findings = collect_baseline_findings(&resources, &procs());
        assert_eq!(findings.len(), 1);
        assert!(
            !detail_of(&findings[0]).contains_key("ports"),
            "ports キーは出力されないはず: {:?}",
            findings[0].detail
        );
    }

    /// BASE-T03: イメージに対応する許可プロセスが引ける／未知イメージは既定値
    #[test]
    fn base_t03_processes_from_image() {
        let yaml = r#"
apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: default
spec:
  containers:
  - name: a
    image: nginx:1.25
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let findings = collect_baseline_findings(&resources, &procs());
        assert_eq!(
            detail_of(&findings[0]).get("processes").unwrap(),
            // default_processes（pause / sh）はイメージ一致時も常に含まれる
            &serde_json::json!(["nginx", "nginx-debug", "pause", "sh"])
        );

        let unknown = r#"
apiVersion: v1
kind: Pod
metadata:
  name: other
  namespace: default
spec:
  containers:
  - name: a
    image: ghcr.io/example/custom:1.0
"#;
        let resources = parse_yaml_str(unknown).unwrap();
        let findings = collect_baseline_findings(&resources, &procs());
        assert_eq!(
            detail_of(&findings[0]).get("processes").unwrap(),
            &serde_json::json!(["pause", "sh"])
        );
    }

    /// BASE-T04: NetworkPolicy が無ければ egress_restricted=false かつ egress キー無し
    #[test]
    fn base_t04_no_netpol_means_unrestricted() {
        let yaml = r#"
apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: default
  labels:
    app: web
spec:
  containers:
  - name: a
    image: nginx:1.25
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let findings = collect_baseline_findings(&resources, &procs());
        let d = detail_of(&findings[0]);
        assert_eq!(d.get("egress_restricted").unwrap(), &serde_json::json!(false));
        assert!(!d.contains_key("egress"));
    }

    /// BASE-T05: podSelector が一致する Egress NetworkPolicy がある場合のみ egress を出す
    #[test]
    fn base_t05_egress_allowlist_resolved() {
        let yaml = r#"
apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: default
  labels:
    app: web
spec:
  containers:
  - name: a
    image: nginx:1.25
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: web-egress
  namespace: default
spec:
  podSelector:
    matchLabels:
      app: web
  policyTypes:
  - Egress
  egress:
  - to:
    - ipBlock:
        cidr: 10.0.0.0/8
    ports:
    - protocol: TCP
      port: 5432
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let findings = collect_baseline_findings(&resources, &procs());
        let d = detail_of(&findings[0]);
        assert_eq!(d.get("egress_restricted").unwrap(), &serde_json::json!(true));
        assert_eq!(
            d.get("egress").unwrap(),
            &serde_json::json!([{"cidr": "10.0.0.0/8", "port": 5432}])
        );
    }

    /// BASE-T06: セレクタ参照の egress は評価不能として扱い、egress キーを出さない
    #[test]
    fn base_t06_selector_peer_is_unevaluable() {
        let yaml = r#"
apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: default
  labels:
    app: web
spec:
  containers:
  - name: a
    image: nginx:1.25
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: web-egress
  namespace: default
spec:
  podSelector:
    matchLabels:
      app: web
  policyTypes:
  - Egress
  egress:
  - to:
    - podSelector:
        matchLabels:
          app: db
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let findings = collect_baseline_findings(&resources, &procs());
        let d = detail_of(&findings[0]);
        assert_eq!(d.get("egress_restricted").unwrap(), &serde_json::json!(false));
        assert_eq!(d.get("egress_unevaluable").unwrap(), &serde_json::json!(true));
        assert!(!d.contains_key("egress"));
    }

    /// BASE-T07: 別 namespace の NetworkPolicy は適用されない
    #[test]
    fn base_t07_netpol_namespace_isolation() {
        let yaml = r#"
apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: ns-a
  labels:
    app: web
spec:
  containers:
  - name: a
    image: nginx:1.25
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: web-egress
  namespace: ns-b
spec:
  podSelector:
    matchLabels:
      app: web
  policyTypes:
  - Egress
  egress:
  - to:
    - ipBlock:
        cidr: 10.0.0.0/8
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let findings = collect_baseline_findings(&resources, &procs());
        let web = findings
            .iter()
            .find(|f| f.resource_name.as_deref() == Some("web"))
            .unwrap();
        assert_eq!(
            detail_of(web).get("egress_restricted").unwrap(),
            &serde_json::json!(false)
        );
    }

    /// BASE-T08: Pod 系以外のリソースは baseline を生成しない
    #[test]
    fn base_t08_non_pod_resources_skipped() {
        let yaml = r#"
apiVersion: v1
kind: Service
metadata:
  name: svc
  namespace: default
spec:
  selector:
    app: web
  ports:
  - port: 80
"#;
        let resources = parse_yaml_str(yaml).unwrap();
        let findings = collect_baseline_findings(&resources, &procs());
        assert!(findings.is_empty());
    }

    /// BASE-T09: 複数エントリに当たるイメージは和集合になる
    #[test]
    fn base_t09_processes_union_on_multiple_matches() {
        let pb = ProcessBaseline {
            default_processes: vec!["pause".to_string()],
            images: vec![
                ImageProcesses {
                    matcher: "nginx".to_string(),
                    processes: vec!["nginx".to_string()],
                },
                ImageProcesses {
                    matcher: "alpine".to_string(),
                    processes: vec!["sh".to_string()],
                },
            ],
        };
        // 一致した2エントリの和集合 ＋ 常に含まれる default_processes
        assert_eq!(pb.processes_for("nginx:alpine"), vec!["nginx", "pause", "sh"]);
        // どれにも当たらなければ default_processes だけ
        assert_eq!(pb.processes_for("mystery:1"), vec!["pause"]);
    }
}
