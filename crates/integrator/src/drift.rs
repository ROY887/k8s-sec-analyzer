//! [自前] 乖離検知 — マニフェストの記述と実挙動の差集合を取る。
//!
//! フェーズ1が記録した「記述側ベースライン」（`source='static-manifest'` の finding、
//! `crates/static-analyzer/src/rules/baseline.rs` が生成）と、
//! フェーズ2が収集した観測イベント（`runtime_events`）を SQL で突き合わせ、
//! **観測側にあって記述側に無いもの** を `drift_alerts` へ記録する。
//!
//! # 3種の乖離
//!
//! | drift_type        | 記述側              | 観測側                        |
//! |-------------------|---------------------|-------------------------------|
//! | `undeclared_port` | detail->'ports'     | port_listen イベントの port    |
//! | `unknown_process` | detail->'processes' | exec イベントの process_name   |
//! | `policy_violation`| detail->'egress'    | net_connect の remote_ip, port |
//!
//! いずれも「記述側 CTE × 観測側 CTE の anti-join」という同一の型で書かれている。
//!
//! # 所有者解決（観測 Pod 名 → 記述リソース）
//!
//! Falco が報告する Pod 名は `api-server-7d4f9c8b6-xk2p9` のような実 Pod 名だが、
//! マニフェスト側のリソース名は `api-server`（Deployment 名）である。
//! そのため kind ごとに突合方法を変える:
//!
//! - `Pod`                                  … 完全一致
//! - `Deployment`/`DaemonSet`/`StatefulSet` … `^<名前>-<生成接尾辞>$` の前方一致
//!
//! # 「基準を知らないものは判定しない」
//!
//! 所有者を解決できなかった観測イベントは内部結合により対象から外れる。
//! 記述側ベースラインを見たことがない Pod について「未記述だ」とは言わない、という原則で、
//! 基準不在のまま全件をアラート化する事故を防ぐ。除外件数は `unresolved_events` として集計する。

use anyhow::Result;
use chrono::Utc;
use sqlx::{PgPool, Row};

/// 乖離種別ごとの検出件数。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DriftCounts {
    pub undeclared_port: usize,
    pub unknown_process: usize,
    pub policy_violation: usize,
    /// 記述側ベースラインが見つからず判定対象外になった観測イベント数。
    pub unresolved_events: usize,
}

impl DriftCounts {
    pub fn total(&self) -> usize {
        self.undeclared_port + self.unknown_process + self.policy_violation
    }
}

/// 観測 Pod 名が記述側リソースに対応するかを判定する（純粋関数）。
///
/// SQL 側の結合条件と同じ規則をここに一元化し、両者が食い違わないようにしている。
/// `pod_name_regex` が生成する正規表現を PostgreSQL の `~` 演算子へ渡す。
pub fn pod_name_matches(resource_kind: &str, declared_name: &str, observed_pod: &str) -> bool {
    match resource_kind {
        "Pod" => declared_name == observed_pod,
        "Deployment" | "DaemonSet" | "StatefulSet" => {
            let rest = match observed_pod.strip_prefix(declared_name) {
                Some(r) => r,
                None => return false,
            };
            // Deployment: -<rs-hash>-<rand> / DaemonSet: -<rand> / StatefulSet: -<ordinal>
            let segments: Vec<&str> = match rest.strip_prefix('-') {
                Some(r) => r.split('-').collect(),
                None => return false,
            };
            if segments.is_empty() || segments.len() > 2 {
                return false;
            }
            segments
                .iter()
                .all(|s| !s.is_empty() && s.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()))
        }
        _ => false,
    }
}

/// 記述リソース名から、観測 Pod 名に当てる POSIX 正規表現を組み立てる。
/// Kubernetes のリソース名は DNS-1123（英小文字・数字・`-`・`.`）なので、
/// 正規表現メタ文字になりうる `.` のみエスケープすればよい。
fn pod_name_regex(declared_name_col: &str) -> String {
    format!(
        "('^' || replace({}, '.', '\\.') || '-[a-z0-9]+(-[a-z0-9]+)?$')",
        declared_name_col
    )
}

/// 3種すべての乖離検知を実行する。
pub async fn detect_all(pool: &PgPool) -> Result<DriftCounts> {
    Ok(DriftCounts {
        undeclared_port: detect_undeclared_ports(pool).await?,
        unknown_process: detect_unknown_processes(pool).await?,
        policy_violation: detect_policy_violations(pool).await?,
        unresolved_events: count_unresolved_events(pool).await?,
    })
}

/// 共通の CTE（記述側ベースライン・観測イベント・所有者解決）。
///
/// `$1` = event_type。呼び出し側はこの後ろに種別ごとの本体を連結する。
fn common_ctes() -> String {
    format!(
        r#"
WITH base AS (
    SELECT f.id AS finding_id,
           f.resource_kind,
           f.resource_name,
           COALESCE(f.namespace, 'default') AS namespace,
           f.detail
    FROM findings f
    WHERE f.source = 'static-manifest'
      AND f.resource_name IS NOT NULL
),
observed AS (
    SELECT id, pod_name, COALESCE(namespace, 'default') AS namespace,
           port, remote_ip, process_name
    FROM runtime_events
    WHERE event_type = $1
),
owner AS (
    SELECT o.id AS event_id, o.pod_name, o.namespace,
           o.port, o.remote_ip, o.process_name,
           b.finding_id, b.detail
    FROM observed o
    JOIN base b
      ON b.namespace = o.namespace
     AND (
          (b.resource_kind = 'Pod' AND b.resource_name = o.pod_name)
       OR (b.resource_kind IN ('Deployment', 'DaemonSet', 'StatefulSet')
           AND o.pod_name ~ {regex})
     )
)
"#,
        regex = pod_name_regex("b.resource_name")
    )
}

/// 記述に無いポートでの待受を検出する。
pub async fn detect_undeclared_ports(pool: &PgPool) -> Result<usize> {
    let sql = format!(
        "{ctes}
, declared AS (
    SELECT b.finding_id,
           jsonb_array_elements_text(b.detail->'ports')::int AS port
    FROM base b
    WHERE b.detail ? 'ports'
)
INSERT INTO drift_alerts (finding_id, event_id, drift_type, description, risk_score, detected_at)
SELECT w.finding_id,
       w.event_id,
       'undeclared_port',
       format(
           'Pod %s/%s がマニフェスト未記述のポート %s で待ち受けています（記述済み: %s）',
           w.namespace, w.pod_name, w.port,
           COALESCE(
               (SELECT string_agg(d2.port::text, ', ' ORDER BY d2.port)
                  FROM declared d2 WHERE d2.finding_id = w.finding_id),
               'なし')
       ),
       7.5,
       $2
FROM owner w
LEFT JOIN declared d
       ON d.finding_id = w.finding_id
      AND d.port = w.port
WHERE w.detail ? 'ports'
  AND w.port IS NOT NULL
  AND d.finding_id IS NULL
ON CONFLICT (event_id, drift_type) WHERE event_id IS NOT NULL DO NOTHING
RETURNING id",
        ctes = common_ctes()
    );

    let rows = sqlx::query(&sql)
        .bind("port_listen")
        .bind(Utc::now())
        .fetch_all(pool)
        .await?;
    Ok(rows.len())
}

/// 想定外のプロセス実行を検出する。
pub async fn detect_unknown_processes(pool: &PgPool) -> Result<usize> {
    let sql = format!(
        "{ctes}
, declared AS (
    SELECT b.finding_id,
           jsonb_array_elements_text(b.detail->'processes') AS process_name
    FROM base b
    WHERE b.detail ? 'processes'
)
INSERT INTO drift_alerts (finding_id, event_id, drift_type, description, risk_score, detected_at)
SELECT w.finding_id,
       w.event_id,
       'unknown_process',
       format(
           'Pod %s/%s で想定外のプロセス %s が実行されました（想定: %s）',
           w.namespace, w.pod_name, w.process_name,
           COALESCE(
               (SELECT string_agg(d2.process_name, ', ' ORDER BY d2.process_name)
                  FROM declared d2 WHERE d2.finding_id = w.finding_id),
               'なし')
       ),
       6.5,
       $2
FROM owner w
LEFT JOIN declared d
       ON d.finding_id = w.finding_id
      AND d.process_name = w.process_name
WHERE w.detail ? 'processes'
  AND w.process_name IS NOT NULL
  AND d.finding_id IS NULL
ON CONFLICT (event_id, drift_type) WHERE event_id IS NOT NULL DO NOTHING
RETURNING id",
        ctes = common_ctes()
    );

    let rows = sqlx::query(&sql)
        .bind("exec")
        .bind(Utc::now())
        .fetch_all(pool)
        .await?;
    Ok(rows.len())
}

/// NetworkPolicy が許可していない宛先への通信を検出する。
///
/// 記述側は `egress_restricted = true` のワークロードのみを対象とする。
/// NetworkPolicy が無い（＝Kubernetes の既定で全許可）場合に違反は定義できないため、
/// ベースライン側で `egress` キー自体が出力されない。
pub async fn detect_policy_violations(pool: &PgPool) -> Result<usize> {
    let sql = format!(
        "{ctes}
, declared AS (
    SELECT b.finding_id,
           (e->>'cidr')::inet AS cidr,
           NULLIF(e->>'port', '')::int AS port
    FROM base b,
         LATERAL jsonb_array_elements(b.detail->'egress') AS e
    WHERE b.detail ? 'egress'
      AND (b.detail->>'egress_restricted') = 'true'
)
INSERT INTO drift_alerts (finding_id, event_id, drift_type, description, risk_score, detected_at)
SELECT w.finding_id,
       w.event_id,
       'policy_violation',
       format(
           'Pod %s/%s が NetworkPolicy の許可外の宛先 %s:%s へ通信しました（許可: %s）',
           w.namespace, w.pod_name, w.remote_ip, COALESCE(w.port::text, '-'),
           COALESCE(
               (SELECT string_agg(
                          d2.cidr::text || ':' || COALESCE(d2.port::text, '*'), ', '
                          ORDER BY d2.cidr::text, d2.port)
                  FROM declared d2 WHERE d2.finding_id = w.finding_id),
               'なし')
       ),
       8.0,
       $2
FROM owner w
LEFT JOIN declared d
       ON d.finding_id = w.finding_id
      AND w.remote_ip::inet <<= d.cidr
      AND (d.port IS NULL OR d.port = w.port)
WHERE (w.detail->>'egress_restricted') = 'true'
  AND w.detail ? 'egress'
  AND w.remote_ip IS NOT NULL
  AND d.finding_id IS NULL
ON CONFLICT (event_id, drift_type) WHERE event_id IS NOT NULL DO NOTHING
RETURNING id",
        ctes = common_ctes()
    );

    let rows = sqlx::query(&sql)
        .bind("net_connect")
        .bind(Utc::now())
        .fetch_all(pool)
        .await?;
    Ok(rows.len())
}

/// 記述側ベースラインが見つからず、判定対象外になった観測イベント数。
///
/// これが 0 でない場合、静的解析側でそのワークロードのベースラインが記録できていない
/// （マニフェストを読み込んでいない／`--baseline` を無効にした等）ことを示す。
pub async fn count_unresolved_events(pool: &PgPool) -> Result<usize> {
    let sql = format!(
        r#"
WITH base AS (
    SELECT f.resource_kind, f.resource_name,
           COALESCE(f.namespace, 'default') AS namespace
    FROM findings f
    WHERE f.source = 'static-manifest'
      AND f.resource_name IS NOT NULL
),
observed AS (
    SELECT id, pod_name, COALESCE(namespace, 'default') AS namespace
    FROM runtime_events
    WHERE event_type IN ('port_listen', 'exec', 'net_connect')
)
SELECT count(*)::bigint AS n
FROM observed o
WHERE NOT EXISTS (
    SELECT 1 FROM base b
    WHERE b.namespace = o.namespace
      AND (
           (b.resource_kind = 'Pod' AND b.resource_name = o.pod_name)
        OR (b.resource_kind IN ('Deployment', 'DaemonSet', 'StatefulSet')
            AND o.pod_name ~ {regex})
      )
)
"#,
        regex = pod_name_regex("b.resource_name")
    );

    let row = sqlx::query(&sql).fetch_one(pool).await?;
    Ok(row.get::<i64, _>("n") as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DRIFT-T01: Pod は完全一致でのみ対応する
    #[test]
    fn drift_t01_pod_exact_match() {
        assert!(pod_name_matches("Pod", "web", "web"));
        assert!(!pod_name_matches("Pod", "web", "web-abc123"));
        assert!(!pod_name_matches("Pod", "web", "webx"));
    }

    /// DRIFT-T02: Deployment 名は生成接尾辞つきの Pod 名に一致する（GAP-2）
    #[test]
    fn drift_t02_deployment_generated_pod_name() {
        assert!(pod_name_matches(
            "Deployment",
            "api-server",
            "api-server-7d4f9c8b6-xk2p9"
        ));
        assert!(pod_name_matches("DaemonSet", "log-agent", "log-agent-x7k2p"));
        assert!(pod_name_matches("StatefulSet", "web", "web-0"));
    }

    /// DRIFT-T03: 名前の前方一致だけでは一致させない（別ワークロードへの誤結合を防ぐ）
    #[test]
    fn drift_t03_prefix_alone_is_not_a_match() {
        // "api" は "api-server-7d4f9c8b6-xk2p9" の接尾辞が3段になるため一致しない
        assert!(!pod_name_matches(
            "Deployment",
            "api",
            "api-server-7d4f9c8b6-xk2p9"
        ));
        // ハイフンで区切られていない場合も一致しない
        assert!(!pod_name_matches("Deployment", "web", "webserver-abc-123"));
        // 接尾辞が無い（Deployment 名そのもの）場合も一致しない
        assert!(!pod_name_matches("Deployment", "web", "web"));
    }

    /// DRIFT-T04: 大文字や記号を含む接尾辞は Pod 名として不正なので一致させない
    #[test]
    fn drift_t04_invalid_suffix_rejected() {
        assert!(!pod_name_matches("Deployment", "web", "web-ABC"));
        assert!(!pod_name_matches("Deployment", "web", "web-"));
        assert!(!pod_name_matches("Deployment", "web", "web--x"));
    }

    /// DRIFT-T05: Pod 系以外の kind は対応付けない
    #[test]
    fn drift_t05_unknown_kind_never_matches() {
        assert!(!pod_name_matches("Service", "web", "web"));
        assert!(!pod_name_matches("", "web", "web"));
    }

    /// DRIFT-T06: 生成する正規表現がドットをエスケープしている
    #[test]
    fn drift_t06_regex_escapes_dots() {
        let sql = pod_name_regex("b.resource_name");
        assert!(sql.contains("replace(b.resource_name, '.', '\\.')"));
        assert!(sql.contains("'-[a-z0-9]+(-[a-z0-9]+)?$'"));
    }

    /// DRIFT-T07: DriftCounts の合計は unresolved を含まない
    #[test]
    fn drift_t07_total_excludes_unresolved() {
        let c = DriftCounts {
            undeclared_port: 1,
            unknown_process: 2,
            policy_violation: 3,
            unresolved_events: 99,
        };
        assert_eq!(c.total(), 6);
    }

    // ── 統合テスト（PostgreSQL 必要） ─────────────────────────────────────────

    #[cfg(feature = "integration")]
    mod integration {
        use sqlx::{PgPool, Row};
        use std::sync::OnceLock;
        use tokio::sync::{Mutex, MutexGuard};

        /// 検知関数は DB 全体を走査するため、テストを並行実行すると
        /// 一方の reset が他方の参照中の行を削除して外部キー違反を起こす。
        /// プロセス内で直列化して独立性を確保する。
        async fn serial() -> MutexGuard<'static, ()> {
            static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
            LOCK.get_or_init(|| Mutex::new(())).lock().await
        }

        async fn pool() -> PgPool {
            let url = std::env::var("DATABASE_URL").expect("DATABASE_URL must be set");
            PgPool::connect(&url).await.unwrap()
        }

        /// 各テストが互いに干渉しないよう、対象 namespace の行だけを消す
        async fn reset(pool: &PgPool, ns: &str) {
            sqlx::query(
                "DELETE FROM drift_alerts WHERE event_id IN
                     (SELECT id FROM runtime_events WHERE namespace = $1)",
            )
            .bind(ns)
            .execute(pool)
            .await
            .unwrap();
            sqlx::query("DELETE FROM runtime_events WHERE namespace = $1")
                .bind(ns)
                .execute(pool)
                .await
                .unwrap();
            sqlx::query("DELETE FROM findings WHERE namespace = $1")
                .bind(ns)
                .execute(pool)
                .await
                .unwrap();
        }

        async fn insert_baseline(pool: &PgPool, kind: &str, name: &str, ns: &str, detail: &str) -> i64 {
            let row = sqlx::query(
                "INSERT INTO findings
                   (source, severity, resource_kind, resource_name, namespace, title, detail, risk_score, scanned_at)
                 VALUES ('static-manifest', 'INFO', $1, $2, $3, 'baseline', $4::jsonb, 0, now())
                 RETURNING id",
            )
            .bind(kind).bind(name).bind(ns).bind(detail)
            .fetch_one(pool).await.unwrap();
            row.get::<i64, _>("id")
        }

        async fn insert_event(
            pool: &PgPool, pod: &str, ns: &str, etype: &str,
            port: Option<i32>, ip: Option<&str>, proc_name: Option<&str>,
        ) {
            sqlx::query(
                "INSERT INTO runtime_events
                   (pod_name, namespace, event_type, port, remote_ip, process_name, observed_at)
                 VALUES ($1, $2, $3, $4, $5, $6, now())",
            )
            .bind(pod).bind(ns).bind(etype).bind(port).bind(ip).bind(proc_name)
            .execute(pool).await.unwrap();
        }

        /// 指定 namespace で所有者を解決できなかった観測イベント数。
        /// `count_unresolved_events` は DB 全体を見るため、テストでは namespace 単位で確認する。
        async fn unresolved_in(pool: &PgPool, ns: &str) -> i64 {
            sqlx::query(
                "SELECT count(*)::bigint AS n FROM runtime_events e
                 WHERE e.namespace = $1 AND NOT EXISTS (
                   SELECT 1 FROM findings f
                   WHERE f.source = 'static-manifest'
                     AND COALESCE(f.namespace,'default') = e.namespace
                     AND ( (f.resource_kind = 'Pod' AND f.resource_name = e.pod_name)
                        OR (f.resource_kind IN ('Deployment','DaemonSet','StatefulSet')
                            AND e.pod_name ~ ('^' || replace(f.resource_name,'.','\\.')
                                              || '-[a-z0-9]+(-[a-z0-9]+)?$')) ))",
            )
            .bind(ns)
            .fetch_one(pool).await.unwrap()
            .get::<i64, _>("n")
        }

        async fn alert_count(pool: &PgPool, ns: &str, dtype: &str) -> i64 {
            sqlx::query(
                "SELECT count(*)::bigint AS n FROM drift_alerts d
                 JOIN runtime_events e ON e.id = d.event_id
                 WHERE e.namespace = $1 AND d.drift_type = $2",
            )
            .bind(ns).bind(dtype)
            .fetch_one(pool).await.unwrap()
            .get::<i64, _>("n")
        }

        /// DRIFT-I01: 記述内のポートは出さず、記述外の1件だけを検出する
        #[tokio::test]
        async fn drift_i01_only_undeclared_port_detected() {
            let _serial = serial().await;
            let pool = pool().await;
            let ns = "drift-i01";
            reset(&pool, ns).await;

            insert_baseline(&pool, "Pod", "web", ns, r#"{"ports":[8080,8443]}"#).await;
            insert_event(&pool, "web", ns, "port_listen", Some(8080), None, None).await;
            insert_event(&pool, "web", ns, "port_listen", Some(9090), None, None).await;

            super::super::detect_undeclared_ports(&pool).await.unwrap();
            assert_eq!(alert_count(&pool, ns, "undeclared_port").await, 1);
        }

        /// DRIFT-I02: Deployment 名と生成 Pod 名が結合される（GAP-2 の回帰）
        #[tokio::test]
        async fn drift_i02_deployment_pod_name_resolution() {
            let _serial = serial().await;
            let pool = pool().await;
            let ns = "drift-i02";
            reset(&pool, ns).await;

            insert_baseline(&pool, "Deployment", "api-server", ns, r#"{"ports":[8080]}"#).await;
            insert_event(&pool, "api-server-7d4f9c8b6-xk2p9", ns, "port_listen", Some(8080), None, None).await;
            insert_event(&pool, "api-server-7d4f9c8b6-xk2p9", ns, "port_listen", Some(9090), None, None).await;

            super::super::detect_undeclared_ports(&pool).await.unwrap();

            // 検知関数は DB 全体を対象にするため、件数は namespace で絞って確認する
            assert_eq!(
                alert_count(&pool, ns, "undeclared_port").await,
                1,
                "Deployment 名 → 生成 Pod 名の結合に成功し、未記述の 9090 のみが検出されるはず"
            );
            assert_eq!(unresolved_in(&pool, ns).await, 0, "所有者が解決できているはず");
        }

        /// DRIFT-I03: 再実行しても件数が増えない（GAP-3 の回帰）
        #[tokio::test]
        async fn drift_i03_idempotent() {
            let _serial = serial().await;
            let pool = pool().await;
            let ns = "drift-i03";
            reset(&pool, ns).await;

            insert_baseline(&pool, "Pod", "web", ns, r#"{"ports":[8080]}"#).await;
            insert_event(&pool, "web", ns, "port_listen", Some(9090), None, None).await;

            super::super::detect_undeclared_ports(&pool).await.unwrap();
            let first = alert_count(&pool, ns, "undeclared_port").await;
            super::super::detect_undeclared_ports(&pool).await.unwrap();
            let second = alert_count(&pool, ns, "undeclared_port").await;
            assert_eq!(first, second, "2回目の実行で件数が増えてはいけない");
        }

        /// DRIFT-I04: finding_id が記述側ベースラインを指す（GAP-4 の回帰）
        #[tokio::test]
        async fn drift_i04_finding_id_points_to_baseline() {
            let _serial = serial().await;
            let pool = pool().await;
            let ns = "drift-i04";
            reset(&pool, ns).await;

            let base_id = insert_baseline(&pool, "Pod", "web", ns, r#"{"ports":[8080]}"#).await;
            insert_event(&pool, "web", ns, "port_listen", Some(9090), None, None).await;
            super::super::detect_undeclared_ports(&pool).await.unwrap();

            let got = sqlx::query(
                "SELECT d.finding_id FROM drift_alerts d
                 JOIN runtime_events e ON e.id = d.event_id
                 WHERE e.namespace = $1",
            )
            .bind(ns)
            .fetch_one(&pool).await.unwrap()
            .get::<Option<i64>, _>("finding_id");
            assert_eq!(got, Some(base_id));
        }

        /// DRIFT-I05: 記述側ベースラインが無ければアラートは0件（GAP-1 の回帰）
        #[tokio::test]
        async fn drift_i05_no_baseline_means_no_alert() {
            let _serial = serial().await;
            let pool = pool().await;
            let ns = "drift-i05";
            reset(&pool, ns).await;

            insert_event(&pool, "orphan", ns, "port_listen", Some(9090), None, None).await;
            super::super::detect_undeclared_ports(&pool).await.unwrap();
            assert_eq!(
                alert_count(&pool, ns, "undeclared_port").await,
                0,
                "基準を知らない Pod を乖離扱いしてはいけない"
            );
            assert_eq!(unresolved_in(&pool, ns).await, 1, "未解決として計上されるはず");
        }

        /// DRIFT-I06: 想定外プロセスの検出
        #[tokio::test]
        async fn drift_i06_unknown_process() {
            let _serial = serial().await;
            let pool = pool().await;
            let ns = "drift-i06";
            reset(&pool, ns).await;

            insert_baseline(&pool, "Pod", "web", ns, r#"{"processes":["nginx"]}"#).await;
            insert_event(&pool, "web", ns, "exec", None, None, Some("nginx")).await;
            insert_event(&pool, "web", ns, "exec", None, None, Some("bash")).await;

            super::super::detect_unknown_processes(&pool).await.unwrap();
            assert_eq!(alert_count(&pool, ns, "unknown_process").await, 1);
        }

        /// DRIFT-I07: CIDR 範囲内は許可、範囲外のみ検出
        #[tokio::test]
        async fn drift_i07_policy_violation_by_cidr() {
            let _serial = serial().await;
            let pool = pool().await;
            let ns = "drift-i07";
            reset(&pool, ns).await;

            insert_baseline(
                &pool, "Pod", "web", ns,
                r#"{"egress_restricted":true,"egress":[{"cidr":"10.0.0.0/8","port":5432}]}"#,
            ).await;
            insert_event(&pool, "web", ns, "net_connect", Some(5432), Some("10.1.2.3"), None).await;
            insert_event(&pool, "web", ns, "net_connect", Some(443), Some("8.8.8.8"), None).await;

            super::super::detect_policy_violations(&pool).await.unwrap();
            assert_eq!(alert_count(&pool, ns, "policy_violation").await, 1);
        }

        /// DRIFT-I08: egress_restricted=false のワークロードは判定対象外
        #[tokio::test]
        async fn drift_i08_unrestricted_egress_never_violates() {
            let _serial = serial().await;
            let pool = pool().await;
            let ns = "drift-i08";
            reset(&pool, ns).await;

            insert_baseline(&pool, "Pod", "web", ns, r#"{"egress_restricted":false}"#).await;
            insert_event(&pool, "web", ns, "net_connect", Some(443), Some("8.8.8.8"), None).await;

            let n = super::super::detect_policy_violations(&pool).await.unwrap();
            assert_eq!(n, 0);
        }
    }
}
