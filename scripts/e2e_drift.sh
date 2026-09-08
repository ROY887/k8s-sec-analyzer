#!/usr/bin/env bash
#
# 乖離検知のエンドツーエンド検証（kind + Falco + PostgreSQL）。
#
#   ./scripts/e2e_drift.sh up      クラスタ作成 → Falco 導入 → ワークロード投入
#   ./scripts/e2e_drift.sh collect Falco イベントを runtime_events へ収集（Ctrl-C で終了）
#   ./scripts/e2e_drift.sh verify  乖離検知を実行し、期待値を検証
#   ./scripts/e2e_drift.sh down    クラスタ削除
#
# 前提: kind / kubectl / helm / psql / cargo、および DATABASE_URL が設定済みであること。

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

CLUSTER_NAME="${CLUSTER_NAME:-kind}"
NS="drift-e2e"
FALCO_NS="falco"
: "${DATABASE_URL:?DATABASE_URL を設定してください（例: postgres://localhost/k8ssec）}"

log()  { printf '\n\033[1;36m▸ %s\033[0m\n' "$*"; }
ok()   { printf '  \033[1;32m✓\033[0m %s\n' "$*"; }
fail() { printf '  \033[1;31m✗\033[0m %s\n' "$*"; FAILED=1; }

q() { psql "$DATABASE_URL" -tAX -c "$1"; }

cmd_up() {
  log "kind クラスタを作成"
  if kind get clusters | grep -qx "$CLUSTER_NAME"; then
    ok "既存クラスタ '$CLUSTER_NAME' を再利用"
  else
    kind create cluster --name "$CLUSTER_NAME" --config kind-cluster.yaml
  fi

  log "DB スキーマを適用（001〜004）"
  for m in migrations/00*.sql; do
    psql "$DATABASE_URL" -q -f "$m"
    ok "$m"
  done

  log "Falco を導入（eBPF ドライバ・JSON 出力・カスタムルール同梱）"
  helm repo add falcosecurity https://falcosecurity.github.io/charts >/dev/null 2>&1 || true
  helm repo update >/dev/null
  helm upgrade --install falco falcosecurity/falco \
    --namespace "$FALCO_NS" --create-namespace \
    -f falco-values.yaml --wait --timeout 5m
  kubectl apply -f k8s/falco-rbac.yaml

  log "検証用ワークロードを投入"
  kubectl create namespace "$NS" --dry-run=client -o yaml | kubectl apply -f -
  kubectl apply -f testdata/e2e/
  kubectl -n "$NS" rollout status deploy/drift-demo --timeout=120s
  kubectl -n "$NS" rollout status deploy/quiet-demo --timeout=120s

  log "静的解析を実行（記述側ベースラインを findings へ記録）"
  cargo run -q -p static-analyzer -- \
    --manifests testdata/e2e --db "$DATABASE_URL" --output text

  local n
  n=$(q "SELECT count(*) FROM findings WHERE source='static-manifest' AND namespace='$NS'")
  ok "ベースライン記録: ${n} 件（drift-demo / quiet-demo の2件が期待値）"

  log "次に ./scripts/e2e_drift.sh collect でイベントを収集してください（30秒ほど流す）"
}

cmd_collect() {
  log "Falco イベントを runtime_events へ収集（Ctrl-C で終了）"
  kubectl logs -f -n "$FALCO_NS" -l app.kubernetes.io/name=falco --max-log-requests 10 \
    | cargo run -q -p runtime-monitor
}

cmd_verify() {
  FAILED=0

  log "乖離検知を実行（1回目）"
  cargo run -q -p integrator -- --db "$DATABASE_URL" drift --type all

  local before_ports before_proc before_pol
  before_ports=$(q "SELECT count(*) FROM drift_alerts d JOIN runtime_events e ON e.id=d.event_id
                    WHERE e.namespace='$NS' AND d.drift_type='undeclared_port'")
  before_proc=$(q "SELECT count(*) FROM drift_alerts d JOIN runtime_events e ON e.id=d.event_id
                   WHERE e.namespace='$NS' AND d.drift_type='unknown_process'")
  before_pol=$(q "SELECT count(*) FROM drift_alerts d JOIN runtime_events e ON e.id=d.event_id
                  WHERE e.namespace='$NS' AND d.drift_type='policy_violation'")

  log "検証"

  # 1) 9090 が検出され、8080 は検出されない
  local port_list
  port_list=$(q "SELECT DISTINCT e.port FROM drift_alerts d JOIN runtime_events e ON e.id=d.event_id
                 WHERE e.namespace='$NS' AND d.drift_type='undeclared_port' ORDER BY 1" | paste -sd, -)
  if [ "$port_list" = "9090" ]; then
    ok "undeclared_port は 9090 のみ（8080 は記述済みなので出ない）"
  else
    fail "undeclared_port のポートが期待と異なる: [$port_list]（期待: 9090）"
  fi

  # 2) Deployment 管理下の Pod で所有者解決ができている
  local unresolved
  unresolved=$(q "SELECT count(*) FROM runtime_events e
                  WHERE e.namespace='$NS' AND NOT EXISTS (
                    SELECT 1 FROM findings f
                    WHERE f.source='static-manifest'
                      AND COALESCE(f.namespace,'default')=e.namespace
                      AND ( (f.resource_kind='Pod' AND f.resource_name=e.pod_name)
                         OR (f.resource_kind IN ('Deployment','DaemonSet','StatefulSet')
                             AND e.pod_name ~ ('^' || replace(f.resource_name,'.','\.') || '-[a-z0-9]+(-[a-z0-9]+)?\$')) ))")
  if [ "$unresolved" = "0" ]; then
    ok "所有者未解決イベント 0 件（Deployment 名 → 実 Pod 名の結合に成功）"
  else
    fail "所有者未解決イベントが ${unresolved} 件ある"
  fi

  # 3) quiet-demo からは乖離が出ない（偽陽性の検査）
  local quiet
  quiet=$(q "SELECT count(*) FROM drift_alerts d JOIN runtime_events e ON e.id=d.event_id
             WHERE e.namespace='$NS' AND e.pod_name LIKE 'quiet-demo-%'")
  if [ "$quiet" = "0" ]; then
    ok "quiet-demo の乖離 0 件（記述どおりのワークロードで偽陽性なし）"
  else
    fail "quiet-demo から乖離が ${quiet} 件出ている（偽陽性）"
  fi

  # 4) policy_violation が drift-demo にのみ出る
  if [ "$before_pol" -ge 1 ]; then
    ok "policy_violation ${before_pol} 件（許可外の外部宛先への通信）"
  else
    fail "policy_violation が検出されていない"
  fi

  # 5) 冪等性: 2回目の実行で件数が増えない
  log "乖離検知を実行（2回目・冪等性の確認）"
  cargo run -q -p integrator -- --db "$DATABASE_URL" drift --type all
  local after
  after=$(q "SELECT count(*) FROM drift_alerts d JOIN runtime_events e ON e.id=d.event_id
             WHERE e.namespace='$NS'")
  local before=$((before_ports + before_proc + before_pol))
  if [ "$after" = "$before" ]; then
    ok "2回目の実行で件数が不変（${after} 件）"
  else
    fail "再実行で件数が ${before} → ${after} に増えた（冪等でない）"
  fi

  # 6) ベースラインの risk_score が 0 のまま
  log "スコアリングを実行"
  cargo run -q -p integrator -- --db "$DATABASE_URL" score
  local base_score_max
  base_score_max=$(q "SELECT COALESCE(MAX(risk_score),0) FROM findings
                      WHERE source='static-manifest' AND namespace='$NS'")
  if [ "${base_score_max%.*}" = "0" ]; then
    ok "ベースラインの risk_score は 0 のまま（リスク合計を汚さない）"
  else
    fail "ベースラインに risk_score ${base_score_max} が付いている"
  fi

  # 7) 記述側の証跡が残っている
  local with_finding
  with_finding=$(q "SELECT count(*) FROM drift_alerts d JOIN runtime_events e ON e.id=d.event_id
                    WHERE e.namespace='$NS' AND d.finding_id IS NOT NULL")
  if [ "$with_finding" = "$after" ] && [ "$after" != "0" ]; then
    ok "全アラートが記述側ベースラインを参照している（finding_id）"
  else
    fail "finding_id が NULL のアラートがある（${with_finding}/${after}）"
  fi

  log "検出内容"
  psql "$DATABASE_URL" -X -c "
    SELECT d.drift_type, e.pod_name, d.description
    FROM drift_alerts d JOIN runtime_events e ON e.id = d.event_id
    WHERE e.namespace = '$NS'
    ORDER BY d.drift_type, e.pod_name;"

  if [ "${FAILED:-0}" = "0" ]; then
    printf '\n\033[1;32m全項目が期待どおりです。\033[0m\n'
  else
    printf '\n\033[1;31m期待どおりでない項目があります。\033[0m\n'
    exit 1
  fi
}

cmd_down() {
  log "クラスタを削除"
  kind delete cluster --name "$CLUSTER_NAME"
}

case "${1:-}" in
  up)      cmd_up ;;
  collect) cmd_collect ;;
  verify)  cmd_verify ;;
  down)    cmd_down ;;
  *)
    sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
    exit 1
    ;;
esac
