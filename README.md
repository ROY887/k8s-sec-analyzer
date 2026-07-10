# k8s-sec-analyzer

Kubernetes セキュリティ設定ミス検出・修正提案ツール

## アーキテクチャ

```a
k8s-sec-analyzer/
├── crates/
│   ├── static-analyzer/   # フェーズ1: YAML静的解析エンジン (Rust)
│   ├── runtime-monitor/   # フェーズ2: Falco JSONコレクター (Rust)
│   ├── integrator/        # フェーズ3: 乖離検知 + リスクスコアリング (Rust)
│   ├── remediation/       # フェーズ4: NetworkPolicy/RBAC修正提案生成 (Rust)
│   └── api-server/        # axum REST API (全フェーズ共通)
├── frontend/              # React ダッシュボード
├── migrations/            # PostgreSQL スキーマ
├── rules/                 # 検知ルール定義 TOML
└── testdata/              # テスト用マニフェスト YAML
```

## 前提条件

- Rust (stable)
- PostgreSQL 16+
- Trivy (`trivy` CLI)
- kube-bench
- kind (統合テスト用)
- Helm + Falco (フェーズ2以降)

## セットアップ

```bash
# DBマイグレーション
psql $DATABASE_URL -f migrations/001_initial.sql

```bash
#イメージPull
docker pull postgres:16

# ビルド
cargo build --workspace

# ユニットテスト (DB不要)
cargo test --workspace

# 統合テスト (kind + PostgreSQL が必要)
cargo test --workspace --features integration
```

## 1 静的解析

```bash
k8s-sec-analyzer scan \
  --manifests ./k8s/ \
  --trivy \
  --kube-bench \
  --output json \
  --db postgres://localhost/k8ssec
```

## 2 ランタイム監視セットアップ

```bash
kind create cluster --config kind-cluster.yaml
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm install falco falcosecurity/falco -f falco-values.yaml -n falco --create-namespace

# Falcoイベントをリアルタイムで収集
kubectl logs -f -n falco daemonset/falco | runtime-monitor
```

## 検知ルール

| Rule ID   | 種別      | 説明                                              |
|-----------|-----------|---------------------------------------------------|
| SEC-001   | 補完      | 汎用パスワードキー (`password`, `passwd`)         |
| SEC-002   | 補完      | カスタム認証情報キー (`token`, `apikey` 等)       |
| SEC-003   | 補完      | Base64エンコード値の直書き                        |
| PORT-001  | 補完      | NodePort/LoadBalancer + NetworkPolicy なし        |
| PORT-002  | 補完      | NetworkPolicy があるが対象ポートが未設定          |
| LABEL-001 | 自前      | Service selector 衝突 (なりすましリスク)          |
| RBAC-001  | 自前      | ClusterRole wildcard verb (`*`)                   |
| RBAC-002  | 自前      | `system:masters` グループへのバインド             |
| RBAC-003  | 自前      | `escalate`/`bind` verb による権限昇格             |
| RBAC-004  | 自前      | secrets の `get`/`list` アクセスパス              |

## REST API

| Method | エンドポイント                   | 説明                        |
|--------|----------------------------------|-----------------------------|
| GET    | /api/findings                    | Finding一覧                 |
| GET    | /api/findings/:id                | Finding詳細                 |
| GET    | /api/findings/:id/remediation    | 修正提案YAML取得            |
| GET    | /api/drift                       | 乖離アラート一覧            |
| GET    | /api/runtime                     | ランタイムイベント一覧      |
| POST   | /api/scan                        | スキャン実行トリガー        |

## マイルストーン

| 時期    | マイルストーン     | 完了基準                                        |
|---------|--------------------|-------------------------------------------------|
| 〜6月末 | M1: 静的解析完成   | `cargo test` 全件パス, F1スコア計測可能         |
| 〜8月末 | M2: ランタイム完成 | kind クラスタで exec/port イベントがDBに記録    |
| 〜10月  | M3: 乖離検知完成   | DRIFT-T01〜T04 全件パス                         |
| 〜11月  | M4: 修正提案完成   | REMED-T01〜T05 全件パス, kubectl apply 可能     |
| 〜12月  | M5: 評価実験完成   | Precision/Recall/F1 を既存ツールと比較          |
