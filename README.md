# k8s-sec-analyzer

Kubernetes セキュリティ設定ミス検出・修正提案ツール

マニフェストに**書かれていること**と、クラスタで**実際に起きていること**を突き合わせ、
その差（乖離）からリスクを検出する。

## なぜ作ったのか

Kubernetes のマニフェストは「宣言」であって「保証」ではない。
API サーバが受理したことは、記述どおりに動くことを意味しない。
以下はいずれも Kubernetes のバグではなく**仕様どおりの挙動**であり、それゆえに検知が難しい。

### 1. ラベルセレクタは「所有」ではなく「一致」でしかない

Service はラベルセレクタに一致する Pod へトラフィックを流す。
これは所有関係ではなく単なる一致判定なので、**同一 namespace の複数の Service が同じセレクタを持てる**。
禁止されておらず、警告も出ない。

```yaml
# testdata/bad/label_collision.yaml
kind: Service
metadata: { name: svc-a }
spec:
  selector: { app: nginx }     # ← svc-b と同一
---
kind: Service
metadata: { name: svc-b }
spec:
  selector: { app: nginx }     # ← svc-a と同一
```

結果として2つの問題が生じる。

- `svc-a` 宛のトラフィックが、別チームの管理する Pod に届きうる
- 攻撃者が既存 Service のセレクタに一致するラベルを自分の Pod に付ければ、
  そのサービス宛のトラフィックを受け取れる（**なりすまし**）

ラベルは疎結合のための機構であり、疎であることの代償として衝突を防ぐ仕組みを持たない。
これを検知するのが `LABEL-001`。

### 2. `containerPort` は何も強制しない

Pod spec の `containerPort` は、他のツールや人間のための**文書情報**にすぎない。
コンテナ内のプロセスがどのポートで `bind()` するかを制限する仕組みは、
Kubernetes にもコンテナランタイムにも存在しない。

実際の待受ポートを決めるのは、アプリ自身の起動ロジックである。

- `PORT` 環境変数や ConfigMap の値
- 計装・メトリクスライブラリが自動で開く既定ポート
- イメージだけが更新され、マニフェストが追従していないケース

そのため、YAML だけを読んだ監査が「この Pod は 8080 しか公開していない」と結論づけても、
実際には 9090 も開いている、ということが起こる。
**これ自体は脆弱性ではないが、脆弱性を見えなくする。**

### 3. RBAC の実効権限はマニフェスト時点で確定しない

- 集約 ClusterRole（`aggregationRule`）の実効権限は、コントローラが**実行時に**合成する
- `resources: ["*"]` の外延はクラスタに導入済みの API リソースに依存するため、
  後から CRD が入ると **YAML が一切変わらないまま権限が広がる**
- グラフ上の到達可能性は実行可能性と一致しない
  （`automountServiceAccountToken`・該当 Pod の実在・admission 制御に依存する）

### 4. NetworkPolicy は「無ければ全許可」

NetworkPolicy が存在しない namespace は既定で全通信が許可される。
つまり「ポリシーを書き忘れた」状態と「意図的に全許可にした」状態が、マニフェスト上で区別できない。

### 共通する構造

これらに共通するのは、**静的解析だけでは実際の挙動が分からず、
実行時観測だけでは意図どおりかが分からない**という点である。
両方を同じデータベースに集約し、その差集合を取って初めて
「記述にない挙動」が見える。それが本ツールの設計方針である。

Trivy や kube-bench はマニフェストか実行環境のどちらか一方しか見ないため、
この差分は原理的に出力できない。本ツールはこれらを補完的に呼び出しつつ、
乖離検知とそれに基づくリスクの優先度付けを自前の貢献としている。

> 用語について: 本ツールが検出するのは CVE 型の脆弱性ではなく**設定不備**であり、
> 攻撃クラス自体は既知（MITRE ATT&CK for Containers TA0004）。
> 主張できるのは「既知の攻撃クラスの、個別クラスタにおける未検出インスタンス」までである。

## アーキテクチャ

```
k8s-sec-analyzer/
├── crates/
│   ├── static-analyzer/   # フェーズ1: YAML静的解析 + 記述側ベースライン生成 (Rust)
│   ├── runtime-monitor/   # フェーズ2: Falco JSONコレクター (Rust)
│   ├── integrator/        # フェーズ3: 乖離検知 + リスクスコアリング (Rust)
│   ├── remediation/       # フェーズ4: NetworkPolicy/RBAC修正提案生成・適用 (Rust)
│   └── api-server/        # axum REST API (全フェーズ共通)
├── frontend/              # React ダッシュボード (未実装)
├── migrations/            # PostgreSQL スキーマ
├── rules/                 # 検知ルール定義 TOML
├── scripts/               # E2E 検証スクリプト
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
# DBマイグレーション（001 から順に適用する）
for f in migrations/*.sql; do psql "$DATABASE_URL" -f "$f"; done

# ビルド
cargo build --workspace

# ユニットテスト (DB不要)
cargo test --workspace

# 統合テスト (PostgreSQL が必要。一部は kind クラスタも要求する)
cargo test --workspace --features integration
```

## 1. 静的解析

マニフェストを走査して設定不備を検出すると同時に、
乖離検知が使う**記述側ベースライン**（宣言されたポート・想定プロセス・egress 許可集合）を記録する。

```bash
cargo run -p static-analyzer -- \
  --manifests ./k8s/ \
  --trivy \
  --kube-bench \
  --output json \
  --db postgres://localhost/k8ssec
```

ベースラインは違反ではないため `severity=INFO` / `risk_score=0` で記録され、
検出件数にもリスク合計にも算入されない。

## 2. ランタイム監視

```bash
kind create cluster --config kind-cluster.yaml
helm repo add falcosecurity https://falcosecurity.github.io/charts
helm install falco falcosecurity/falco -f falco-values.yaml -n falco --create-namespace

# Falcoイベントをリアルタイムで収集
kubectl logs -f -n falco daemonset/falco | cargo run -p runtime-monitor
```

## 3. 乖離検知

```bash
cargo run -p integrator -- drift --type all
```

再実行しても件数は増えない（`(event_id, drift_type)` の部分一意索引による冪等化）。

## 4. E2E 検証

```bash
export DATABASE_URL=postgres://localhost/k8ssec
./scripts/e2e_drift.sh up       # kind 作成 → Falco 導入 → ワークロード投入 → 静的解析
./scripts/e2e_drift.sh collect  # Falco イベントを収集
./scripts/e2e_drift.sh verify   # 乖離検知を実行し、7項目の期待値を検証
./scripts/e2e_drift.sh down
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

RBAC の検知はバインディング単位の**1ホップのパターン照合**であり、
多段の権限昇格経路（推移閉包）は追跡していない。多段検出は既存ツール
（KubiScan / rbac-tool / Krane / rbac-police / KubeHound）で解決済みのため、本研究の対象外とした。

## 検出実績（testdata）

`testdata/bad`（脆弱な例7ファイル / 11リソース）に対する実測値。2026-09-08 検証。

| Rule ID   | 深刻度   | 件数 |
|-----------|----------|------|
| SEC-001   | HIGH     | 1    |
| SEC-002   | MEDIUM   | 1    |
| SEC-003   | MEDIUM   | 2    |
| PORT-001  | HIGH     | 1    |
| LABEL-001 | HIGH     | 1    |
| RBAC-001  | CRITICAL | 2    |
| RBAC-002  | CRITICAL | 1    |
| RBAC-003  | HIGH     | 1    |
| **合計**  |          | **10** |

これとは別に、記述側ベースラインが4件（`severity=INFO` / `risk_score=0`）記録される。
ベースラインは違反ではないため、上記の検出件数にもリスク合計にも算入されない。

`testdata/good`（正常系3ファイル / 5リソース）では検出0件、すなわち偽陽性0。

## 乖離検知の3種

| drift_type         | 記述側（ベースライン）  | 観測側（Falco）                    |
|--------------------|-------------------------|------------------------------------|
| `undeclared_port`  | `detail->'ports'`       | `port_listen` の待受ポート         |
| `unknown_process`  | `detail->'processes'`   | `exec` のプロセス名                |
| `policy_violation` | `detail->'egress'`      | `net_connect` の宛先 IP / ポート   |

**基準が定まらないならキーを出さない。** 検知側 SQL は `detail ? '<key>'` でキーの存在を要求するため、
基準が不在のワークロードはその種別の判定対象から自動的に外れる。
「基準を知らないものを違反とは言わない」という原則により、基準不在のまま全件をアラート化する事故を防いでいる。
判定対象外になったイベント数は `unresolved_events` として集計・出力する。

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

進捗は 2026-09-08 時点。当初計画から実施順が入れ替わっている（理由は後述）。

| ID | マイルストーン     | 当初目標 | 状態      | 完了基準と実績                                                     |
|----|--------------------|----------|-----------|--------------------------------------------------------------------|
| M1 | 静的解析完成       | 〜6月末  | 完了      | `testdata/bad` で10 findings、`testdata/good` で偽陽性0（実測値は「検出実績」節）。記述側ベースライン生成（BASE-T01〜T09）を追加 |
| M3 | 乖離検知完成       | 〜10月   | 完了      | 3種すべて実装。DRIFT-T01〜T07（ユニット）+ DRIFT-I01〜I08（統合）全件パス。スコアリング接続 SCORE-T01〜T08 |
| M4 | 修正提案完成       | 〜11月   | 一部完了  | 決定的生成と適用は完成（REMED-T01〜T04 パス、来歴に基づく安全な YAML パッチ）。LLM 生成方式は未着手 |
| M2 | ランタイム完成     | 〜8月末  | 実装済・検証待ち | Falco コレクターと必須フィールド検査（RT-T02〜T10）は完了。kind での実イベント収集が未実施 |
| M5 | 評価実験完成       | 〜12月   | 未着手    | Precision/Recall/F1 を既存ツールと比較                             |

### 実施順が入れ替わった理由

当初は M2（ランタイム）→ M3（乖離検知）の順を想定していた。
しかし M3 の実装を進める過程で、乖離検知が参照する**記述側ベースラインを生成するコードが存在しない**
（テスト fixture が該当行を直接 INSERT していたため、ユニットテストでは検出できなかった）ことが判明した。
この状態のまま実クラスタで動かすと、記述側が空集合になり、
観測されたポートが全件「未記述」として報告される（誤検知率100%）。

そのため、実イベント収集より先に記述側ベースラインの生成と乖離検知の設計是正を優先した。
現在は模擬イベントによる統合テストで3種すべての期待動作を確認済みであり、
残るのは kind クラスタでの実イベント収集（`scripts/e2e_drift.sh`）である。

### LLM による修正提案を現時点で設計しない理由

静的・動的・乖離の3フェーズが実クラスタで E2E 検証されるまで、
LLM に渡す入力の質が保証できない。
入力が正しいと言えない段階での出力設計は検証不能なため、M2 の完了を先行条件としている。

## テスト状況

| 区分                    | 件数                   | 備考                                                             |
|-------------------------|------------------------|------------------------------------------------------------------|
| ユニット（DB不要）      | 73 パス / 0 失敗       | static-analyzer 33・remediation 18・integrator 15・runtime-monitor 7 |
| 統合（PostgreSQL 必要） | 1件を除き全パス        | 失敗するのは `test_kubebench_integration` のみ。kube-bench の実クラスタ実行を要するため |
| kind E2E                | 未実施                 | `scripts/e2e_drift.sh` は作成済み                                |
