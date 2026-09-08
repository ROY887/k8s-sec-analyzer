-- 003: 任意拡張（制御プレーン診断 / イメージ検査 / 実クラスタ適用）
--
-- 検出系（制御プレーン診断・イメージ検査）は既存の findings スキーマ
-- （source / resource_kind / resource_name）を流用するため、スキーマ変更は不要。
--   - 制御プレーン診断: source='kube-bench'(resource_kind='ControlPlane'/'etcd'/'Node') / source='k8s-version'
--   - イメージ検査:     source='trivy-image', resource_kind='Image', resource_name=<image>
--
-- 実クラスタ適用は監査用に適用時刻を記録する（任意）。
ALTER TABLE remediations ADD COLUMN IF NOT EXISTS cluster_applied_at TIMESTAMPTZ;
