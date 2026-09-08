-- 004: 乖離検知の冪等化（GAP-3）と記述側証跡の索引（GAP-4）
--
-- 背景:
--   detect_* は毎回 INSERT するだけで既存アラートの確認も一意制約も持たなかったため、
--   `integrator drift` を n 回実行すると同じ乖離が n 件記録され、
--   drift_alerts の件数が実態を反映しなくなっていた。
--   本マイグレーションで (event_id, drift_type) を一意にし、
--   検知側は ON CONFLICT DO NOTHING で再実行しても件数が増えないようにする。

-- 1) 既存の重複を各組み合わせ1件（最小 id）に圧縮してから一意索引を張る
DELETE FROM drift_alerts a
 USING drift_alerts b
 WHERE a.id > b.id
   AND a.event_id  = b.event_id
   AND a.drift_type = b.drift_type
   AND a.event_id IS NOT NULL;

-- 2) 1イベント × 1乖離種別につき1件。
--    部分索引にしているのは、将来 event_id を持たない乖離種別
--    （例: マニフェスト同士の矛盾）を追加できる余地を残すため。
CREATE UNIQUE INDEX IF NOT EXISTS uq_drift_event_type
    ON drift_alerts (event_id, drift_type)
    WHERE event_id IS NOT NULL;

-- 3) 記述側 finding からの逆引き（スコアリングの drift bonus 集計で使う）
CREATE INDEX IF NOT EXISTS idx_drift_alerts_finding ON drift_alerts (finding_id);

-- 4) 記述側ベースライン（source='static-manifest'）の絞り込みを効かせる
CREATE INDEX IF NOT EXISTS idx_findings_source_kind
    ON findings (source, resource_kind);
