-- 002: 修正提案の反映（作業ツリー書き戻し）と Git ネイティブ・チェックポイント

-- ファイル来歴: どの YAML ファイルの何番目のドキュメント由来かを記録
ALTER TABLE findings ADD COLUMN IF NOT EXISTS source_file TEXT;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS doc_index   INT;

-- remediation の反映状態
ALTER TABLE remediations ADD COLUMN IF NOT EXISTS status      TEXT NOT NULL DEFAULT 'proposed';  -- proposed / applied / committed
ALTER TABLE remediations ADD COLUMN IF NOT EXISTS applied_sha TEXT;

-- checkpoints: git commit=修正ラウンド, branch=機能ライン(セッション)
-- state に その地点の findings / remediations / drift のスナップショットを保持し、
-- git の巻き戻し後も解析状態を即時復元できるようにする。
CREATE TABLE IF NOT EXISTS checkpoints (
    id         BIGSERIAL   PRIMARY KEY,
    session    TEXT        NOT NULL,          -- git ブランチ名(=機能ライン)
    git_sha    TEXT        NOT NULL,          -- この地点の commit SHA
    parent_sha TEXT,                          -- 親 commit SHA (DAG)
    label      TEXT,                          -- 人間可読なラベル ("2回目のバイブコーディング" 等)
    state      JSONB,                         -- findings/remediations/drift のスナップショット
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_checkpoints_session ON checkpoints(session);
CREATE UNIQUE INDEX IF NOT EXISTS uq_checkpoints_session_sha ON checkpoints(session, git_sha);
