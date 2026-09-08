-- findings: 静的解析時に必要な要素 (all sources)
CREATE TABLE IF NOT EXISTS findings (
    id            BIGSERIAL PRIMARY KEY,
    source        TEXT        NOT NULL, -- 使用したエンジン(cis_benchmark、 rbac_privesc_graphなど)
    severity      TEXT        NOT NULL,
    resource_kind TEXT,
    resource_name TEXT,
    namespace     TEXT,
    rule_id       TEXT,
    title         TEXT        NOT NULL,
    detail        JSONB,
    risk_score    FLOAT4,
    scanned_at    TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_findings_source   ON findings(source);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_findings_ns       ON findings(namespace);

-- runtime_events: Falco observed events
CREATE TABLE IF NOT EXISTS runtime_events (
    id           BIGSERIAL PRIMARY KEY,
    pod_name     TEXT        NOT NULL,
    namespace    TEXT        NOT NULL,
    event_type   TEXT        NOT NULL,  -- port_listen / exec / net_connect
    port         INT,
    protocol     TEXT,
    remote_ip    TEXT,
    process_name TEXT,
    observed_at  TIMESTAMPTZ NOT NULL,
    raw          JSONB
);

CREATE INDEX IF NOT EXISTS idx_runtime_events_pod ON runtime_events(pod_name, namespace);
CREATE INDEX IF NOT EXISTS idx_runtime_events_type ON runtime_events(event_type);

-- drift_alerts: detected divergence between static definition and runtime
CREATE TABLE IF NOT EXISTS drift_alerts (
    id          BIGSERIAL PRIMARY KEY,
    finding_id  BIGINT REFERENCES findings(id),
    event_id    BIGINT REFERENCES runtime_events(id),
    drift_type  TEXT        NOT NULL,  -- undeclared_port / unknown_process / policy_violation
    description TEXT        NOT NULL,
    risk_score  FLOAT4,
    detected_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_drift_alerts_type ON drift_alerts(drift_type);

-- remediations: suggested fix YAML
CREATE TABLE IF NOT EXISTS remediations (
    id           BIGSERIAL PRIMARY KEY,
    finding_id   BIGINT REFERENCES findings(id),
    remed_type   TEXT        NOT NULL,  -- network_policy / rbac_downgrade / rbac_min_verbs
    yaml_patch   TEXT        NOT NULL,
    diff_summary TEXT,
    generated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_remediations_finding ON remediations(finding_id);

-- 設計メモ: なぜDBを用いるのか / NoSQLではダメなのか / ただの文字列検査ではダメなのか など
--   → 5フェーズ間の共有ハブ、宣言×実挙動の突合(JOIN)、スコア集約、状態復元のため（詳細は設計書参照）。