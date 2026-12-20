CREATE TABLE IF NOT EXISTS security_alerts (
    alert_id UUID DEFAULT gen_random_uuid(),
    source_ip INET NOT NULL,
    rule_triggered VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL, -- LOW, MEDIUM, HIGH, CRITICAL
    risk_score INT NOT NULL,
    event_count INT NOT NULL,
    metadata JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (alert_id, created_at)
) PARTITION BY RANGE (created_at);

CREATE INDEX IF NOT EXISTS idx_alerts_ip_severity_time
ON security_alerts (source_ip, severity, created_at DESC);

CREATE TABLE IF NOT EXISTS security_alerts_default
PARTITION OF security_alerts DEFAULT;

-- Concrete daily partition example (can be created manually or managed by pg_partman):
-- CREATE TABLE IF NOT EXISTS security_alerts_2026_12_20
-- PARTITION OF security_alerts
-- FOR VALUES FROM ('2026-12-20 00:00:00+00') TO ('2026-12-21 00:00:00+00');

-- Optional pg_partman automated partition management (safe on vanilla Postgres).
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'pg_partman') THEN
        CREATE EXTENSION IF NOT EXISTS pg_partman;
        PERFORM partman.create_parent(
            p_parent_table := 'public.security_alerts',
            p_control := 'created_at',
            p_interval := '1 day',
            p_premake := 7
        );
    END IF;
END
$$;
