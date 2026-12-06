CREATE TABLE IF NOT EXISTS ce_ops.sync_runs (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    finished_at timestamptz,
    rows_copied integer,
    partitions jsonb
);

CREATE TABLE IF NOT EXISTS ce_ops.nvd_loads (
    partition_id text NOT NULL,
    digest text NOT NULL,
    loaded_at timestamptz NOT NULL,
    PRIMARY KEY (partition_id, digest)
);

CREATE TABLE IF NOT EXISTS ce_ops.snapshot_state (
    source text NOT NULL CHECK (source IN ('kev', 'epss', 'certin')),
    partition_id text NOT NULL,
    digest text NOT NULL,
    PRIMARY KEY (source, partition_id)
);

CREATE TABLE IF NOT EXISTS ce_ops.reconciliation (
    checked_at timestamptz NOT NULL,
    source text NOT NULL,
    sqlite_rows bigint NOT NULL,
    warehouse_rows bigint NOT NULL,
    differing_groups integer NOT NULL,
    PRIMARY KEY (checked_at, source)
);

CREATE TABLE IF NOT EXISTS ce_stage.nvd (
    cve text PRIMARY KEY,
    published timestamptz NOT NULL,
    modified timestamptz NOT NULL,
    status text,
    cvss double precision CHECK (cvss BETWEEN 0 AND 10),
    cvss_version text,
    cvss_source text,
    cvss_type text,
    digest text NOT NULL,
    sync_id bigint NOT NULL REFERENCES ce_ops.sync_runs (id)
);

CREATE TABLE IF NOT EXISTS ce_stage.kev (
    cve text PRIMARY KEY,
    vendor text,
    product text,
    date_added date,
    due_date date,
    ransomware text,
    digest text NOT NULL,
    sync_id bigint NOT NULL REFERENCES ce_ops.sync_runs (id)
);

CREATE TABLE IF NOT EXISTS ce_stage.epss (
    cve text NOT NULL,
    score_date date NOT NULL,
    score double precision NOT NULL CHECK (score BETWEEN 0 AND 1),
    percentile double precision NOT NULL CHECK (percentile BETWEEN 0 AND 1),
    model text,
    digest text NOT NULL,
    sync_id bigint NOT NULL REFERENCES ce_ops.sync_runs (id),
    PRIMARY KEY (cve, score_date)
);
CREATE INDEX IF NOT EXISTS epss_date_idx ON ce_stage.epss (score_date);

CREATE TABLE IF NOT EXISTS ce_stage.certin (
    advisory text NOT NULL,
    cve text NOT NULL,
    issue_date date,
    severity text,
    source_url text,
    digest text NOT NULL,
    sync_id bigint NOT NULL REFERENCES ce_ops.sync_runs (id),
    PRIMARY KEY (advisory, cve)
);
