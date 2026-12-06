-- Run as the administrator of the dedicated project cluster.
\if :{?warehouse_db}
\else
\set warehouse_db cyberexposure_warehouse
\endif
SELECT (:'warehouse_db' = 'cyberexposure_warehouse' OR
        :'warehouse_db' ~ '^cyberexposure_fixture_[a-z0-9_]+$') AS project_database
\gset
\if :project_database
\else
\echo Refusing to provision a database outside the project names.
\quit
\endif

SELECT format('CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION', role_name)
FROM (VALUES ('ce_ingest'), ('ce_dbt'), ('ce_dashboard'), ('ce_airflow')) AS roles(role_name)
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = roles.role_name)
\gexec

SELECT format('CREATE DATABASE %I', :'warehouse_db')
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = :'warehouse_db')
\gexec

SELECT 'CREATE DATABASE airflow_metadata OWNER ce_airflow'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'airflow_metadata')
\gexec

REVOKE ALL ON DATABASE :"warehouse_db", airflow_metadata FROM PUBLIC;
GRANT CONNECT ON DATABASE :"warehouse_db" TO ce_ingest, ce_dbt, ce_dashboard;
GRANT TEMP ON DATABASE :"warehouse_db" TO ce_ingest, ce_dbt;
GRANT CONNECT ON DATABASE airflow_metadata TO ce_airflow;
ALTER DATABASE :"warehouse_db" SET jit = off;

\connect :warehouse_db
CREATE SCHEMA IF NOT EXISTS ce_stage AUTHORIZATION ce_ingest;
CREATE SCHEMA IF NOT EXISTS ce_ops AUTHORIZATION ce_ingest;
CREATE SCHEMA IF NOT EXISTS ce_analytics AUTHORIZATION ce_dbt;
GRANT USAGE ON SCHEMA ce_stage TO ce_dbt;
GRANT USAGE ON SCHEMA ce_ops TO ce_dbt, ce_dashboard;
GRANT USAGE ON SCHEMA ce_analytics TO ce_dashboard;
ALTER DEFAULT PRIVILEGES FOR ROLE ce_dbt IN SCHEMA ce_analytics
    GRANT SELECT ON TABLES TO ce_dashboard;
SET ROLE ce_ingest;
\ir schema.sql
GRANT SELECT ON ALL TABLES IN SCHEMA ce_stage, ce_ops TO ce_dbt;
GRANT SELECT ON ce_ops.sync_runs, ce_ops.reconciliation TO ce_dashboard;
RESET ROLE;
