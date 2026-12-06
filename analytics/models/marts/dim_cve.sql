{{ config(
    materialized='incremental',
    unique_key='cve',
    incremental_strategy='merge',
    on_schema_change='fail',
    post_hook=[
        'create unique index if not exists dim_cve_key_idx on {{ this }} (cve)',
        'create index if not exists dim_cve_sync_idx on {{ this }} (sync_id)'
    ]
) }}

select cve, published, modified, status, cvss, cvss_version, cvss_source, cvss_type, sync_id
from {{ ref('stg_nvd') }}
{% if is_incremental() %}
where sync_id > (select coalesce(max(sync_id), 0) from {{ this }})
{% endif %}
