select advisory, cve, issue_date, severity, source_url, digest, sync_id
from {{ source('ce_stage', 'certin') }}
