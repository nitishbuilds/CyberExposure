select cve, published, modified, status, cvss, cvss_version, cvss_source, cvss_type, digest, sync_id
from {{ source('ce_stage', 'nvd') }}
