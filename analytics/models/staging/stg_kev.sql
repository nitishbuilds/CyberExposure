select cve, vendor, product, date_added, due_date, ransomware, digest, sync_id
from {{ source('ce_stage', 'kev') }}
