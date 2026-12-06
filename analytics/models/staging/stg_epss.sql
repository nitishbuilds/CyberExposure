select cve, score_date, score, percentile, model, digest, sync_id
from {{ source('ce_stage', 'epss') }}
