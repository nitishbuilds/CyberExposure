select distinct advisory, issue_date, severity, source_url
from {{ ref('stg_certin') }}
