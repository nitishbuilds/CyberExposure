select advisory, cve
from {{ ref('stg_certin') }}
