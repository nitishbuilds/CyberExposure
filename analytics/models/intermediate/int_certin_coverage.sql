select cve, count(*) as advisory_count
from {{ ref('stg_certin') }}
group by cve
