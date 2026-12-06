select advisory, cve
from {{ ref('bridge_certin_cve') }}
group by advisory, cve
having count(*) <> 1
