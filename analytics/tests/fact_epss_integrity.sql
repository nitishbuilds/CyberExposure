select cve, score_date
from {{ ref('fact_epss_daily') }}
group by cve, score_date
having count(*) > 1 or min(score) < 0 or max(score) > 1
    or min(percentile) < 0 or max(percentile) > 1
