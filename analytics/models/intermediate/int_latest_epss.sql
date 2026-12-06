select cve, score_date, score, percentile, model
from {{ ref('stg_epss') }}
where score_date = (select max(score_date) from {{ ref('stg_epss') }})
