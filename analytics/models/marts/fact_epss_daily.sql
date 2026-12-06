select cve, score_date, score, percentile, model
from {{ ref('stg_epss') }}
