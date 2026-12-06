with date_bounds as (
    select min((published at time zone 'UTC')::date) as first_date,
           max((modified at time zone 'UTC')::date) as last_date
    from {{ ref('stg_nvd') }}
    union all
    select min(score_date), max(score_date) from {{ ref('stg_epss') }}
    union all
    select min(date_added), max(due_date) from {{ ref('stg_kev') }}
    union all
    select min(issue_date), max(issue_date) from {{ ref('stg_certin') }}
)
select day::date as date_day,
       extract(isoyear from day)::int as iso_year,
       extract(week from day)::int as iso_week,
       extract(month from day)::int as month_number
from generate_series(
    (select min(first_date) from date_bounds),
    (select max(last_date) from date_bounds),
    interval '1 day'
) as dates(day)
