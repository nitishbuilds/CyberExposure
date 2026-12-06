with counts as (
    select 'nvd' as source,
           (select count(*) from {{ source('ce_stage', 'nvd') }}) as staging_rows,
           (select count(*) from {{ ref('dim_cve') }}) as model_rows
    union all
    select 'epss',
           (select count(*) from {{ source('ce_stage', 'epss') }}),
           (select count(*) from {{ ref('fact_epss_daily') }})
    union all
    select 'kev',
           (select count(*) from {{ source('ce_stage', 'kev') }}),
           (select count(*) from {{ ref('kev_intelligence') }})
    union all
    select 'certin',
           (select count(*) from {{ source('ce_stage', 'certin') }}),
           (select count(*) from {{ ref('bridge_certin_cve') }})
)
select * from counts where staging_rows <> model_rows
