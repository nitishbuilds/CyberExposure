select coalesce(stage.cve, dim.cve) as cve
from {{ ref('stg_nvd') }} as stage
full outer join {{ ref('dim_cve') }} as dim using (cve)
where stage.cve is null or dim.cve is null
   or (stage.published, stage.modified, stage.status, stage.cvss, stage.cvss_version,
       stage.cvss_source, stage.cvss_type, stage.sync_id)
      is distinct from
      (dim.published, dim.modified, dim.status, dim.cvss, dim.cvss_version,
       dim.cvss_source, dim.cvss_type, dim.sync_id)
