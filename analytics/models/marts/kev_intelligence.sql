select cve, vendor, product, date_added, due_date, ransomware
from {{ ref('stg_kev') }}
