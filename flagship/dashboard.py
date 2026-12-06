"""Streamlit dashboard for the locally built CyberExposure marts."""

import os
import re

import altair as alt
import pandas as pd
import psycopg
import streamlit as st

from warehouse_sync import connect_warehouse

PAGE_SIZE = 25
INTELLIGENCE = "ce_analytics.vulnerability_intelligence"
EPSS = "ce_analytics.fact_epss_daily"

TRIAGE_QUERY = f"""
    SELECT cve AS "CVE", cvss AS "CVSS", epss_probability AS "EPSS",
           kev_catalogue_listed AS "KEV listed",
           certin_advisory_count AS "CERT-In links", score_date AS "EPSS date"
    FROM {INTELLIGENCE}
    WHERE status IS DISTINCT FROM 'Rejected'
      AND cve LIKE %s
      AND (NOT %s OR kev_catalogue_listed)
      AND (NOT %s OR certin_advisory_count > 0)
      AND (%s::double precision IS NULL OR cvss >= %s)
    ORDER BY kev_catalogue_listed DESC, epss_probability DESC NULLS LAST, cvss DESC NULLS LAST, cve
    LIMIT %s OFFSET %s
"""


@st.cache_data(ttl=90, max_entries=64, show_spinner=False)
def fetch(statement: str, values: tuple = (), namespace: str = "") -> pd.DataFrame:
    with connect_warehouse("ce_dashboard") as postgres:
        postgres.execute("SET TRANSACTION READ ONLY")
        postgres.execute("SET LOCAL statement_timeout = '15s'")
        with postgres.cursor() as cursor:
            cursor.execute(statement, values or None)
            return pd.DataFrame.from_records(
                cursor.fetchall(), columns=[column.name for column in cursor.description]
            )


def query(statement: str, *values) -> pd.DataFrame:
    namespace = "/".join(os.environ.get(key, "") for key in ("CE_PG_SOCKET", "CE_PG_PORT", "CE_WAREHOUSE_DB"))
    return fetch(statement, values, namespace)


def results(title: str, frame: pd.DataFrame, columns=None) -> None:
    st.subheader(title)
    if frame.empty:
        st.info("No records matched the current filters.")
        return
    st.dataframe(frame, hide_index=True, width="stretch", column_config=columns)


def score_columns() -> dict:
    return {
        "CVSS": st.column_config.NumberColumn(format="%.1f"),
        "EPSS": st.column_config.NumberColumn(format="%.5f", help="Probability on a 0–1 scale"),
        "KEV listed": st.column_config.CheckboxColumn(),
    }


def priority_page() -> None:
    metrics = query(f"""
        SELECT count(*) AS nvd, count(*) FILTER (WHERE kev_catalogue_listed) AS kev,
               count(epss_probability) AS epss, (SELECT max(score_date) FROM {EPSS}) AS latest_epss
        FROM {INTELLIGENCE}
    """).iloc[0]
    columns = st.columns(4)
    columns[0].metric("NVD CVEs", f"{metrics.nvd:,}")
    columns[1].metric("NVD CVEs in KEV", f"{metrics.kev:,}")
    columns[2].metric("NVD CVEs with latest EPSS", f"{metrics.epss:,}")
    columns[3].metric("Latest loaded EPSS date", str(metrics.latest_epss or "Unavailable"))

    with st.sidebar:
        prefix = st.text_input("CVE prefix", placeholder="CVE-2026").strip().upper()
        kev = st.checkbox("KEV listed only")
        certin = st.checkbox("CERT-In linked only")
        use_threshold = st.checkbox("Filter by CVSS")
        threshold = st.slider("Minimum CVSS", 0.0, 10.0, 7.0, 0.1, disabled=not use_threshold)
        page = int(st.number_input("Page", min_value=1, step=1))
    if prefix and not re.fullmatch(r"[A-Z0-9-]{1,30}", prefix):
        st.warning("Enter a CVE prefix using letters, digits, and hyphens.")
        return

    minimum = threshold if use_threshold else None
    frame = query(TRIAGE_QUERY, prefix + "%", kev, certin, minimum, minimum, PAGE_SIZE, (page - 1) * PAGE_SIZE)
    results("Vulnerability priorities", frame, score_columns())
    st.caption("Ordered by KEV membership, EPSS probability, then CVSS. Rejected CVEs are excluded.")

    bins = query(f"""
        WITH bands AS (
            SELECT CASE WHEN cvss IS NULL THEN 'Unknown' WHEN cvss >= 9 THEN '9–10'
                        WHEN cvss >= 7 THEN '7–8.9' WHEN cvss >= 4 THEN '4–6.9' ELSE '0–3.9' END AS severity,
                   CASE WHEN epss_probability IS NULL THEN 'Unavailable' WHEN epss_probability >= .50 THEN '50–100%'
                        WHEN epss_probability >= .10 THEN '10–49.9%' WHEN epss_probability >= .01 THEN '1–9.9%'
                        ELSE 'Under 1%' END AS probability
            FROM {INTELLIGENCE}
            WHERE status IS DISTINCT FROM 'Rejected'
        )
        SELECT severity, probability, count(*) AS cves FROM bands GROUP BY severity, probability
    """)
    st.subheader("CVSS severity and EPSS probability")
    st.caption("Distribution across the loaded NVD scope, grouped into score bands.")
    chart = alt.Chart(bins).mark_rect().encode(
        x=alt.X("probability:N", title="EPSS", sort=["Under 1%", "1–9.9%", "10–49.9%", "50–100%", "Unavailable"]),
        y=alt.Y("severity:N", title="CVSS", sort=["9–10", "7–8.9", "4–6.9", "0–3.9", "Unknown"]),
        color=alt.Color("cves:Q", title="CVEs", scale=alt.Scale(type="log", scheme="tealblues")),
        tooltip=[alt.Tooltip("severity:N", title="CVSS"), alt.Tooltip("probability:N", title="EPSS"),
                 alt.Tooltip("cves:Q", title="CVEs", format=",")],
    ).properties(height=230)
    st.altair_chart(chart, width="stretch")


def kev_page() -> None:
    with st.sidebar:
        terms = st.text_input("CVE, vendor, or product").strip()
        page = int(st.number_input("Catalogue page", min_value=1, step=1))
    match = "%" + terms.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    frame = query("""
        SELECT kev.cve AS "CVE", kev.vendor AS "Vendor", kev.product AS "Product",
               kev.date_added AS "Date listed", kev.due_date AS "Action due",
               kev.ransomware AS "Known ransomware use", nvd.cve IS NOT NULL AS "NVD match"
        FROM ce_analytics.kev_intelligence AS kev
        LEFT JOIN ce_analytics.dim_cve AS nvd USING (cve)
        WHERE kev.cve ILIKE %s OR kev.vendor ILIKE %s OR kev.product ILIKE %s
        ORDER BY kev.date_added DESC NULLS LAST, kev.cve
        LIMIT %s OFFSET %s
    """, match, match, match, PAGE_SIZE, (page - 1) * PAGE_SIZE)
    results("CISA Known Exploited Vulnerabilities", frame)
    st.caption("CISA lists vulnerabilities with evidence of exploitation. The catalogue includes CVEs outside the loaded NVD scope.")


def epss_page() -> None:
    dates = query(f"SELECT score_date FROM {EPSS} GROUP BY score_date ORDER BY score_date")
    available = dates["score_date"].tolist()
    if not available:
        st.info("Load EPSS snapshots to view score history.")
        return
    cve = st.text_input("CVE identifier", placeholder="CVE-2026-1234").strip().upper()
    if cve:
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
            st.warning("Enter a full CVE identifier.")
        else:
            scores = query(f"""
                SELECT score_date AS "Date", score AS "EPSS", model AS "Model"
                FROM {EPSS} WHERE cve = %s ORDER BY score_date DESC LIMIT 180
            """, cve)
            if not scores.empty:
                st.line_chart(scores, x="Date", y="EPSS", color="Model", width="stretch")
            results("Score observations", scores, score_columns())
    low, high = st.columns(2)
    start = low.selectbox("Compare from", available)
    end = high.selectbox("Compare to", available, index=len(available) - 1)
    if start >= end:
        st.info("Choose two available dates in chronological order.")
        return
    movers = query(f"""
        SELECT before.cve AS "CVE", before.score AS "Earlier EPSS", after.score AS "Later EPSS",
               after.score - before.score AS "Change", after.model AS "Model"
        FROM {EPSS} AS before
        JOIN {EPSS} AS after ON before.cve = after.cve AND before.model = after.model
        WHERE before.score_date = %s AND after.score_date = %s
        ORDER BY abs(after.score - before.score) DESC, before.cve
        LIMIT 25
    """, start, end)
    results("Largest same-model score changes", movers, {
        field: st.column_config.NumberColumn(format="%.5f")
        for field in ("Earlier EPSS", "Later EPSS", "Change")
    })
    st.caption("Comparisons use CVEs observed on both selected dates under the same EPSS model.")


def certin_page() -> None:
    frame = query(f"""
        SELECT bridge.advisory AS "Advisory", bridge.cve AS "CVE", advisory.issue_date AS "Issued",
               advisory.severity AS "CERT-In severity", intel.cvss AS "CVSS", intel.epss_probability AS "EPSS",
               intel.kev_catalogue_listed AS "KEV listed"
        FROM ce_analytics.bridge_certin_cve AS bridge
        JOIN ce_analytics.dim_certin_advisory AS advisory USING (advisory)
        LEFT JOIN {INTELLIGENCE} AS intel USING (cve)
        ORDER BY advisory.issue_date DESC NULLS LAST, bridge.advisory, bridge.cve
        LIMIT 100
    """)
    results("Locally collected CERT-In links", frame, score_columns())
    summary = query(f"""
        SELECT count(*) FILTER (WHERE epss_probability IS NULL) AS "NVD without latest EPSS",
               count(*) FILTER (WHERE cvss IS NULL) AS "NVD without CVSS"
        FROM {INTELLIGENCE}
    """).iloc[0]
    columns = st.columns(2)
    for column, (label, value) in zip(columns, summary.items()):
        column.metric(label, f"{value:,}")
    st.caption("Coverage reflects the loaded data. A missing source match leaves that intelligence unavailable.")


def health_page() -> None:
    source_dates = query(f"""
        SELECT 'NVD' AS "Source", 'Latest CVE modification' AS "Date meaning",
               max((modified AT TIME ZONE 'UTC')::date) AS "Loaded data date"
        FROM ce_analytics.dim_cve
        UNION ALL
        SELECT 'CISA KEV', 'Latest catalogue entry addition', max(date_added)
        FROM ce_analytics.kev_intelligence
        UNION ALL
        SELECT 'FIRST EPSS', 'Latest published score date', max(score_date) FROM {EPSS}
        UNION ALL
        SELECT 'CERT-In', 'Latest advisory issue date', max(issue_date)
        FROM ce_analytics.dim_certin_advisory
    """)
    results("Upstream dates in loaded records", source_dates)
    st.caption("These dates describe the loaded records. Current publisher freshness requires a live source check.")

    runs = query("""
        SELECT id AS "Sync", finished_at AT TIME ZONE 'UTC' AS "Finished (UTC)", rows_copied AS "Rows copied",
               extract(epoch from finished_at - started_at)::numeric(10,2) AS "Seconds"
        FROM ce_ops.sync_runs ORDER BY id DESC LIMIT 12
    """)
    results("PostgreSQL synchronization", runs)
    st.caption("The dbt freshness check uses the last successful PostgreSQL sync. A replay can finish with zero rows copied.")
    checked = query("""
        SELECT source AS "Source", sqlite_rows AS "SQLite rows", warehouse_rows AS "PostgreSQL rows",
               differing_groups AS "Differing groups", checked_at AS "Checked"
        FROM ce_ops.reconciliation
        WHERE checked_at = (SELECT max(checked_at) FROM ce_ops.reconciliation)
        ORDER BY source
    """)
    results("Latest SQLite-to-PostgreSQL count reconciliation", checked)
    trend = query("""
        SELECT year AS "Year", event AS "Event", count(*) AS "CVEs"
        FROM (
            SELECT extract(year from published AT TIME ZONE 'UTC')::int AS year, 'Published' AS event
            FROM ce_analytics.dim_cve
            UNION ALL
            SELECT extract(year from modified AT TIME ZONE 'UTC')::int AS year, 'Modified' AS event
            FROM ce_analytics.dim_cve
        ) AS events
        GROUP BY year, event ORDER BY year, event
    """)
    st.subheader("NVD publication and last-modified trends")
    st.line_chart(trend, x="Year", y="CVEs", color="Event", width="stretch")


def main() -> None:
    st.set_page_config(page_title="CyberExposure", page_icon=None, layout="wide")
    st.title("CyberExposure")
    st.caption("Public vulnerability intelligence from NVD, CISA KEV, FIRST EPSS, and CERT-In")
    pages = {
        "Priorities": priority_page, "KEV catalogue": kev_page, "EPSS history": epss_page,
        "CERT-In and coverage": certin_page, "Pipeline health": health_page,
    }
    page = st.sidebar.radio("Explore", list(pages))
    try:
        pages[page]()
    except psycopg.Error:
        st.error("The local warehouse query failed. Check the PostgreSQL socket, dbt models, and dashboard role.")


if __name__ == "__main__":
    main()
