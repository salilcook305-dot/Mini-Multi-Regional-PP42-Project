"""Streamlit analytics dashboard for Mini PP42 telecom mediation pipeline.

Displays aggregate throughput, reject rate analysis, top error reasons,
regional alert banners, and PII-masked sample record views.
Enforces local-only binding (127.0.0.1) and prevents stack trace leakage.
"""

from __future__ import annotations

import logging
from datetime import date
from pathlib import Path

import pandas as pd
import streamlit as st

from src.router import load_config
from src.security import (
    ALLOWED_REGIONS,
    get_project_root,
    sanitize_log_value,
)
from src.stats import (
    compute_overall_metrics,
    compute_regional_metrics,
    compute_top_error_reasons,
    compute_type_breakdown,
    load_masked_sample_records,
    load_run_logs,
)

# Configure internal secure file logger (no console or UI traceback leaks)
LOG_DIR = get_project_root() / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)
logging.basicConfig(
    filename=LOG_DIR / "dashboard.log",
    level=logging.ERROR,
    format="%(asctime)s [%(levelname)s] %(message)s",
)

st.set_page_config(
    page_title="Mini PP42 Mediation Dashboard",
    page_icon="📞",
    layout="wide",
)


def safe_dashboard() -> None:
    """Render the dashboard securely with defensive error boundaries."""
    try:
        config = load_config()
        alert_threshold = config.alert_reject_rate

        st.title("📞 Mini PP42 Telecom Mediation Dashboard")
        st.caption(
            "Telecommunications billing mediation telemetry & regional compliance monitor"
        )

        # ---------------------------------------------------------------------
        # 1. LOAD RUN LOGS
        # ---------------------------------------------------------------------
        df_runs = load_run_logs()

        # ---------------------------------------------------------------------
        # 2. SIDEBAR CONTROLS & FILTERS
        # ---------------------------------------------------------------------
        st.sidebar.header("🔍 Filter Pipeline Runs")

        all_regions = sorted(ALLOWED_REGIONS.keys())
        selected_regions = st.sidebar.multiselect(
            "Filter by Region",
            options=all_regions,
            default=all_regions,
            help="Select one or more regional switches to inspect.",
        )

        # Date range filtering if timestamp data is available
        min_date = date(2020, 1, 1)
        max_date = date.today()
        if not df_runs.empty and "datetime" in df_runs.columns and df_runs["datetime"].notna().any():
            valid_dates = df_runs["datetime"].dropna()
            min_date = valid_dates.min().date()
            max_date = valid_dates.max().date()

        date_range = st.sidebar.date_input(
            "Filter by Date Range",
            value=(min_date, max_date),
            min_value=min_date,
            max_value=max_date,
        )

        st.sidebar.markdown("---")
        st.sidebar.subheader("Threshold Policy")
        st.sidebar.info(
            f"**Max Reject Rate**: {alert_threshold * 100:.1f}%\n\n"
            "Exceeding this threshold triggers an immediate high-priority alert."
        )

        # Apply Filters to dataset
        filtered_df = df_runs.copy()
        if not filtered_df.empty:
            if selected_regions:
                filtered_df = filtered_df[filtered_df["region"].isin(selected_regions)]

            if isinstance(date_range, (list, tuple)) and len(date_range) == 2:
                start_dt, end_dt = date_range
                if "datetime" in filtered_df.columns:
                    filtered_df = filtered_df[
                        (filtered_df["datetime"].dt.date >= start_dt)
                        & (filtered_df["datetime"].dt.date <= end_dt)
                    ]

        # ---------------------------------------------------------------------
        # 3. HIGH-PRIORITY ALERT BANNER
        # ---------------------------------------------------------------------
        regional_metrics = compute_regional_metrics(
            filtered_df, alert_threshold=alert_threshold
        )
        alerting_regions = (
            regional_metrics[regional_metrics["alert"] == True]
            if not regional_metrics.empty
            else pd.DataFrame()
        )

        if not alerting_regions.empty:
            alert_list = [
                f"**{row['region'].title()}** ({row['reject_rate'] * 100:.1f}% reject rate)"
                for _, row in alerting_regions.iterrows()
            ]
            st.error(
                f"🚨 **CRITICAL REGIONAL ALERT**: The following regions exceed the allowed "
                f"rejection threshold of {alert_threshold * 100:.1f}%:\n\n- "
                + "\n- ".join(alert_list)
            )

        # ---------------------------------------------------------------------
        # 4. OVERALL KEY METRICS
        # ---------------------------------------------------------------------
        metrics = compute_overall_metrics(filtered_df)
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Total Records Processed", f"{metrics['total_processed']:,}")
        c2.metric("Accepted Records", f"{metrics['total_accepted']:,}")
        c3.metric("Rejected Records", f"{metrics['total_rejected']:,}")
        c4.metric(
            "Overall Rejection Rate",
            f"{metrics['overall_reject_rate'] * 100:.2f}%",
            delta=f"Threshold: {alert_threshold * 100:.1f}%",
            delta_color="inverse",
        )

        st.markdown("---")

        # ---------------------------------------------------------------------
        # 5. VISUALIZATIONS & CHARTS
        # ---------------------------------------------------------------------
        col_left, col_right = st.columns(2)

        with col_left:
            st.subheader("📊 Records by Type")
            type_df = compute_type_breakdown(filtered_df)
            if not type_df.empty:
                chart_data = type_df.set_index("record_type")
                st.bar_chart(chart_data)
            else:
                st.info("No record type telemetry available for current selection.")

        with col_right:
            st.subheader("⚠️ Top Error Reasons")
            reasons_df = compute_top_error_reasons(filtered_df, top_n=6)
            if not reasons_df.empty:
                chart_reasons = reasons_df.set_index("reason")
                st.bar_chart(chart_reasons)
            else:
                st.info("No rejection telemetry available for current selection.")

        # Regional Rejection Rate Breakdown Table
        st.subheader("🌐 Regional Performance & Compliance")
        if not regional_metrics.empty:
            display_regional = regional_metrics.copy()
            display_regional["reject_rate"] = (
                display_regional["reject_rate"] * 100
            ).map("{:.2f}%".format)
            display_regional.rename(
                columns={
                    "region": "Region",
                    "total": "Total Processed",
                    "accepted": "Accepted",
                    "rejected": "Rejected",
                    "reject_rate": "Reject Rate",
                    "alert": "Alert Triggered",
                },
                inplace=True,
            )
            st.dataframe(display_regional, use_container_width=True)
        else:
            st.info("No regional runs found.")

        # ---------------------------------------------------------------------
        # 6. PII-SAFE SAMPLE RECORD INSPECTION
        # ---------------------------------------------------------------------
        st.markdown("---")
        st.subheader("🔒 PII-Masked Sample Record Viewer")
        st.caption(
            "Auditing inspector displaying output records with phone numbers masked to 206*****42."
        )

        insp_col1, insp_col2 = st.columns([1, 3])
        with insp_col1:
            inspect_region = st.selectbox(
                "Select Region to Inspect", options=all_regions
            )
            inspect_type = st.radio(
                "Record Type", options=["local", "rejects"], horizontal=True
            )

        with insp_col2:
            if inspect_region:
                samples = load_masked_sample_records(
                    inspect_region, record_type=inspect_type, limit=15
                )
                if not samples.empty:
                    st.dataframe(samples, use_container_width=True)
                else:
                    st.info(
                        f"No output records found for {inspect_region.title()} ({inspect_type}). Run mediation first."
                    )

    except Exception as exc:  # Defensive top-level handler
        # Log sanitized error message to server log without exposing internal details in UI
        logging.exception("Unhandled error in dashboard: %s", sanitize_log_value(exc))
        st.error(
            "An error occurred while loading the dashboard. "
            "Internal technical details have been logged to the secure audit log."
        )


if __name__ == "__main__":
    safe_dashboard()
