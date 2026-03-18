"""
SmartBugs Evaluation Analysis for ResolType / Resolver
=======================================================
Produces publication-quality figures and a LaTeX table suitable for ICSE.

Usage:
    python smartbugs/results/analyze.py [--parsed-dir <path>] [--out-dir <path>]

Outputs (written to <out-dir>/):
    figures/fig_detection_heatmap.png   -- heat-map of per-tool per-category detection rates
    figures/fig_detection_bars.png      -- grouped bar chart: detection rate by category
    figures/fig_resolver_findings.png   -- Resolver finding-type prevalence by category
    figures/fig_analysis_time.png           -- analysis-time distribution per category (Resolver only)
    figures/fig_analysis_time_all_tools.png -- analysis-time distribution per category for all tools
    figures/fig_reliability.png         -- tool reliability (successful-run %)
    table_detection.tex                 -- LaTeX booktabs table ready to use with \\input{}
    figures/fig_overall_counts.png      -- concrete counts: overall detected vs successful
    summary.txt                         -- plain-text summary statistics
    resolver_misses.csv                 -- contracts where Resolver reported no findings
    resolver_misses.md                  -- grouped human-readable miss report
"""

import argparse
import csv
import os
import sys
import textwrap
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # headless rendering
import matplotlib.pyplot as plt
import matplotlib.ticker as mticker
import numpy as np
import pandas as pd
import seaborn as sns

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

TOOL_DISPLAY = {
    "resolver": "Resolver",
    "slither-0.11.3": "Slither",
    "solhint-6.0.0": "Solhint",
    "securify2": "Securify2",
    "ccc": "CCC",
}

# Ordered list of tools for all outputs (Resolver first for prominence)
TOOLS_ORDER = ["resolver", "slither-0.11.3", "solhint-6.0.0", "securify2", "ccc"]

CATEGORY_DISPLAY = {
    "reentrancy": "Reentrancy",
    "access_control": "Access Control",
    "arithmetic": "Arithmetic",
    "unchecked_low_level_calls": "Unchecked Calls",
    "bad_randomness": "Bad Randomness",
    "front_running": "Front Running",
    "denial_of_service": "Denial of Service",
    "short_addresses": "Short Address",
    "time_manipulation": "Time Manip.",
    "other": "Other",
}


def ordered_categories(categories: list[str]) -> list[str]:
    """Return categories in CATEGORY_DISPLAY order, then unknown categories."""
    category_set = set(categories)
    preferred = [c for c in CATEGORY_DISPLAY.keys() if c in category_set]
    extras = sorted(c for c in category_set if c not in CATEGORY_DISPLAY)
    return preferred + extras


# Slither findings strongly related to security (excludes pure linting/style)
SLITHER_SECURITY = {
    "reentrancy_eth",
    "reentrancy_benign",
    "reentrancy_no_eth",
    "reentrancy_events",
    "reentrancy_unlimited_gas",
    "arbitrary_send_eth",
    "unchecked_send",
    "unchecked_lowlevel",
    "unchecked_transfer",
    "unchecked_return",
    "tx_origin",
    "controlled_delegatecall",
    "controlled_array_length",
    "timestamp",
    "weak_prng",
    "incorrect_equality",
    "tautology",
    "integer_overflow",
    "integer_underflow",
    "uninitialized_state",
    "uninitialized_storage",
    "shadowing_local",
    "shadowing_builtin",
    "assembly",
    "missing_zero_check",
    "calls_loop",
    "costly_loop",
    "divide_before_multiply",
    "boolean_equal",
    "encode_packed_collision",
    "dead_code",
    "delegatecall_loop",
    "suicidal",
    "low_level_calls",
}

# Solhint findings that are security-relevant (not pure style)
SOLHINT_SECURITY = {
    "reentrancy",
    "check_send_result",
    "multiple_sends",
    "not_rely_on_block_hash",
    "avoid_call_value",
    "avoid_low_level_calls",
    "avoid_sha3",
    "avoid_suicide",
    "avoid_throw",
    "avoid_tx_origin",
    "no_inline_assembly",
    "no_complex_fallback",
}

# Publication colours (colourblind-safe, 5 tools)
PALETTE = ["#0077BB", "#EE7733", "#009988", "#CC3311", "#AA3377"]

# Figure geometry for IEEE two-column format
FIGW_FULL = 7.0  # inches – full page width
FIGW_HALF = 3.33  # inches – half page width (one column)
FIGH_STD = 4.0

RC = {
    "font.family": "serif",
    "font.size": 9,
    "axes.titlesize": 9,
    "axes.labelsize": 8,
    "xtick.labelsize": 7,
    "ytick.labelsize": 7,
    "legend.fontsize": 7,
    "figure.dpi": 300,
    "pdf.fonttype": 42,  # embed fonts
    "ps.fonttype": 42,
}

RESOLVER_FINDING_LABELS = {
    "assertion_warning": "AW",
    "arithmetic_warning": "ARITH",
    "cei_violation": "CEI",
}

# ---------------------------------------------------------------------------
# Data loading & parsing
# ---------------------------------------------------------------------------


def parse_pg_array(raw: str) -> list[str]:
    """Parse a PostgreSQL-style array literal like {a,b,c} into a list."""
    raw = raw.strip()
    if raw in ("", "{}"):
        return []
    inner = raw[1:-1]
    return [tok.strip().lower() for tok in inner.split(",") if tok.strip()]


def is_successful_run(fails: str) -> bool:
    """Return True if the tool completed without crash or timeout."""
    return parse_pg_array(fails) == []


def is_any_finding(findings: str) -> bool:
    return parse_pg_array(findings) != []


def is_security_finding(findings: str, toolid: str) -> bool:
    """
    Return True when the tool produced at least one *security-relevant* finding.

    For Resolver and CCC every finding is security-relevant by design.
    For Slither and Solhint we restrict to a curated security-finding set to
    avoid inflating detection via pure style warnings.
    Securify2 findings are empty in this dataset (mostly crashes), so we also
    keep the 'any finding' rule for it.
    """
    items = set(parse_pg_array(findings))
    if not items:
        return False
    if toolid == "slither-0.11.3":
        return bool(items & SLITHER_SECURITY)
    if toolid == "solhint-6.0.0":
        return bool(items & SOLHINT_SECURITY)
    return True  # resolver, securify2, ccc


def load_data(parsed_dir: str) -> pd.DataFrame:
    records = []
    for fpath in sorted(Path(parsed_dir).glob("results_*.csv")):
        category = fpath.stem.replace("results_", "")
        with open(fpath, newline="") as fh:
            for row in csv.DictReader(fh):
                records.append(
                    {
                        "category": category,
                        "filename": row["filename"],
                        "basename": row["basename"],
                        "toolid": row["toolid"],
                        "duration": float(row["duration"]) if row["duration"] else 0.0,
                        "exit_code": row["exit_code"],
                        "findings_raw": row["findings"],
                        "fails_raw": row["fails"],
                        "successful": is_successful_run(row["fails"]),
                        # Only count findings from successful (non-crashed, non-timed-out) runs
                        "any_finding": is_successful_run(row["fails"])
                        and is_any_finding(row["findings"]),
                        "sec_finding": is_successful_run(row["fails"])
                        and is_security_finding(row["findings"], row["toolid"]),
                    }
                )
    df = pd.DataFrame(records)
    return df


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------


def compute_metrics(df: pd.DataFrame) -> dict:
    """
    Return a dict with keys:
        det_rate      -- DataFrame[tool × category] of detection rate (security finding)
        det_any       -- DataFrame[tool × category] of "any finding" detection rate
        success_rate  -- DataFrame[tool × category] of successful-run rate
        overall       -- DataFrame[tool] of aggregated stats
        counts        -- DataFrame[tool × category] of total contract counts
    """
    cats = ordered_categories(df["category"].dropna().astype(str).tolist())
    # Active tools are those both present in data and explicitly enabled in
    # TOOL_DISPLAY. This allows users to exclude tools by removing them from
    # TOOL_DISPLAY without touching raw results.
    tools = [t for t in TOOLS_ORDER if t in df["toolid"].unique() and t in TOOL_DISPLAY]

    det_sec = {}
    det_any = {}
    suc_rate = {}
    totals = {}
    overall_rows = []

    for tool in tools:
        det_sec[tool] = {}
        det_any[tool] = {}
        suc_rate[tool] = {}
        totals[tool] = {}
        tdf = df[df["toolid"] == tool]
        for cat in cats:
            cdf = tdf[tdf["category"] == cat]
            n = len(cdf)
            totals[tool][cat] = n
            if n == 0:
                det_sec[tool][cat] = np.nan
                det_any[tool][cat] = np.nan
                suc_rate[tool][cat] = np.nan
                continue
            suc_rate[tool][cat] = cdf["successful"].sum() / n
            det_sec[tool][cat] = cdf["sec_finding"].sum() / n
            det_any[tool][cat] = cdf["any_finding"].sum() / n

        # Overall
        overall_rows.append(
            {
                "tool": TOOL_DISPLAY[tool],
                "total": len(tdf),
                "successful": int(tdf["successful"].sum()),
                "success_pct": 100 * tdf["successful"].mean(),
                "detected_sec": int(tdf["sec_finding"].sum()),
                "det_sec_pct": 100 * tdf["sec_finding"].mean(),
                "detected_any": int(tdf["any_finding"].sum()),
                "det_any_pct": 100 * tdf["any_finding"].mean(),
                "mean_time_s": tdf["duration"].mean(),
                "max_time_s": tdf["duration"].max(),
            }
        )

    det_sec_df = pd.DataFrame(det_sec, index=cats).T
    det_any_df = pd.DataFrame(det_any, index=cats).T
    suc_rate_df = pd.DataFrame(suc_rate, index=cats).T
    totals_df = pd.DataFrame(totals, index=cats).T
    overall_df = pd.DataFrame(overall_rows).set_index("tool")

    return dict(
        det_rate=det_sec_df,
        det_any=det_any_df,
        success_rate=suc_rate_df,
        overall=overall_df,
        counts=totals_df,
        tools=tools,
        cats=cats,
    )


def resolver_findings_breakdown(df: pd.DataFrame) -> pd.DataFrame:
    """
    For Resolver only: count per-category how many contracts contain each
    finding type at least once, plus how many contain no findings.

    AW / ARITH / CEI counts are not mutually exclusive: a single contract may
    contribute to multiple columns if Resolver emitted multiple finding types.
    """
    rdf = df[df["toolid"] == "resolver"].copy()
    cats = ordered_categories(rdf["category"].dropna().astype(str).tolist())
    rows = []
    for cat in cats:
        cdf = rdf[rdf["category"] == cat]
        n = len(cdf)
        findings = cdf["findings_raw"].str.lower()
        aw = findings.apply(lambda s: "assertion_warning" in s)
        arith = findings.apply(lambda s: "arithmetic_warning" in s)
        cei = findings.apply(lambda s: "cei_violation" in s)
        rows.append(
            {
                "category": CATEGORY_DISPLAY.get(cat, cat),
                "AW": int(aw.sum()),
                "ARITH": int(arith.sum()),
                "CEI": int(cei.sum()),
                "None": int((~aw & ~arith & ~cei).sum()),
                "total": n,
            }
        )
    return pd.DataFrame(rows).set_index("category")


# ---------------------------------------------------------------------------
# Figures
# ---------------------------------------------------------------------------


def savefig(fig, path: Path, tight=True):
    path.parent.mkdir(parents=True, exist_ok=True)
    if tight:
        fig.tight_layout()
    fig.savefig(path, format="png", dpi=300, bbox_inches="tight")
    plt.close(fig)
    print(f"  [saved] {path}")


def fig_detection_heatmap(metrics: dict, out_dir: Path):
    """
    Heat-map: rows = tools, cols = vulnerability categories.
    Cell value = security-finding detection rate (0–1).
    """
    plt.rcParams.update(RC)
    data = metrics["det_rate"].copy()
    data.index = [TOOL_DISPLAY.get(t, t) for t in data.index]
    data.columns = [CATEGORY_DISPLAY.get(c, c) for c in data.columns]

    fig, ax = plt.subplots(figsize=(FIGW_FULL, 2.6))
    mask = data.isna()
    cmap = sns.color_palette("Blues", as_cmap=True)
    sns.heatmap(
        data,
        ax=ax,
        annot=True,
        fmt=".0%",
        cmap=cmap,
        vmin=0,
        vmax=1,
        linewidths=0.4,
        linecolor="white",
        mask=mask,
        annot_kws={"size": 6.5},
        cbar_kws={"label": "Detection rate", "shrink": 0.9},
    )
    ax.set_xlabel("")
    ax.set_ylabel("")
    ax.tick_params(axis="x", rotation=35)
    ax.tick_params(axis="y", rotation=0)

    # Bold Resolver row label
    for label in ax.get_yticklabels():
        if "Resolver" in label.get_text():
            label.set_fontweight("bold")

    fig.suptitle(
        "Detection Rates across SmartBugs Vulnerability Categories",
        fontsize=9,
        y=1.01,
    )
    savefig(fig, out_dir / "figures" / "fig_detection_heatmap.png")


def fig_detection_bars(metrics: dict, out_dir: Path):
    """
    Grouped bar chart: one group per vulnerability category,
    bars coloured by tool.  Shows security-finding detection rate.
    """
    plt.rcParams.update(RC)
    data = metrics["det_rate"].copy()
    cats = [str(CATEGORY_DISPLAY.get(c, c) or c) for c in data.columns]
    tools = [TOOL_DISPLAY.get(t, t) for t in data.index]

    data.columns = cats
    data.index = tools

    x = np.arange(len(cats))
    width = 0.15
    n = len(tools)
    offsets = np.linspace(-(n - 1) * width / 2, (n - 1) * width / 2, n)

    fig, ax = plt.subplots(figsize=(FIGW_FULL, FIGH_STD))
    for i, (tool_label, color) in enumerate(zip(tools, PALETTE)):
        vals = data.loc[tool_label, :].values.astype(float)
        bars = ax.bar(
            x + offsets[i],
            vals,
            width,
            label=tool_label,
            color=color,
            edgecolor="white",
            linewidth=0.4,
            alpha=0.92,
        )
        # Bold border for Resolver
        if tool_label == "Resolver":
            for b in bars:
                b.set_edgecolor("black")
                b.set_linewidth(0.8)

    ax.set_xticks(x)
    ax.set_xticklabels(cats, rotation=35, ha="right")
    ax.set_ylabel("Detection rate")
    ax.set_ylim(0, 1.05)
    ax.yaxis.set_major_formatter(mticker.PercentFormatter(xmax=1, decimals=0))
    ax.yaxis.set_minor_locator(mticker.MultipleLocator(0.05))
    ax.grid(axis="y", linestyle=":", linewidth=0.5, alpha=0.7)
    ax.set_axisbelow(True)
    ax.legend(frameon=True, framealpha=0.9, edgecolor="0.8", ncol=3)
    ax.set_title(
        "Security-Finding Detection Rate by Tool and Vulnerability Category",
        pad=4,
    )
    savefig(fig, out_dir / "figures" / "fig_detection_bars.png")


def fig_resolver_findings(df: pd.DataFrame, out_dir: Path):
    """
    Grouped horizontal bar chart: Resolver finding-type prevalence per category.
    AW / ARITH / CEI show the fraction of contracts in a category that contain
    each finding kind at least once. "None" is the miss fraction.
    """
    plt.rcParams.update(RC)
    breakdown = resolver_findings_breakdown(df)
    totals = breakdown["total"]
    plot_df = breakdown[["AW", "ARITH", "CEI", "None"]].div(totals, axis=0)

    colors = {
        "AW": "#0077BB",
        "ARITH": "#33A02C",
        "CEI": "#EE7733",
        "None": "#DDDDDD",
    }

    fig, ax = plt.subplots(figsize=(FIGW_HALF + 1, 3.5))
    y = np.arange(len(plot_df.index))
    height = 0.18
    offsets = np.linspace(-1.5 * height, 1.5 * height, len(colors))
    for (col, clr), offset in zip(colors.items(), offsets):
        vals = np.asarray(plot_df[col].to_numpy(dtype=float), dtype=float)
        ax.barh(
            y + offset, vals, color=clr, label=col, edgecolor="white", linewidth=0.3, height=height
        )

    ax.set_yticks(y)
    ax.set_yticklabels(list(plot_df.index))
    ax.set_xlabel("Fraction of contracts")
    ax.xaxis.set_major_formatter(mticker.PercentFormatter(xmax=1, decimals=0))
    ax.set_xlim(0, 1)
    ax.invert_yaxis()
    ax.grid(axis="x", linestyle=":", linewidth=0.5, alpha=0.7)
    ax.set_axisbelow(True)
    ax.legend(
        loc="lower right",
        frameon=True,
        framealpha=0.9,
        edgecolor="0.8",
        title="Finding type",
    )
    ax.set_title("Resolver: Finding-Type Prevalence per Category", pad=4)
    savefig(fig, out_dir / "figures" / "fig_resolver_findings.png")


def fig_analysis_time(df: pd.DataFrame, out_dir: Path):
    """
    Violin plot (with embedded box) of analysis duration for Resolver,
    one violin per vulnerability category.
    """
    plt.rcParams.update(RC)
    rdf = df[df["toolid"] == "resolver"].copy()
    rdf["cat_display"] = rdf["category"].map(lambda c: CATEGORY_DISPLAY.get(c, c))

    ordered_raw = ordered_categories(rdf["category"].dropna().astype(str).tolist())
    order = [CATEGORY_DISPLAY.get(c, c) for c in ordered_raw]

    fig, ax = plt.subplots(figsize=(FIGW_FULL, 3.2))
    sns.violinplot(
        data=rdf,
        x="cat_display",
        y="duration",
        hue="cat_display",
        order=order,
        ax=ax,
        inner="box",
        cut=0,
        palette=sns.color_palette("Blues_d", len(order)),
        linewidth=0.6,
        density_norm="width",
        legend=False,
    )
    ax.set_xlabel("")
    ax.set_ylabel("Analysis time (s)")
    ax.tick_params(axis="x", rotation=35)
    ax.yaxis.set_minor_locator(mticker.AutoMinorLocator())
    ax.grid(axis="y", linestyle=":", linewidth=0.5, alpha=0.7)
    ax.set_axisbelow(True)
    ax.set_title("Resolver: Analysis-Time Distribution per Vulnerability Category", pad=4)
    savefig(fig, out_dir / "figures" / "fig_analysis_time.png")


def fig_analysis_time_all_tools(df: pd.DataFrame, out_dir: Path):
    """
    Violin plot of overall analysis duration, one violin per tool.
    """
    plt.rcParams.update(RC)
    active_tools = [t for t in TOOLS_ORDER if t in TOOL_DISPLAY]
    tdf = df[df["toolid"].isin(active_tools)].copy()
    tdf["tool_display"] = tdf["toolid"].map(TOOL_DISPLAY)

    tool_order = [TOOL_DISPLAY[t] for t in active_tools]
    palette = [PALETTE[i] for i, t in enumerate(active_tools)]

    fig, ax = plt.subplots(figsize=(FIGW_HALF + 0.5, 3.2))
    sns.violinplot(
        data=tdf,
        x="tool_display",
        y="duration",
        hue="tool_display",
        order=tool_order,
        ax=ax,
        inner="box",
        cut=0,
        palette=palette,
        linewidth=0.6,
        density_norm="width",
        legend=False,
    )
    ax.set_xlabel("")
    ax.set_ylabel("Analysis time (s)")
    ax.yaxis.set_minor_locator(mticker.AutoMinorLocator())
    ax.grid(axis="y", linestyle=":", linewidth=0.5, alpha=0.7)
    ax.set_axisbelow(True)
    ax.set_title("Analysis-Time Distribution per Tool", pad=4)
    savefig(fig, out_dir / "figures" / "fig_analysis_time_all_tools.png")


def fig_reliability(metrics: dict, out_dir: Path):
    """
    Grouped bar chart of successful-run rate per tool and category.
    Complements detection-rate chart by showing tool stability.
    """
    plt.rcParams.update(RC)
    data = metrics["success_rate"].copy()
    cats = [str(CATEGORY_DISPLAY.get(c, c) or c) for c in data.columns]
    tools = [TOOL_DISPLAY.get(t, t) for t in data.index]
    data.columns = cats
    data.index = tools

    x = np.arange(len(cats))
    width = 0.15
    n = len(tools)
    offsets = np.linspace(-(n - 1) * width / 2, (n - 1) * width / 2, n)

    fig, ax = plt.subplots(figsize=(FIGW_FULL, FIGH_STD))
    for i, (tool_label, color) in enumerate(zip(tools, PALETTE)):
        vals = data.loc[tool_label, :].values.astype(float)
        bars = ax.bar(
            x + offsets[i],
            vals,
            width,
            label=tool_label,
            color=color,
            edgecolor="white",
            linewidth=0.4,
            alpha=0.92,
        )
        if tool_label == "Resolver":
            for b in bars:
                b.set_edgecolor("black")
                b.set_linewidth(0.8)

    ax.set_xticks(x)
    ax.set_xticklabels(cats, rotation=35, ha="right")
    ax.set_ylabel("Successful-run rate")
    ax.set_ylim(0, 1.1)
    ax.yaxis.set_major_formatter(mticker.PercentFormatter(xmax=1, decimals=0))
    ax.yaxis.set_minor_locator(mticker.MultipleLocator(0.05))
    ax.grid(axis="y", linestyle=":", linewidth=0.5, alpha=0.7)
    ax.set_axisbelow(True)
    ax.legend(frameon=True, framealpha=0.9, edgecolor="0.8", ncol=3)
    ax.set_title("Tool Reliability: Successful-Run Rate per Category", pad=4)
    savefig(fig, out_dir / "figures" / "fig_reliability.png")


def fig_overall_summary(metrics: dict, out_dir: Path):
    """
    Horizontal paired bar chart: overall detection rate vs. successful-run rate.
    Designed to sit as a compact panel in the paper.
    """
    plt.rcParams.update(RC)
    ov = metrics["overall"].copy()
    ov = ov.loc[[TOOL_DISPLAY[t] for t in metrics["tools"]]]

    det = ov["det_sec_pct"].values / 100
    succ = ov["success_pct"].values / 100
    labels = ov.index.tolist()

    y = np.arange(len(labels))
    height = 0.35

    fig, ax = plt.subplots(figsize=(FIGW_HALF + 0.5, 2.6))
    ax.barh(
        y + height / 2,
        succ,
        height,
        label="Successful run",
        color="#AAAAAA",
        edgecolor="white",
        linewidth=0.4,
    )
    ax.barh(
        y - height / 2,
        det,
        height,
        label="Detected (security)",
        color=PALETTE[0],
        edgecolor="white",
        linewidth=0.4,
    )

    # Bold Resolver label
    ax.set_yticks(y)
    ax.set_yticklabels(labels)
    for tick, lbl in zip(ax.get_yticklabels(), labels):
        if lbl == "Resolver":
            tick.set_fontweight("bold")

    ax.xaxis.set_major_formatter(mticker.PercentFormatter(xmax=1, decimals=0))
    ax.set_xlim(0, 1.05)
    ax.invert_yaxis()
    ax.grid(axis="x", linestyle=":", linewidth=0.5, alpha=0.7)
    ax.set_axisbelow(True)
    ax.legend(loc="lower right", frameon=True, framealpha=0.9, edgecolor="0.8", ncol=1)
    ax.set_title("Overall: Detection vs. Reliability", pad=4)
    savefig(fig, out_dir / "figures" / "fig_overall_summary.png")


def fig_overall_counts(metrics: dict, out_dir: Path):
    """
    Grouped bar chart with concrete counts (not rates).
    Shows per tool: number of successful runs and number of detected cases.
    """
    plt.rcParams.update(RC)
    ov = metrics["overall"].copy()
    ordered = [TOOL_DISPLAY[t] for t in metrics["tools"]]
    ov = ov.loc[ordered]

    labels = ov.index.tolist()
    successful = ov["successful"].astype(int).to_numpy()
    detected = ov["detected_sec"].astype(int).to_numpy()

    x = np.arange(len(labels))
    width = 0.35

    fig, ax = plt.subplots(figsize=(FIGW_HALF + 0.7, 2.8))
    bars_success = ax.bar(
        x - width / 2,
        successful,
        width,
        label="Successful runs",
        color="#999999",
        edgecolor="white",
        linewidth=0.4,
    )
    bars_detect = ax.bar(
        x + width / 2,
        detected,
        width,
        label="Detected",
        color=PALETTE[0],
        edgecolor="white",
        linewidth=0.4,
    )

    # Emphasize Resolver bars visually.
    if labels and labels[0] == "Resolver":
        bars_success[0].set_edgecolor("black")
        bars_success[0].set_linewidth(0.9)
        bars_detect[0].set_edgecolor("black")
        bars_detect[0].set_linewidth(0.9)

    for bars in (bars_success, bars_detect):
        for b in bars:
            h = int(round(b.get_height()))
            ax.text(
                b.get_x() + b.get_width() / 2,
                b.get_height() + 1,
                str(h),
                ha="center",
                va="bottom",
                fontsize=6.5,
            )

    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=20, ha="right")
    ax.set_ylabel("Number of cases")
    ymax = int(max(successful.max(initial=0), detected.max(initial=0)))
    ax.set_ylim(0, max(10, ymax + 15))
    ax.grid(axis="y", linestyle=":", linewidth=0.5, alpha=0.7)
    ax.set_axisbelow(True)
    ax.legend(frameon=True, framealpha=0.9, edgecolor="0.8")
    ax.set_title("Overall Counts: Successful and Detected Cases", pad=4)
    savefig(fig, out_dir / "figures" / "fig_overall_counts.png")


# ---------------------------------------------------------------------------
# LaTeX table
# ---------------------------------------------------------------------------


def make_latex_table(metrics: dict) -> str:
    """
    Produce a booktabs LaTeX table:
      Rows    = tools
      Columns = categories + Overall
    Cell value: detection rate (%), with failure rate in subscript.
    Resolver row is typeset in boldface for prominence.
    """
    det = metrics["det_rate"]
    suc = metrics["success_rate"]
    ov = metrics["overall"]
    cats = metrics["cats"]
    tools = metrics["tools"]

    cat_labels = [CATEGORY_DISPLAY.get(c, c) for c in cats]

    def cell(tool, cat):
        d = det.loc[tool, cat]
        s = suc.loc[tool, cat]
        if np.isnan(d):
            return "---"
        det_pct = f"{100*d:.0f}"
        suc_pct = f"{100*s:.0f}"
        return rf"{det_pct}\%{{\tiny /{suc_pct}\%}}"

    def bold(s, do_bold):
        return rf"\textbf{{{s}}}" if do_bold else s

    lines = []
    lines.append(r"\begin{table*}[t]")
    lines.append(r"  \centering")
    lines.append(r"  \setlength{\tabcolsep}{4pt}")
    ncols = 1 + len(cats) + 1
    col_spec = "l" + "r" * len(cats) + "r"
    lines.append(rf"  \begin{{tabular}}{{{col_spec}}}")
    lines.append(r"    \toprule")

    # Header row 1: category names (rotated for compactness)
    header_cats = " & ".join(rf"\rotatebox{{55}}{{\small {lbl}}}" for lbl in cat_labels)
    lines.append(rf"    \textbf{{Tool}} & {header_cats} & \textbf{{Overall}} \\")
    lines.append(r"    \midrule")

    for tool in tools:
        is_resolver = tool == "resolver"
        tool_lbl = bold(TOOL_DISPLAY[tool], is_resolver)

        cells = " & ".join(bold(cell(tool, cat), is_resolver) for cat in cats)

        # Overall
        dr = ov.loc[TOOL_DISPLAY[tool], "det_sec_pct"]
        sr = ov.loc[TOOL_DISPLAY[tool], "success_pct"]
        overall_cell = rf"{dr:.0f}\%{{\tiny /{sr:.0f}\%}}"
        overall_cell = bold(overall_cell, is_resolver)

        lines.append(rf"    {tool_lbl} & {cells} & {overall_cell} \\")

    lines.append(r"    \bottomrule")
    lines.append(r"  \end{tabular}")
    lines.append(r"  \caption{%")
    lines.append(r"    Detection rates on the SmartBugs benchmark.")
    lines.append(r"    Each cell shows \emph{detection rate}\,/\,\emph{successful-run rate}.")
    lines.append(r"    Detection is counted when the tool reports at least one")
    lines.append(r"    security-relevant finding on a known-vulnerable contract.")
    lines.append(r"    For Slither and Solhint, only findings from a curated")
    lines.append(r"    security-finding vocabulary are counted (style/gas warnings excluded).")
    lines.append(r"    Resolver rows are \textbf{bold}.}")
    lines.append(r"  \label{tab:detection}")
    lines.append(r"\end{table*}")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Summary statistics
# ---------------------------------------------------------------------------


def make_summary(metrics: dict, df: pd.DataFrame) -> str:
    ov = metrics["overall"]
    det = metrics["det_rate"]
    cats = metrics["cats"]
    tools = metrics["tools"]

    res_ov = ov.loc["Resolver"]
    res_det = det.loc["resolver"]

    breakdown = resolver_findings_breakdown(df)

    lines = [
        "=" * 70,
        "SmartBugs Evaluation Summary – Resolver / ResolType",
        "=" * 70,
        "",
        f"Dataset  : {int(res_ov['total'])} contracts across {len(cats)} vulnerability categories",
        f"Run date : derived from 'runid' field in CSV data",
        "",
        "── Resolver ────────────────────────────────────────────────",
        f"  Successful analyses : {int(res_ov['successful'])}/{int(res_ov['total'])} ({res_ov['success_pct']:.1f}%)",
        f"  Detection rate      : {res_ov['det_sec_pct']:.1f}%  (security-finding metric)",
        f"  Any-finding rate    : {res_ov['det_any_pct']:.1f}%",
        f"  Mean analysis time  : {res_ov['mean_time_s']:.1f}s",
        f"  Max  analysis time  : {res_ov['max_time_s']:.1f}s",
        "",
        "  Per-category detection rates (Resolver):",
    ]
    for cat in cats:
        dr = res_det[cat]
        lines.append(f"    {CATEGORY_DISPLAY.get(cat, cat):<26} {100*dr:5.1f}%")

    lines += [
        "",
        "  Finding-type breakdown (Resolver):",
        "  AW    = assertion_warning: violated safety/property assertion inferred or checked by Resolver.",
        "  ARITH = arithmetic_warning: suspicious arithmetic behavior such as overflow/underflow risk.",
        "  CEI   = cei_violation: checks-effects-interactions ordering is violated or interaction is unsafe.",
        "  None  = Resolver emitted no findings for the sample.",
        "",
        f"  {'Category':<26}  AW  ARITH  CEI  None  Total",
    ]
    for idx_lbl, row in breakdown.iterrows():
        lines.append(
            f"  {idx_lbl:<26}  {row['AW']:>2}  {row['ARITH']:>5}  "
            f"{row['CEI']:>3}  {row['None']:>4}  {row['total']:>5}"
        )

    lines += [
        "",
        "── Baseline tools ──────────────────────────────────────────",
    ]
    for tool in tools:
        if tool == "resolver":
            continue
        ov_row = ov.loc[TOOL_DISPLAY[tool]]
        lines.append(
            f"  {TOOL_DISPLAY[tool]:<14}"
            f"  detect={ov_row['det_sec_pct']:4.1f}%"
            f"  success={ov_row['success_pct']:4.1f}%"
            f"  mean_time={ov_row['mean_time_s']:.1f}s"
        )

    lines += ["", "=" * 70]
    return "\n".join(lines)


def collect_resolver_misses(df: pd.DataFrame) -> pd.DataFrame:
    """
    Return rows where Resolver produced no findings on a sample.
    This includes both successful and unsuccessful runs.
    """
    rdf = df[df["toolid"] == "resolver"].copy()
    rdf["findings_list"] = rdf["findings_raw"].apply(parse_pg_array)
    misses = rdf[rdf["findings_list"].apply(len) == 0].copy()
    misses["category_display"] = misses["category"].map(lambda c: CATEGORY_DISPLAY.get(c, c))
    misses["miss_reason"] = misses["successful"].map(
        lambda ok: "no_findings_successful_run" if ok else "no_findings_unsuccessful_run"
    )
    return misses


def write_resolver_misses_outputs(df: pd.DataFrame, out_dir: Path) -> tuple[Path, Path, int]:
    """
    Export Resolver misses into CSV + Markdown under out_dir.
    Returns (csv_path, md_path, miss_count).
    """
    misses = collect_resolver_misses(df)

    csv_path = out_dir / "resolver_misses.csv"
    md_path = out_dir / "resolver_misses.md"

    cols = [
        "category",
        "category_display",
        "filename",
        "basename",
        "duration",
        "exit_code",
        "successful",
        "findings_raw",
        "fails_raw",
        "miss_reason",
    ]
    export_df = misses[cols].rename(
        columns={
            "duration": "duration_seconds",
            "successful": "successful_run",
            "findings_raw": "findings",
            "fails_raw": "fails",
        }
    )
    export_df.to_csv(csv_path, index=False)

    resolver_total = int((df["toolid"] == "resolver").sum())
    miss_count = len(misses)
    detected = resolver_total - miss_count
    miss_rate = (100.0 * miss_count / resolver_total) if resolver_total else 0.0

    lines = [
        "# Resolver Misses on SmartBugs Parsed Results",
        "",
        "## Summary",
        "",
        f"- Total Resolver samples: {resolver_total}",
        f"- Resolver detections (non-empty findings): {detected}",
        f"- Resolver misses (empty findings): {miss_count}",
        f"- Miss rate: {miss_rate:.1f}%",
        "",
        "## Misses by Category",
        "",
    ]

    for cat in ordered_categories(misses["category"].dropna().astype(str).tolist()):
        cat_all = df[(df["toolid"] == "resolver") & (df["category"] == cat)]
        cat_miss = misses[misses["category"] == cat].sort_values("basename")
        total = len(cat_all)
        m = len(cat_miss)
        rate = (100.0 * m / total) if total else 0.0

        lines.append(f"### {CATEGORY_DISPLAY.get(cat, cat)} ({m}/{total}, {rate:.1f}%)")
        lines.append("")
        lines.append("| Contract | Duration (s) | Exit Code | Successful Run | Miss Reason |")
        lines.append("|---|---:|---:|---:|---|")
        for _, row in cat_miss.iterrows():
            reason = (
                "no findings in successful run"
                if bool(row["successful"])
                else "no findings and run failure"
            )
            lines.append(
                f"| {row['basename']} | {row['duration']:.3f} | {row['exit_code'] or '-'} | "
                f"{str(bool(row['successful'])).lower()} | {reason} |"
            )
        lines.append("")

    md_path.write_text("\n".join(lines), encoding="utf-8")
    return csv_path, md_path, miss_count


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def main():
    parser = argparse.ArgumentParser(
        description="Analyze SmartBugs evaluated results for ICSE submission."
    )
    parser.add_argument(
        "--parsed-dir",
        default=str(Path(__file__).parent / "data" / "parsed"),
        help="Directory containing results_*.csv files",
    )
    parser.add_argument(
        "--out-dir",
        default=str(Path(__file__).parent / "data" / "analysis"),
        help="Output directory for figures, tables, and summary",
    )
    args = parser.parse_args()

    parsed_dir = Path(args.parsed_dir)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"Loading data from {parsed_dir} …")
    df = load_data(str(parsed_dir))
    print(
        f"  Loaded {len(df)} rows, {df['toolid'].nunique()} tools, "
        f"{df['category'].nunique()} categories, "
        f"{df['basename'].nunique()} unique contracts."
    )

    print("Computing metrics …")
    metrics = compute_metrics(df)

    print("Generating figures …")
    fig_detection_heatmap(metrics, out_dir)
    fig_detection_bars(metrics, out_dir)
    fig_resolver_findings(df, out_dir)
    fig_analysis_time(df, out_dir)
    fig_analysis_time_all_tools(df, out_dir)
    fig_reliability(metrics, out_dir)
    fig_overall_summary(metrics, out_dir)
    fig_overall_counts(metrics, out_dir)

    print("Writing LaTeX table …")
    tex = make_latex_table(metrics)
    table_path = out_dir / "table_detection.tex"
    table_path.write_text(tex, encoding="utf-8")
    print(f"  [saved] {table_path}")

    print("Writing summary …")
    summary = make_summary(metrics, df)
    summary_path = out_dir / "summary.txt"
    summary_path.write_text(summary, encoding="utf-8")
    print(f"  [saved] {summary_path}")

    print("Writing Resolver miss list …")
    miss_csv_path, miss_md_path, miss_count = write_resolver_misses_outputs(df, out_dir)
    print(f"  [saved] {miss_csv_path}")
    print(f"  [saved] {miss_md_path}")
    print(f"  Resolver misses (empty findings): {miss_count}")
    print()
    print(summary)


if __name__ == "__main__":
    main()
