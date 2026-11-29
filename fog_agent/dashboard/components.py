"""Display pieces of the dashboard: Plotly figures (testable without Streamlit) and Streamlit widgets."""

from __future__ import annotations

from datetime import datetime

import pandas as pd
import plotly.graph_objects as go

from fog_agent.dashboard.data_service import NodeCard, Overview

#: Colours by meaning, used consistently across figures.
DECISION_COLOURS = {"confirm": "#c0392b", "reject": "#2e86c1", "abstain": "#95a5a6"}
STATUS_COLOURS = {"provisional": "#f5b041", "quorum_reached": "#af7ac5", "final": "#27ae60",
                  "insufficient_participation": "#7f8c8d"}


# --- Figures --------------------------------------------------------------------------------


def _empty_figure(message: str) -> go.Figure:
    figure = go.Figure()
    figure.add_annotation(text=message, showarrow=False, font={"size": 14})
    figure.update_xaxes(visible=False)
    figure.update_yaxes(visible=False)
    figure.update_layout(height=260, margin={"l": 10, "r": 10, "t": 30, "b": 10})
    return figure


def votes_figure(frame: pd.DataFrame, *, max_rounds: int = 30) -> go.Figure:
    """Confirm / reject / abstain votes per round (stacked), as counted by the round's origin node."""
    if frame.empty:
        return _empty_figure("No voting round yet")
    rows = frame.head(max_rounds)
    labels = [f"{a[:10]}… r{r}" for a, r in zip(rows["alert_id"], rows["round"], strict=True)]
    figure = go.Figure([
        go.Bar(name=decision, x=labels, y=rows[decision], marker_color=colour,
               hovertemplate=f"%{{x}}<br>{decision}: %{{y}}<extra></extra>")
        for decision, colour in DECISION_COLOURS.items()
    ])
    figure.update_layout(barmode="stack", title="Votes per round (origin node's count)", xaxis_title="alert, round",
                         yaxis_title="votes", yaxis={"dtick": 1}, height=380, legend_title_text="decision",
                         margin={"l": 10, "r": 10, "t": 50, "b": 10})
    return figure


def round_status_figure(statuses: dict[str, int]) -> go.Figure:
    """How many rounds are in each state."""
    if not statuses:
        return _empty_figure("No voting round yet")
    names = [name for name in STATUS_COLOURS if name in statuses] + [n for n in statuses if n not in STATUS_COLOURS]
    figure = go.Figure(go.Bar(
        x=[name.replace("_", " ") for name in names], y=[statuses[name] for name in names],
        marker_color=[STATUS_COLOURS.get(name, "#566573") for name in names],
        hovertemplate="%{x}: %{y}<extra></extra>",
    ))
    figure.update_layout(title="Rounds by status", yaxis_title="rounds", yaxis={"dtick": 1}, height=320,
                         margin={"l": 10, "r": 10, "t": 50, "b": 10})
    return figure


def response_time_figure(frame: pd.DataFrame) -> go.Figure:
    """``GET /health`` response time per node, as measured by the dashboard."""
    measured = frame.dropna(subset=["response_ms"]) if not frame.empty else frame
    if measured.empty:
        return _empty_figure("No node answered")
    figure = go.Figure(go.Bar(x=measured["node"], y=measured["response_ms"], marker_color="#5d6d7e",
                              hovertemplate="%{x}: %{y} ms<extra></extra>"))
    figure.update_layout(title="API response time (GET /health)", yaxis_title="ms", height=300,
                         margin={"l": 10, "r": 10, "t": 50, "b": 10})
    return figure


def events_over_time_figure(frame: pd.DataFrame) -> go.Figure:
    """Events shown on the page, per minute and per node."""
    if frame.empty:
        return _empty_figure("No event matches")
    counts = (frame.assign(minute=pd.to_datetime(frame["timestamp"], utc=True).dt.floor("min"))
              .groupby(["minute", "node"]).size().reset_index(name="events"))
    figure = go.Figure([
        go.Bar(name=node, x=group["minute"], y=group["events"]) for node, group in counts.groupby("node")
    ])
    figure.update_layout(barmode="stack", title="Events shown, per minute", yaxis_title="events", height=300,
                         margin={"l": 10, "r": 10, "t": 50, "b": 10})
    return figure


# --- Streamlit widgets ------------------------------------------------------------------------


def _ago(moment: datetime | None, now: datetime) -> str:
    if moment is None:
        return "never (this session)"
    seconds = max(0, int((now - moment).total_seconds()))
    return f"{seconds} s ago" if seconds < 120 else f"{seconds // 60} min ago"


def render_overview(st, metrics: Overview) -> None:  # noqa: ANN001 - the streamlit module
    first = st.columns(3)
    first[0].metric("Configured nodes", metrics.configured_nodes)
    first[1].metric("Online nodes", metrics.online_nodes)
    first[2].metric("Offline nodes", len(metrics.offline_nodes),
                    help=", ".join(metrics.offline_nodes) or None)
    second = st.columns(3)
    note = f"From {len(metrics.reporting_nodes)} of {metrics.configured_nodes} nodes"
    second[0].metric("Collected events", f"{metrics.events:,}", help=note)
    second[1].metric("Security alerts", f"{metrics.alerts:,}", help=f"Alerts raised by the nodes. {note}")
    second[2].metric("Received peer alerts", f"{metrics.peer_alerts:,}", help=note)
    if metrics.not_reporting:
        st.caption(f"Totals include {', '.join(metrics.reporting_nodes) or 'no node'} only; "
                   f"no counters from {', '.join(metrics.not_reporting)} (offline, or no GET /status).")


def render_node_card(st, card: NodeCard, now: datetime) -> None:  # noqa: ANN001
    with st.container(border=True):
        badge = "🟢 online" if card.online else "🔴 offline"
        st.subheader(f"{card.node_id}  {badge}")
        st.text(f"API  http://{card.address}")
        left, right = st.columns(2)
        left.metric("API", card.api_status if len(card.api_status) < 20 else "error",
                    help=None if card.online else card.api_status)
        left.metric("Response time", f"{card.response_ms:.0f} ms" if card.response_ms is not None else "—")
        right.metric("Node status", card.node_status or "—")
        right.metric("Peers online", f"{card.peers_online}/{card.peers_total}" if card.peers_total is not None else "—")
        st.caption(f"Last answer to this dashboard: {_ago(card.last_success, now)}")
        if not card.online:
            st.error(card.api_status)
        for problem in card.problems:
            st.warning(problem)
        if card.peer_view:
            st.caption("Its view of its peers: " + ", ".join(
                f"{peer} {status} (last seen {_ago(seen, now)})" for peer, status, seen in card.peer_view))


def render_table(st, frame: pd.DataFrame, empty_message: str) -> None:  # noqa: ANN001
    if frame.empty:
        st.info(empty_message)
    else:
        st.dataframe(frame, width="stretch", hide_index=True)


def render_failures(st, failures: dict[str, str]) -> None:  # noqa: ANN001
    for node_id, error in failures.items():
        st.warning(f"{node_id}: {error}. Its data is missing from this page; the other nodes are shown.")
