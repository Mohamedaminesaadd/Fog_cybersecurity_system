"""FogShield monitoring dashboard: a read-only client of the fog nodes' own APIs.

    streamlit run fog_agent/dashboard/app.py      # from the repository root (.streamlit/config.toml)

It queries every node directly and shows what each one reports. It is not a
part of the detection or voting system: it never sends anything but GET
requests, never coordinates, and keeps working when nodes are offline.
It listens on 127.0.0.1 only; reach it through an SSH tunnel, never publicly.
"""

from __future__ import annotations

import ipaddress
from datetime import timedelta

import streamlit as st
from pydantic import ValidationError

from fog_agent.dashboard import components, data_service
from fog_agent.dashboard.api_client import ClusterSnapshot, DashboardConfig, EventFilter, FogShieldClient
from fog_agent.models.common import utc_now

PAGES = ("Overview", "Fog nodes", "Security events", "Security alerts", "Collaborative voting", "System health")
TIME_RANGES = {"Last 15 minutes": timedelta(minutes=15), "Last hour": timedelta(hours=1),
               "Last 24 hours": timedelta(days=1), "Last 7 days": timedelta(days=7), "All": None}


@st.cache_resource
def get_client(config: DashboardConfig) -> FogShieldClient:
    return FogShieldClient(config)


def load_snapshot(client: FogShieldClient, refresh_seconds: int) -> ClusterSnapshot:
    @st.cache_data(ttl=refresh_seconds, show_spinner="Querying the fog nodes…")
    def cached(_client: FogShieldClient, nodes: tuple[str, ...]) -> ClusterSnapshot:
        return _client.snapshot()

    return cached(client, tuple(node.node_id for node in client.config.nodes))


def warn_if_exposed() -> None:
    address = st.get_option("server.address")
    try:
        local = bool(address) and ipaddress.ip_address(address).is_loopback
    except ValueError:
        local = address == "localhost"
    if not local:
        st.error(f"This dashboard listens on {address or 'every interface'}: anyone who can reach this machine "
                 "can read the security data it shows. Run it from the repository root (which sets "
                 "127.0.0.1 in .streamlit/config.toml) or pass --server.address 127.0.0.1.")


def page_overview(snapshot: ClusterSnapshot) -> None:
    metrics = data_service.overview(snapshot)
    components.render_overview(st, metrics)
    st.subheader("Collaborative voting")
    columns = st.columns(4)
    columns[0].metric("Voting rounds", metrics.rounds)
    columns[1].metric("Final: confirmed", metrics.final_outcomes.get("confirmed", 0))
    columns[2].metric("Final: rejected / inconclusive",
                      metrics.final_outcomes.get("rejected", 0) + metrics.final_outcomes.get("inconclusive", 0))
    columns[3].metric("Insufficient participation", metrics.round_statuses.get("insufficient_participation", 0))
    st.plotly_chart(components.round_status_figure(metrics.round_statuses), width="stretch", key="overview-rounds")


def page_nodes(snapshot: ClusterSnapshot) -> None:
    cards = data_service.node_cards(snapshot, st.session_state.get("last_success"))
    now = utc_now()
    for column, card in zip(st.columns(len(cards)), cards, strict=True):
        with column:
            components.render_node_card(st, card, now)


def page_events(client: FogShieldClient, snapshot: ClusterSnapshot) -> None:
    node_ids = [n.node.node_id for n in snapshot.nodes]
    with st.form("event-filters"):
        first = st.columns(4)
        chosen = first[0].multiselect("Nodes", node_ids, default=node_ids)
        source = first[1].selectbox("Source", ["Any", "suricata", "zeek"])
        event_type = first[2].text_input("Event type", placeholder="e.g. suricata.alert, zeek.conn")
        protocol = first[3].text_input("Protocol", placeholder="e.g. tcp")
        second = st.columns(4)
        source_ip = second[0].text_input("Source IP")
        destination_ip = second[1].text_input("Destination IP")
        period = second[2].selectbox("Time range", list(TIME_RANGES), index=2)
        limit = second[3].number_input("Max events per node", min_value=1, max_value=1000, value=200)
        st.form_submit_button("Apply")
    invalid = [label for label, value in (("source IP", source_ip), ("destination IP", destination_ip))
               if value and not _is_ip(value)]
    if invalid:
        st.error(f"Invalid {' and '.join(invalid)}.")
        return
    delta = TIME_RANGES[period]
    event_filter = EventFilter(
        source=None if source == "Any" else source, event_type=event_type.strip() or None,
        protocol=protocol.strip() or None, source_ip=source_ip.strip() or None,
        destination_ip=destination_ip.strip() or None, since=utc_now() - delta if delta else None, limit=int(limit),
    )
    nodes = [n.node for n in snapshot.nodes if n.node.node_id in chosen]
    results = client.all_events(nodes, event_filter)
    components.render_failures(st, data_service.failed_nodes(results))
    frame = data_service.events_frame(results)
    st.caption(f"{len(frame)} events from {len(nodes) - len(data_service.failed_nodes(results))} node(s); "
               "each node returns at most the limit, newest first. Raw sensor records stay on the nodes.")
    st.plotly_chart(components.events_over_time_figure(frame), width="stretch", key="events-over-time")
    components.render_table(st, frame, "No event matches these filters on the nodes that answered.")


def page_alerts(snapshot: ClusterSnapshot) -> None:
    components.render_failures(st, {n.node.node_id: n.alerts.error for n in snapshot.nodes if not n.alerts.ok})
    frame = data_service.alerts_frame(snapshot)
    if not frame.empty:
        severities = st.multiselect("Severity", sorted(frame["severity"].unique()),
                                    default=sorted(frame["severity"].unique()))
        frame = frame[frame["severity"].isin(severities)]
    st.caption("Alerts raised by each node itself. Collaborative status is the origin node's own result; "
               "only a final, confirmed round makes an alert a collaboratively confirmed threat.")
    components.render_table(st, frame, "No security alert on the nodes that answered.")


def page_voting(snapshot: ClusterSnapshot) -> None:
    frame = data_service.voting_frame(snapshot)
    origin = data_service.origin_view(frame)
    metrics = data_service.overview(snapshot)
    left, right = st.columns([2, 1])
    # Explicit keys: with no data both charts are the same empty figure, which Streamlit refuses twice.
    left.plotly_chart(components.votes_figure(origin), width="stretch", key="voting-votes")
    right.plotly_chart(components.round_status_figure(metrics.round_statuses), width="stretch", key="voting-rounds")
    st.caption("Each node counts the votes it received, so views can differ (one row per round and per node). "
               "Provisional results can still change; only final results are fixed.")
    components.render_table(st, frame, "No voting round on the nodes that answered.")


def page_health(snapshot: ClusterSnapshot) -> None:
    frame = data_service.health_frame(snapshot)
    components.render_table(st, frame, "No node configured.")
    st.plotly_chart(components.response_time_figure(frame), width="stretch", key="health-response-times")
    st.subheader("Collectors")
    components.render_table(st, data_service.collector_frame(snapshot), "No collector status (no node answered GET /status).")
    st.subheader("Peer links, as each node sees them")
    components.render_table(st, data_service.peer_links(snapshot), "No peer information.")


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    return True


def main() -> None:
    st.set_page_config(page_title="FogShield", page_icon="🛡️", layout="wide")
    try:
        config = DashboardConfig.from_env()
    except (ValueError, OSError, ValidationError) as exc:
        st.error(f"Invalid dashboard configuration: {exc}")
        st.stop()
    warn_if_exposed()
    client = get_client(config)
    with st.sidebar:
        st.title("FogShield")
        page = st.radio("Page", PAGES)
        if st.button("Refresh now"):
            st.cache_data.clear()
        st.caption("Read-only monitoring client: it queries each node's API directly and never "
                   "takes part in detection or voting.")
        st.caption("Nodes: " + ", ".join(f"{n.node_id} ({n.address})" for n in config.nodes))
    snapshot = load_snapshot(client, config.refresh_seconds)
    st.session_state["last_success"] = data_service.update_last_success(
        st.session_state.get("last_success", {}), snapshot)
    st.header(page)
    st.caption(f"Data fetched at {snapshot.taken_at:%Y-%m-%d %H:%M:%S} UTC, refreshed every "
               f"{config.refresh_seconds} s (or with Refresh now).")
    if page == "Overview":
        page_overview(snapshot)
    elif page == "Fog nodes":
        page_nodes(snapshot)
    elif page == "Security events":
        page_events(client, snapshot)
    elif page == "Security alerts":
        page_alerts(snapshot)
    elif page == "Collaborative voting":
        page_voting(snapshot)
    else:
        page_health(snapshot)


main()
