# Monitoring dashboard (Streamlit, deprecated)

> **Deprecated.** The Angular dashboard ([frontend.md](frontend.md)) replaces this
> one. It stays until the Angular dashboard has been checked against the three
> real nodes; [frontend.md](frontend.md#migrating-from-streamlit) explains how to
> remove it then.

A Streamlit dashboard that shows what each fog node reports: nodes, events,
alerts, voting and health. It is a **read-only monitoring client**, not a
part of the system:

- it queries each fog node's own API directly, with `GET` requests only;
- it never detects, decides, coordinates or votes, and never changes anything on a node;
- each node is queried independently and in parallel: an offline or slow node
  only affects its own part of the page (bounded by a 3 s timeout);
- it shows only what the nodes' APIs expose, plus the response times it
  measures itself. Nothing is estimated.

```
          ┌──────── dashboard (127.0.0.1:8501, on one fog node) ────────┐
          │  GET /health /nodes /status /alerts /rounds /events          │
          ▼                         ▼                         ▼
   FOG-01 10.8.0.1:8800      FOG-02 10.8.0.3:8800      FOG-03 10.8.0.4:8800
```

## Running it

Run it **on a fog node** (fog nodes accept requests from their peers only,
identified by WireGuard address; the dashboard reads with the identity of the
node it runs on). Install the extra dependencies in the same environment as
FogShield; fog nodes that do not run the dashboard do not need them:

```bash
python -m pip install -r requirements.txt -r requirements-dashboard.txt && python -m pip install --no-deps .
# or, with the version ranges of pyproject.toml:  python -m pip install ".[dashboard]"
```

Then, **from the repository root** (so that `.streamlit/config.toml` applies):

```bash
streamlit run fog_agent/dashboard/app.py
```

It listens on `127.0.0.1:8501` only. To see it from your workstation, open
an SSH tunnel to the node and browse `http://127.0.0.1:8501`:

```bash
ssh -L 8501:127.0.0.1:8501 <user>@10.8.0.3
```

If it is started elsewhere, pass `--server.address 127.0.0.1`. The dashboard
shows a red warning if it listens on any other address.

## Configuration

Environment variables, all optional:

| Variable | Default | Meaning |
|---|---|---|
| `FOGSHIELD_DASHBOARD_ENV_FILE` | — | a node configuration (e.g. `/etc/fogshield/fogshield.env`): monitor that node and its peers, from that node's address. Simplest on a fog node. |
| `FOGSHIELD_DASHBOARD_NODES` | `FOG-01@10.8.0.1:8800,FOG-02@10.8.0.3:8800,FOG-03@10.8.0.4:8800` | nodes to monitor, when no env file is given |
| `FOGSHIELD_DASHBOARD_SOURCE_ADDRESS` | chosen by the system | local address requests leave from: this node's WireGuard address |
| `FOGSHIELD_DASHBOARD_TIMEOUT` | `3` | seconds per request |
| `FOGSHIELD_DASHBOARD_REFRESH_SECONDS` | `15` | how long fetched data is reused ("Refresh now" fetches again) |

Example on FOG-02, from the repository root, in an environment with the
dashboard dependencies (`install.sh` does not install them in `/opt/fogshield`):

```bash
FOGSHIELD_DASHBOARD_ENV_FILE=/etc/fogshield/fogshield.env streamlit run fog_agent/dashboard/app.py
```

Public node addresses are refused, like in the agent.

## Pages and their data

| Page | Shows | Source |
|---|---|---|
| Overview | configured, online and offline nodes; collected events, security alerts and received peer alerts; voting rounds by status and final outcome | `/health`; table counts from `/status` (`storage`); `/rounds` |
| Fog nodes | one card per node: address, online or offline, API state and response time, node status, peers online, how it sees each peer, last answer to the dashboard | `/health`, `/nodes`; response time and last answer measured by the dashboard |
| Security events | events with filters: node, source (Suricata/Zeek), event type, source IP, destination IP, protocol, time range, count | `/events` on each selected node (filters applied by the nodes; raw sensor records are never sent) |
| Security alerts | alert ID, origin node, attack type (category), source and destination IP, severity, confidence, time, assessment, collaborative status | `/alerts?scope=local` and `/rounds` on each node |
| Collaborative voting | confirm, reject and abstain votes, quorum, status, provisional and final result, missing voters; votes per round and rounds by status (Plotly) | `/rounds` on each node |
| System health | API state and response time, node and database status, collectors, peers online, outbox, problems, last error; collector counters; peer links with last contact | `/health`, `/status`, `/nodes` |

How to read it:

- **Totals** only include the nodes that answered; the page names the others.
- **Each node counts votes independently**, so the voting table has one row
  per round *and per node*, and two nodes can show different results for
  the same round (see [voting_protocol.md](voting_protocol.md#limitations)).
  Charts use the view of each round's origin node.
- **Collaborative status** of an alert is its origin node's result. Only a
  *final, confirmed* round makes it a collaboratively confirmed threat.
- **Last answer** is measured by this dashboard session; a node's view of its
  peers (`last seen`) comes from that node.

## Security

- Listens on 127.0.0.1 only (`.streamlit/config.toml`); Streamlit's usage
  statistics are disabled and error details hidden.
- **No authentication.** Anyone who can open `127.0.0.1:8501` on the
  dashboard's machine, local users included, can read what it shows. Run it on
  a machine whose local users you trust, and reach it through SSH.
- It reads with the identity of the node it runs on. Nodes give it what they
  give that peer: alerts, event summaries, rounds, status. It cannot change
  anything: the client only sends `GET` requests, and nodes refuse peers'
  attempts to act for another node anyway.
- It never talks to public addresses, ignores HTTP proxy variables, and does
  not follow redirects.

## Limitations

- Event lists are capped per node (1,000 at most per request) and are what
  each node still stores (no retention yet).
- Totals come from row counts in each node's database (`GET /status`); a node
  that answers `/health` but not `/status` contributes no totals.
- It needs a fog node's identity; from a machine that is not a configured
  node, every node answers `403` (the error is shown per node).
- Auto-refresh is on demand ("Refresh now", or any interaction after the
  refresh interval); there is no push.

## Tests

[tests/test_dashboard.py](../tests/test_dashboard.py), all with synthetic data:
the API client against online, offline, slow, refused and invalid answers,
parallel queries and a real timeout; the data service with empty histories
and partial failures; the figures; every page of the Streamlit app (Streamlit's
`AppTest`) with nodes online, offline and empty; and the client against three
real FogShield nodes on loopback sockets, including one going down.
