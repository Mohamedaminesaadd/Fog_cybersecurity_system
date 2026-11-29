# Angular monitoring dashboard

A browser dashboard for FogShield (`frontend/`): nodes, events, alerts,
collaborative voting and health. It replaces the Streamlit dashboard
([dashboard.md](dashboard.md)) once validated on the three nodes.

It is a **read-only monitoring client**, not a part of the system:

- the browser queries each fog node's own API directly. There is no
  dashboard backend, no proxy and no central server;
- it sends `GET` requests only. An interceptor refuses any other method to a
  node, so it never submits alerts, rounds or votes;
- it only displays what nodes report. Voting results are each node's own;
  the dashboard never computes an authoritative decision;
- every node is polled independently: an offline or slow node only affects
  its own figures.

```
 operator's browser (on a fog node, e.g. FOG-02)
   │  http://127.0.0.1:4200  ← the Angular application (static files)
   │
   ├── GET http://10.8.0.1:8800/{health,nodes,status,alerts,rounds,events,events/timeline} ─► FOG-01
   ├── GET http://10.8.0.3:8800/...                                                       ─► FOG-02
   └── GET http://10.8.0.4:8800/...                                                       ─► FOG-03
        (over WireGuard; each node checks the caller's address, the Host header and the CORS origin)
```

## Stack

Angular 22.2 (standalone components, signals, zoneless), Angular Material
22.2 (dark theme), RxJS 7.8, Chart.js 4.6, TypeScript 6.0. Tests: Vitest 5
with jsdom. Every version is pinned in `frontend/package.json` and was
released at least two weeks before it was chosen. Requires Node.js 22.22+ or
24.15+.

```
frontend/src/app/
  core/models/        API models + runtime validation of every response (validation.ts)
  core/services/      node-api.service.ts     one client per fog node: GET, timeout, errors, validation
                      node-discovery.service.ts  which nodes to monitor (static list, optional runtime file)
                      monitoring.service.ts   RxJS polling, one independent stream per node
                      derive.ts               pure functions: totals, alert status, voting rows, health rows
  core/interceptors/  read-only.interceptor.ts  refuses non-GET requests to nodes, no credentials
  layout/             sidebar, header (node status, last update, refresh interval)
  features/           overview, nodes (+ detail), events, alerts, voting, health
  shared/             chart (Chart.js), badges, KPI card, loading/empty/error states, pipes (ago, N/A)
```

## Pages and data sources

| Page | Shows | From |
|---|---|---|
| Overview | nodes total, online and offline; total events, alerts, critical alerts; voting statistics; availability, events per hour, alerts by severity, voting by status; recent alerts; node activity | `/health`, `/status` (`storage`, `alerts_by_severity`, `pipeline`), `/events/timeline`, `/alerts`, `/rounds` |
| Fog nodes | per node: ID, name, VPN IP, port, online/offline, last answer, Suricata and Zeek collector state, events, alerts, peer connectivity; detail page per node | `/health`, `/status`, `/nodes` |
| Security events | table with filters (node, source, type, protocol, source and destination IP, time range), pagination, "load older" | `/events` on each selected node (filters applied by the nodes) |
| Security alerts | alert ID, origin, attack type, IPs, severity, confidence, time, local assessment, collaborative status; filters; details panel with evidence and the origin's rounds | `/alerts?scope=local`, `/rounds` |
| Collaborative voting | per round: participating and missing nodes, confirm/reject/abstain, quorum, status, **provisional** and **final** results in separate columns; charts | `/rounds` on each node |
| System health | API availability and response time, Suricata and Zeek collectors, SQLite database, peers online, last answer, problems; response time chart; peer connectivity matrix | `/health`, `/status`, `/nodes`; response times measured in the browser |

Rules the pages follow:
- **Missing data shows "N/A"**, never 0.
- **Totals add up only the nodes that answered**, and the page names the others.
- **A locally detected alert is never shown as confirmed.** Only a final,
  confirming round, as its origin node computed it, makes it
  "collaboratively confirmed".
- **When nodes disagree, every node's result is shown.**

## Polling

`monitoring.service.ts`:

- one RxJS stream per node, merged; a failure is a result, not an exception;
- `exhaustMap`: a node is never polled again while its previous poll is
  running, so slow nodes do not pile up requests;
- a node that fails `GET /health` is not asked anything else that round (no
  stack of timeouts on an offline node);
- each request has a timeout (5 s by default) and is cancelled when it expires;
- the refresh interval is chosen in the header (5 s to 5 min, default 15 s)
  and remembered in the browser; changing it restarts the timer;
- polling pauses while the tab is hidden and resumes at once when shown;
- leaving the application cancels requests in flight;
- the events-over-time aggregate is fetched every fourth poll; events are
  fetched only on the events page, when filters are applied.

## What the nodes must allow

The dashboard needs nothing new on the network, but four conditions on the
nodes, all checked by the API itself.

1. **Caller identity.** Nodes answer only themselves and their configured
   peers, identified by WireGuard source address (bound to a WireGuard key
   only when each peer's `AllowedIPs` is its own /32). The browser therefore
   has to **run on a fog node**, e.g. FOG-02: its requests then leave from
   10.8.0.3, as FOG-02. From any other machine every node answers `403`, and
   the dashboard shows that on each card.
2. **CORS.** Browsers only let a page read another origin's answers if that
   origin allows it. Each node lists the dashboard's origins in
   `API_CORS_ORIGINS` (disabled by default):

   ```bash
   # /etc/fogshield/fogshield.env on every node, then restart the node
   API_CORS_ORIGINS=http://127.0.0.1:4200,http://localhost:4200
   ```

   Only `GET` is allowed, without credentials. `*` is refused. CORS never
   replaces caller identity: a refused caller still gets `403`, which the
   dashboard can then display. A node without the origin shows as
   "unreachable (…not allowed by API_CORS_ORIGINS)": the browser cannot tell
   the cause apart.
3. **Address the nodes by IP.** Nodes refuse requests whose `Host` header is
   not their own address. This protects against DNS rebinding: a malicious
   web page whose name suddenly resolves to a node cannot read the API
   through the operator's browser. The node list must therefore use IP
   addresses (enforced by the dashboard's configuration check).

4. **Browsers only read.** Nodes refuse every non-`GET` request that carries
   an `Origin` header (only browsers send one). CORS hides answers from a web
   page but does not stop a browser from *sending* a simple request. Without
   this check, any site open in a fog node's browser could make that browser
   submit requests as the node (cross-site request forgery).

These backend additions were made for the dashboard, tested in
`tests/test_browser_access.py`, and are off or neutral for existing clients:
`API_CORS_ORIGINS`, the Host check, the browser write refusal,
`GET /events/timeline` (exact hourly counts) and `alerts_by_severity` in
`GET /status`.

### Proposed, not implemented: a read-only monitor role

If the administration machine is not one of the fog nodes, it has no
identity the nodes accept. A compatible backend change would be a
`MONITOR_ADDRESSES` setting: WireGuard addresses allowed to call `GET`
endpoints only, never `POST`, and not counted as peers. It is **not**
implemented. It would widen access on an identity that rests on the address
alone (sound only with a /32 `AllowedIPs` for that machine on every node).
Decide it together with mTLS, which would give the dashboard a real
credential.

## Running it

### Development

```bash
cd frontend
npm ci                 # exact versions from package-lock.json; install scripts stay blocked (not needed)
npm start              # ng serve on http://127.0.0.1:4200 (bound to localhost only)
npm test               # unit tests (Vitest)
```

On the machine running the browser, the nodes must be reachable over
WireGuard (`curl http://10.8.0.1:8800/health` from FOG-02 answers), and each
node must list `http://127.0.0.1:4200` in `API_CORS_ORIGINS`.

### Which nodes

Defaults: `src/environments/environment.ts` (FOG-01 10.8.0.1, FOG-02
10.8.0.3, FOG-03 10.8.0.4, port 8800). To change them without rebuilding,
put a `fogshield.config.json` next to `index.html` (in `public/` for
development):

```json
{
  "nodes": [
    { "id": "FOG-01", "host": "10.8.0.1", "port": 8800 },
    { "id": "FOG-02", "host": "10.8.0.3", "port": 8800 },
    { "id": "FOG-03", "host": "10.8.0.4", "port": 8800 }
  ],
  "refreshIntervalSeconds": 15,
  "requestTimeoutSeconds": 5
}
```

Hosts must be private IP addresses; an invalid file is ignored, and the
header shows why. No secret belongs in these files: everything is visible to
the browser.

### Production build

```bash
cd frontend && npm run build        # output: frontend/dist/frontend/browser/
```

Serve that directory as static files, **on 127.0.0.1 only**, with a fallback
to `index.html` for client-side routes (`/alerts`, `/voting`…), and list the
server's origin in every node's `API_CORS_ORIGINS`. Example with nginx (not
installed by FogShield):

```nginx
server {
    listen 127.0.0.1:8080;
    root /opt/fogshield/dashboard;          # contents of dist/frontend/browser
    location / { try_files $uri $uri/ /index.html; }
    add_header Content-Security-Policy "default-src 'self'; connect-src 'self' http://10.8.0.1:8800 http://10.8.0.3:8800 http://10.8.0.4:8800; style-src 'self' 'unsafe-inline'; img-src 'self' data:" always;
    add_header X-Frame-Options DENY always;
    add_header X-Content-Type-Options nosniff always;
}
```

Reach it from a workstation through an SSH tunnel to the node
(`ssh -L 8080:127.0.0.1:8080 <user>@10.8.0.3`, then `http://127.0.0.1:8080`).
The origin the browser uses is the one that must be allowed: through the
tunnel it is still `http://127.0.0.1:8080`.

Serve it over HTTP on localhost: an HTTPS page could not call the nodes'
plain-HTTP APIs (mixed content). Never start a browser with web security
disabled to work around CORS. Recent Chrome versions may ask for permission
to access the local network: allow it for this origin.

## Security

- No secrets: the environment and runtime files only hold node addresses and intervals.
- Monitoring only: `GET` requests, no credentials or cookies, an interceptor
  refusing anything else. Nodes themselves refuse any write request coming
  from a web page (`Origin` header), whatever the page.
- Every response is validated against the API's models before display
  (types, enumerations, 64-character identifiers, consistency of round
  results). An invalid answer is shown as an error, never as data.
- Nodes are addressed by private IP literals only (configuration check), and
  nodes check the `Host` header (DNS rebinding).
- CORS on the nodes: an explicit list of origins, `GET` only, no credentials.
- The development server and the recommended production server listen on 127.0.0.1.
- Identity remains the WireGuard address of the machine running the browser:
  anyone using that browser, or able to reach its local dashboard server, can
  read what the dashboard shows.

## Tests

`cd frontend && npm test`: 79 tests, all with synthetic data in the API's
exact JSON shape:

| Area | Covered |
|---|---|
| API clients | validated data and response time, bounded parameters, unreachable node (or CORS), HTTP 403/404/503, invalid and non-JSON answers, timeout with cancellation, non-GET refused |
| Configuration | default nodes, private-address check, runtime file valid / absent / invalid |
| Polling | online and offline nodes, offline node only asked `/health`, other nodes keep updating, timeouts, no overlapping polls, stop cancels requests, interval change, response time history, pause while hidden |
| Pages | totals and N/A, partial availability, loading and empty states, events filters (parameters sent, invalid IP blocked, offline nodes skipped), alert filters and details, local vs collaborative status, provisional vs final results, every node's view, health N/A |

Validated in a real browser (headless Chrome, real time, 2026-11-28): the
production build against three real FogShield nodes on loopback addresses.
FOG-02 ran on 127.0.0.1, where the browser runs. FOG-03 deliberately had no
CORS origin. Results:
- every page showed the nodes' real figures (events, alerts, a collaboratively
  confirmed alert, rounds, response times, peer matrix);
- FOG-03 showed as unreachable, with the CORS explanation;
- 170 requests to the nodes, all `GET`, only on read endpoints;
- FOG-03 was only asked `/health`;
- no browser error other than the expected CORS refusals.

The real FOG-01 and FOG-03 machines were not available, so the dashboard has
not yet run against them.

## Migrating from Streamlit

Both dashboards exist for now; the Streamlit one is deprecated. After the
Angular dashboard has been checked against the three real nodes:

1. stop starting `streamlit run fog_agent/dashboard/app.py`;
2. remove `fog_agent/dashboard/`, `.streamlit/`, `tests/test_dashboard.py`,
   `docs/dashboard.md` and `requirements-dashboard.txt`;
3. drop the `dashboard` extra from `pyproject.toml`, the
   `-r requirements-dashboard.txt` line from `requirements-dev.txt`, and the
   Streamlit sections of the README and `docs/architecture.md`.

Nothing else uses those files: the fog node agent never imports
`fog_agent.dashboard` (checked by a test). The backend endpoints added for the
dashboards (`/events`, `/events/timeline`, storage and severity counts) stay.

## Limitations

- The browser must run on a fog node (identity by WireGuard address); see the
  monitor-role proposal above.
- Nodes must allow the dashboard's origin (`API_CORS_ORIGINS`) and be
  restarted after changing it.
- Lists are bounded per node (alerts and rounds: 200; events: 200 per page,
  1,000 at most per request); totals come from exact database counts.
- No push updates: polling only.
- Not yet run against the real FOG-01 and FOG-03.
