# Deploying FogShield on the fog nodes

FogShield runs on each fog node as an unprivileged systemd service. Every
node runs the same software with its own configuration; there is no central
server to install.

**FogShield changes nothing on the host outside its own directories.** It does
not modify WireGuard, Suricata, Zeek, the firewall or any system setting, and
nothing installs, enables or starts the service automatically. The steps that
need an administrator (service account, read access to the logs, enabling
the service) are listed below as commands for you to run, after checking
them.

## Nodes

| Node | WireGuard IP | Monitored interface | Configuration | Peers |
|---|---|---|---|---|
| FOG-01 | 10.8.0.1 | eth0 | [configs/fog-01.env](../configs/fog-01.env) | FOG-02, FOG-03 |
| FOG-02 | 10.8.0.3 | wlo1 | [configs/fog-02.env](../configs/fog-02.env) | FOG-01, FOG-03 |
| FOG-03 | 10.8.0.4 | enp1s0 | [configs/fog-03.env](../configs/fog-03.env) | FOG-01, FOG-02 |

API port: TCP 8800 on each node's WireGuard address only.

## Layout on a node

| Path | Content | Owner, mode | Created by |
|---|---|---|---|
| `/opt/fogshield/venv` | Python environment with FogShield and its pinned dependencies | root, 0755 | `install.sh` |
| `/opt/fogshield/share/fogshield.service` | systemd unit template (not active) | root, 0644 | `install.sh` |
| `/opt/fogshield/share/doc/` | this documentation | root, 0644 | `install.sh` |
| `/etc/fogshield/fogshield.env` | the node's configuration (no secrets) | root, 0644 | `install.sh`, if absent |
| `/var/lib/fogshield/` | SQLite database, collector offsets | fogshield, 0750 (database 0600) | systemd (`StateDirectory=`), or you for a manual run |
| `/etc/systemd/system/fogshield.service` | the active unit | root, 0644 | you, by hand |

## Steps

| Step | Who | Changes |
|---|---|---|
| [1. Prerequisites](#1-prerequisites) | you | nothing (checks) |
| [2. Install FogShield](#2-install-fogshield) | `install.sh` | `/opt/fogshield`, `/etc/fogshield` |
| [3. Service account and log permissions](#3-service-account-and-log-permissions) | you | a system user; read-only ACLs on the log directories |
| [4. Preflight check](#4-preflight-check) | `fogshield-preflight` | nothing (read-only) |
| [5. Trial run](#5-trial-run) | you | `/var/lib/fogshield` |
| [6. Run as a service](#6-run-as-a-service) | you | `/etc/systemd/system/fogshield.service` |
| [7. Verify](#7-verify) | you | nothing |

Repeat them on each node with its own node ID.

### 1. Prerequisites

On each node (nothing here is installed or changed by FogShield):

- **Linux with systemd.** Validated on FOG-02: Ubuntu 24.04, systemd 255,
  Python 3.12.3, SQLite 3.45.1. FOG-01 and FOG-03 were not available for
  validation; the preflight check reports what differs.
- **Python 3.12 or newer with `venv`.** On Debian/Ubuntu, the
  `python3.12-venv` package (`python3 -c 'import venv, ensurepip'` must work).
- **Suricata** writing EVE JSON to `/var/log/suricata/eve.json` (event types
  `alert`, `dns`, `flow`, `http`, `tls`, `anomaly` are used; others are skipped).
- **Zeek** writing its logs to `/opt/zeek/logs/current` (`conn`, `dns`,
  `notice`, `weird`), in the default ASCII format or JSON.
- **WireGuard** up, with `NODE_IP` assigned, and on every node **each peer's
  `AllowedIPs` is its own /32** (FogShield identifies peers by address):

  ```bash
  sudo wg show wg0 allowed-ips     # read-only: e.g. "<key>  10.8.0.1/32" for each peer
  ```

- **Firewall**: TCP 8800 allowed between the nodes' WireGuard addresses,
  on the WireGuard interface only (see [Firewall](#firewall-and-exposure)).
- **Synchronised clocks** (NTP): voting compares timestamps across nodes.
  `timedatectl` should show `System clock synchronized: yes`.
- **Internet access to PyPI** during installation, or a
  [wheelhouse](#offline-installation).

### 2. Install FogShield

Copy the repository to the node (for example `git clone`, or `rsync` from
your workstation), then from its top directory:

```bash
deployment/install.sh --node FOG-02 --dry-run      # shows every action, changes nothing
sudo deployment/install.sh --node FOG-02
```

The script creates `/opt/fogshield/venv`, installs the pinned dependencies
([requirements.txt](../requirements.txt)) and FogShield, copies the unit
template and the documentation to `/opt/fogshield/share/`, and copies
`configs/fog-02.env` to `/etc/fogshield/fogshield.env` **unless that file
already exists**: an existing configuration is never overwritten. It ends by
validating the configuration and printing the remaining steps. The checkout
is left untouched and can be removed afterwards.

Options: `--prefix DIR`, `--config-dir DIR`, `--python PATH`,
`--wheelhouse DIR` (offline), `--dry-run`. Running it again upgrades
FogShield in place.

Then review `/etc/fogshield/fogshield.env` (all settings are explained in
[.env.example](../.env.example)), in particular:

| Setting | Check |
|---|---|
| `NODE_ID`, `NODE_IP` | this node, its WireGuard address |
| `PEER_NODES` | the other nodes, `ID@WIREGUARD_IP:8800` |
| `SURICATA_EVE_PATH`, `ZEEK_LOG_PATH` | where the sensors write on this node |
| `SURICATA_ENABLED`, `ZEEK_ENABLED` | `false` for a sensor that does not run here |
| `MONITORED_INTERFACE` | informational: eth0, wlo1 or enp1s0 |
| `COLLECTOR_START_POSITION` | `end` (default) skips the logs' existing content on first start; `beginning` imports it |

### 3. Service account and log permissions

The agent runs as the system user **`fogshield`** (group `fogshield`),
never as root. If they do not exist yet:

```bash
getent group fogshield || sudo groupadd --system fogshield
getent passwd fogshield || sudo useradd --system --gid fogshield --no-create-home \
    --home-dir /nonexistent --shell /usr/sbin/nologin fogshield
```

On FOG-02 the group `fogshield` already exists (with a login user as
member); the user does not.

#### Log permissions

The agent needs to **read** the logs, and nothing more:

| Path | Needed | Why |
|---|---|---|
| `/var/log/suricata` | read + search (`r-x`) | open `eve.json`, and find `eve.json.1` after a rotation |
| `/var/log/suricata/eve.json` (and new files) | read (`r--`) | the events |
| `/opt/zeek/logs` and the directory `current` points to | read + search (`r-x`) | open the logs |
| the Zeek `*.log` files (and new files) | read (`r--`) | the events |
| every parent directory | search (`--x`) | usually already granted to everyone |

Grant read access to the **group `fogshield` with ACLs**. Do **not** add the
user to the `suricata` or `zeek` groups: those groups can usually *write* to
the log directories (on FOG-02, `/var/log/suricata` is `rwx` for group
`suricata`).

Suricata (example, adapt the paths):

```bash
sudo setfacl -m g:fogshield:rx /var/log/suricata
sudo setfacl -d -m g:fogshield:rX /var/log/suricata          # files created later (rotation)
# files that exist now (find runs as root: your shell cannot list this directory)
sudo find /var/log/suricata -maxdepth 1 -type f -name 'eve.json*' -exec setfacl -m g:fogshield:r {} +
```

Zeek, where `current` is usually a symbolic link into the spool directory:

```bash
ZEEK_DIR=$(sudo readlink -f /opt/zeek/logs/current)          # e.g. /opt/zeek/spool/zeek
sudo setfacl -m g:fogshield:rx /opt/zeek/logs "$(dirname "$ZEEK_DIR")" "$ZEEK_DIR"
sudo setfacl -d -m g:fogshield:rX "$ZEEK_DIR"                # logs created later
sudo find "$ZEEK_DIR" -maxdepth 1 -type f -name '*.log' -exec setfacl -m g:fogshield:r {} +
```

Globs such as `eve.json*` would be expanded by your own shell, which usually
cannot read these directories: hence `find` run through `sudo`.

On FOG-02, `/var/log/suricata` already has `group:fogshield:r-x` with a
default ACL for new files, and `/opt/zeek/logs` has `group:fogshield:r-x`
but no default ACL. Check the directory `current` points to as well.

Then check, as the service user:

```bash
sudo -u fogshield head -c 300 /var/log/suricata/eve.json
sudo -u fogshield ls /opt/zeek/logs/current/
getfacl /var/log/suricata/eve.json      # "group:fogshield:r--" without "#effective:---"
```

Two things can still block access:

- **The ACL mask.** A default ACL only grants what the creating program's
  file mode allows for the group: if Suricata creates `eve.json` with mode
  `0600`, `getfacl` shows `#effective:---`. Suricata's `filemode` option for
  `eve-log` controls this. Changing it is a Suricata configuration change,
  for you to decide; FogShield does not make it.
- **Group membership in an open session.** A login user added to the group
  only gets it at the next login (`id` shows the current groups). This is
  why the logs are unreadable for the login user on FOG-02 today. The
  service is not affected: systemd starts it with the user's groups.

### 4. Preflight check

Read-only checks, run **as the service user** so that its permissions are
the ones tested:

```bash
sudo -u fogshield /opt/fogshield/venv/bin/fogshield-preflight \
    --env-file /etc/fogshield/fogshield.env --check-peers
```

It checks Python and SQLite, the user (not root), that `NODE_IP` is assigned
here and the port is free, that each log is readable, that the database and
offset files can be written and belong to this node, the clock
synchronisation, and with `--check-peers` that each peer answers and accepts
this node. Exit code 0 means no failure. Example on FOG-02, run as the login
user before the permissions were active:

```
[ OK ] node address         10.8.0.3 is assigned to this machine (interface wg0)
[ OK ] api port             10.8.0.3:8800 is free; the API listens on this address only
[FAIL] suricata log         permission denied reading /var/log/suricata/eve.json: grant this user read access (docs/deployment.md#log-permissions)
[FAIL] zeek directory       /opt/zeek/logs/current cannot be opened by this user (docs/deployment.md#log-permissions)
[WARN] database             /var/lib/fogshield does not exist or cannot be reached by this user. The systemd unit creates /var/lib/fogshield (StateDirectory); ...
[WARN] peer FOG-01          http://10.8.0.1:8800 unreachable (connection failed): not started yet, offline, firewall, or WireGuard
```

Peers show as unreachable until FogShield runs on them.

### 5. Trial run

Optional, in the foreground, to watch the logs before enabling the service:

```bash
sudo install -d -o fogshield -g fogshield -m 0750 /var/lib/fogshield
sudo -u fogshield /opt/fogshield/venv/bin/fogshield --env-file /etc/fogshield/fogshield.env
# Ctrl+C stops it gracefully
```

Logs are JSON lines on stderr. Exit codes: `0` stopped on request, `1` could
not start or had to stop (e.g. `cannot listen on 10.8.0.3:8800` when
WireGuard is down), `2` invalid configuration.

### 6. Run as a service

When the preflight check passes, install and start the unit **yourself**:

```bash
sudo install -m 0644 /opt/fogshield/share/fogshield.service /etc/systemd/system/fogshield.service
sudo systemd-analyze verify /etc/systemd/system/fogshield.service
sudo systemctl daemon-reload
sudo systemctl enable --now fogshield
journalctl -u fogshield -f
```

The unit ([deployment/fogshield.service](../deployment/fogshield.service)):

- runs `fogshield --env-file /etc/fogshield/fogshield.env` as `fogshield:fogshield`;
- creates `/var/lib/fogshield` (`StateDirectory=`), owned by that user;
- stops with `SIGTERM` and allows 30 s for the graceful shutdown;
- restarts after a failure (10 s delay), but not after exit code 2 (invalid configuration);
- is sandboxed: no capabilities, read-only file system except its state
  directory, no access to home directories or devices, system call filter,
  no writable-and-executable memory. Its sockets are limited to the
  WireGuard network and loopback (`IPAddressAllow=10.8.0.0/24 localhost`;
  adjust it if your WireGuard network differs). This filter applies to the
  service's own sockets only; it does not change host firewall rules.
  `systemd-analyze security` rates its exposure 1.3 ("OK", 0 is best).

If WireGuard is not managed by `wg-quick@wg0`, that `After=` entry simply has
no effect: if the service starts before `NODE_IP` exists, it exits with code 1
and systemd retries every 10 s.

### 7. Verify

On the node:

```bash
systemctl status fogshield
ss -ltn 'sport = :8800'                       # LISTEN on 10.8.0.3:8800 only, never 0.0.0.0
curl -s http://10.8.0.3:8800/health           # status "ok", peers online
curl -s http://10.8.0.3:8800/status | python3 -m json.tool
```

From another node, `curl http://10.8.0.3:8800/nodes` lists every node; from
any other address the API answers `403`. Once all three nodes run, `/health`
shows `peers_online: 2` on each.

## Firewall and exposure

FogShield does not change firewall rules. It never listens on a public or
wildcard address (refused at startup), and the systemd unit drops packets
from outside the WireGuard network for the agent. The host firewall should
still:

- accept TCP 8800 on the WireGuard interface from the other nodes' addresses;
- not accept TCP 8800 on any other interface. Linux accepts packets for a
  local address arriving on any interface unless reverse-path filtering or
  the firewall stops them.

## Upgrade

```bash
cd /path/to/fog_project && git pull                    # or copy the new version
sudo deployment/install.sh --node FOG-02               # configuration kept
sudo systemctl restart fogshield
```

The database schema is upgraded automatically when the new version opens it.
Compare `/etc/fogshield/fogshield.env` with the new `configs/fog-02.env` and
`.env.example` for new settings.

## Backup

The node's data is `/var/lib/fogshield/fogshield.db`. Stop the service and
copy the file (with its `-wal` file, if present), or take an online copy
with `sqlite3 /var/lib/fogshield/fogshield.db ".backup /path/backup.db"`.

## Uninstall

```bash
sudo systemctl disable --now fogshield
sudo rm /etc/systemd/system/fogshield.service && sudo systemctl daemon-reload
sudo rm -r /opt/fogshield
# Data and configuration are kept unless you remove them:
#   sudo rm -r /var/lib/fogshield /etc/fogshield
# Undo the ACLs and the account if you created them for FogShield:
#   sudo setfacl -x g:fogshield /var/log/suricata ...; sudo userdel fogshield
```

## Offline installation

On a machine with Internet access and the same Python version and
architecture:

```bash
python3 -m pip download -r requirements.txt "setuptools>=69" -d wheelhouse
```

Copy `wheelhouse/` with the repository to the node, then:

```bash
sudo deployment/install.sh --node FOG-02 --wheelhouse /path/to/wheelhouse
```

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| exit code 2, `invalid configuration` | a setting is wrong; the message names it. `journalctl -u fogshield` |
| `cannot listen on 10.8.0.X:8800` | WireGuard down or `NODE_IP` wrong, or the port is taken (`ss -ltnp 'sport = :8800'`) |
| `permission denied` / `cannot access log file` in the logs, `collector: restarting` in `/status` | [log permissions](#log-permissions) |
| `/health` is `degraded` | `problems` in the answer says why (storage, a failing task) |
| a peer stays `offline` in `/nodes` | it is not running, the firewall blocks 8800, or WireGuard is down; `last_error` says which |
| a peer gets `403` | its address is not in this node's `PEER_NODES`, or WireGuard's `AllowedIPs` is not a /32 per peer |
| votes end in `insufficient_participation` | a peer was unreachable during the round; with three nodes both peers must vote ([voting_protocol.md](voting_protocol.md#limitations)) |
| `database ... belongs to node 'FOG-0X'` | a database file copied from another node; each node needs its own |

## Dependencies

| Kind | What |
|---|---|
| Python packages (pinned in [requirements.txt](../requirements.txt)) | fastapi, uvicorn, pydantic, pydantic-settings, httpx, aiosqlite, and their dependencies: starlette, anyio, h11, httpcore, idna, certifi, click, python-dotenv, pydantic-core, typing-extensions, typing-inspection, annotated-types, annotated-doc, opentelemetry-api (a dependency of fastapi/starlette) |
| Tests ([requirements-dev.txt](../requirements-dev.txt)) | pytest, pytest-asyncio (+ iniconfig, packaging, pluggy, pygments) |
| System | Python ≥ 3.12 with venv, SQLite ≥ 3.24 (Python's own), systemd (for the service), WireGuard, Suricata, Zeek |
| Build | setuptools ≥ 69 (downloaded automatically, or from the wheelhouse) |

## What was validated

On FOG-02 (the development machine), without root and without changing the host:

- installation by `install.sh` into a fresh virtual environment, online and
  from a wheelhouse (offline); the installed packages match `requirements.txt`;
- the full test suite passing against the installed package in a fresh environment;
- the generated unit passing `systemd-analyze verify`, and an exposure score of 1.3;
- the agent's tests passing under the unit's system call filter,
  memory protection and address family restrictions (a transient
  `systemd-run --user` unit);
- the preflight check on the real configuration (`configs/fog-02.env`).

Not validated: starting the system service as `fogshield` (needs root),
and anything on FOG-01 and FOG-03.
