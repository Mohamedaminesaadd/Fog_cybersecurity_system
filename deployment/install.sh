#!/usr/bin/env bash
# Install FogShield on one fog node, into FogShield's own directories only.
#
#   sudo deployment/install.sh --node FOG-02
#
# What it does (and nothing else):
#   1. creates a Python virtual environment in PREFIX/venv        (default /opt/fogshield)
#   2. installs the pinned dependencies (requirements.txt) and FogShield into it
#   3. copies the systemd unit TEMPLATE and the documentation to PREFIX/share/
#   4. copies configs/<node>.env to CONFIG_DIR/fogshield.env      (default /etc/fogshield)
#      unless that file already exists: an existing configuration is never overwritten
#   5. checks that the installed configuration is valid
#
# What it never does: create users or groups; change permissions or ACLs of
# logs; install, enable or start systemd units; touch WireGuard, Suricata,
# Zeek, the firewall or any other system setting. Those steps belong to the
# administrator: the script prints them at the end (docs/deployment.md).
#
# Running it again upgrades FogShield in place and keeps the configuration.

set -euo pipefail
umask 022

SOURCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX="/opt/fogshield"
CONFIG_DIR="/etc/fogshield"
PYTHON="python3"
NODE=""
WHEELHOUSE=""
DRY_RUN=0

usage() {
    cat <<'EOF'
Usage: deployment/install.sh --node FOG-0X [options]

  --node ID          node to install: its configs/<id>.env becomes the configuration
  --prefix DIR       installation directory (default /opt/fogshield)
  --config-dir DIR   configuration directory (default /etc/fogshield)
  --python PATH      Python 3.12 or newer used to create the environment (default python3)
  --wheelhouse DIR   install offline from wheels downloaded beforehand (see docs/deployment.md)
  --dry-run          print what would be done, change nothing
  -h, --help         show this help
EOF
}

die() { echo "install.sh: error: $*" >&2; exit 1; }
step() { echo; echo "==> $*"; }
run() {
    if (( DRY_RUN )); then
        printf '+'; printf ' %q' "$@"; echo
    else
        "$@"
    fi
}

while (( $# )); do
    case "$1" in
        --node) NODE="${2:?--node needs a value}"; shift 2 ;;
        --prefix) PREFIX="${2:?--prefix needs a value}"; shift 2 ;;
        --config-dir) CONFIG_DIR="${2:?--config-dir needs a value}"; shift 2 ;;
        --python) PYTHON="${2:?--python needs a value}"; shift 2 ;;
        --wheelhouse) WHEELHOUSE="${2:?--wheelhouse needs a value}"; shift 2 ;;
        --dry-run) DRY_RUN=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown option: $1" ;;
    esac
done

# --- Checks (read-only) ---------------------------------------------------------------

[[ -n "$NODE" ]] || { usage >&2; die "--node is required (e.g. --node FOG-02)"; }
[[ "$NODE" =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$ ]] || die "invalid node id: $NODE"
NODE_CONFIG="$SOURCE_DIR/configs/$(tr '[:upper:]' '[:lower:]' <<<"$NODE").env"
[[ -f "$NODE_CONFIG" ]] || die "no configuration for $NODE: $NODE_CONFIG does not exist"
for path in "$PREFIX" "$CONFIG_DIR"; do
    [[ "$path" = /* ]] || die "$path: use an absolute path"
    [[ "$path" != *[\|$'\n']* ]] || die "$path: unsupported character in path"
done
[[ -z "$WHEELHOUSE" || -d "$WHEELHOUSE" ]] || die "wheelhouse $WHEELHOUSE is not a directory"

command -v "$PYTHON" >/dev/null || die "$PYTHON not found; install Python 3.12 or newer, or pass --python"
"$PYTHON" -c 'import sys; sys.exit(sys.version_info < (3, 12))' \
    || die "$("$PYTHON" -V 2>&1) is too old: FogShield needs Python 3.12 or newer"
"$PYTHON" -c 'import venv, ensurepip' 2>/dev/null \
    || die "$PYTHON cannot create virtual environments; on Debian/Ubuntu the administrator installs the python3-venv package (e.g. python3.12-venv)"

writable_or_creatable() {
    local dir="$1"
    while [[ ! -e "$dir" ]]; do dir="$(dirname "$dir")"; done
    [[ -d "$dir" && -w "$dir" ]]
}
if (( ! DRY_RUN )); then
    for path in "$PREFIX" "$CONFIG_DIR"; do
        writable_or_creatable "$path" || die "cannot write $path: run with sudo, or choose another --prefix/--config-dir"
    done
fi

PIP_OPTIONS=(--disable-pip-version-check --no-input)
if [[ -n "$WHEELHOUSE" ]]; then
    PIP_OPTIONS+=(--no-index --find-links "$WHEELHOUSE")
fi
if [[ "$(id -u)" == 0 ]]; then
    PIP_OPTIONS+=(--root-user-action=ignore)
fi
VENV="$PREFIX/venv"

echo "Installing FogShield for $NODE"
echo "  from    $SOURCE_DIR"
echo "  into    $PREFIX"
echo "  config  $CONFIG_DIR/fogshield.env"
(( DRY_RUN )) && echo "  (dry run: nothing will be changed)"

# --- 1-2. Virtual environment, dependencies, FogShield --------------------------------

step "Python environment in $VENV"
if [[ -x "$VENV/bin/python" ]]; then
    echo "existing environment kept; FogShield is upgraded in place"
else
    run "$PYTHON" -m venv "$VENV"
fi
run "$VENV/bin/python" -m pip install "${PIP_OPTIONS[@]}" --requirement "$SOURCE_DIR/requirements.txt"
# Build from a temporary copy, so the checkout is left untouched (no build/ or egg-info).
if (( DRY_RUN )); then
    echo "+ copy pyproject.toml, README.md and fog_agent/ to a temporary build directory"
    BUILD_DIR="<temporary directory>"
else
    BUILD_DIR="$(mktemp -d)"
    trap 'rm -rf "$BUILD_DIR"' EXIT
    cp -R "$SOURCE_DIR/pyproject.toml" "$SOURCE_DIR/README.md" "$SOURCE_DIR/fog_agent" "$BUILD_DIR/"
    find "$BUILD_DIR" -name __pycache__ -prune -exec rm -rf {} +
fi
run "$VENV/bin/python" -m pip install "${PIP_OPTIONS[@]}" --no-deps --force-reinstall "$BUILD_DIR"

# --- 3. Unit template and documentation ---------------------------------------------

step "systemd unit template and documentation in $PREFIX/share (not installed into systemd)"
run install -d -m 0755 "$PREFIX/share/doc"
if (( DRY_RUN )); then
    echo "+ write $PREFIX/share/fogshield.service (paths adjusted to this installation)"
else
    sed -e "s|/opt/fogshield|$PREFIX|g" -e "s|/etc/fogshield|$CONFIG_DIR|g" \
        "$SOURCE_DIR/deployment/fogshield.service" > "$PREFIX/share/fogshield.service"
    chmod 0644 "$PREFIX/share/fogshield.service"
fi
run install -m 0644 "$SOURCE_DIR/README.md" "$SOURCE_DIR/.env.example" "$PREFIX/share/doc/"
run install -m 0644 "$SOURCE_DIR"/docs/*.md "$PREFIX/share/doc/"

# --- 4. Configuration -----------------------------------------------------------------

step "Configuration $CONFIG_DIR/fogshield.env"
if [[ -e "$CONFIG_DIR/fogshield.env" ]]; then
    echo "existing configuration kept unchanged; compare it with $NODE_CONFIG if needed"
else
    run install -d -m 0755 "$CONFIG_DIR"
    run install -m 0644 "$NODE_CONFIG" "$CONFIG_DIR/fogshield.env"
fi

# --- 5. Validation ----------------------------------------------------------------------

step "Checking the installation"
if (( DRY_RUN )); then
    echo "+ validate $CONFIG_DIR/fogshield.env with the installed FogShield"
else
    "$VENV/bin/python" -I - "$CONFIG_DIR/fogshield.env" <<'EOF'
import sys
from fog_agent import __version__
from fog_agent.config import load_settings

settings = load_settings(sys.argv[1])
peers = ", ".join(p.node_id for p in settings.peer_nodes) or "none"
print(f"FogShield {__version__}: configuration valid for {settings.node_id} "
      f"(API {settings.bind_host}:{settings.api_port}, peers: {peers})")
EOF
fi

cat <<EOF

Done. Steps left to the administrator (see docs/deployment.md; nothing below was done):

  1. Service account, if it does not exist yet:
       sudo groupadd --system fogshield            # skip if the group exists
       sudo useradd --system --gid fogshield --no-create-home --home-dir /nonexistent \\
            --shell /usr/sbin/nologin fogshield
  2. Read access to the logs for group fogshield (read-only ACLs; docs/deployment.md#log-permissions).
  3. Preflight, as the service user (read-only):
       sudo -u fogshield $VENV/bin/fogshield-preflight --env-file $CONFIG_DIR/fogshield.env --check-peers
  4. Service, when ready:
       sudo install -m 0644 $PREFIX/share/fogshield.service /etc/systemd/system/fogshield.service
       sudo systemctl daemon-reload && sudo systemctl enable --now fogshield
EOF
