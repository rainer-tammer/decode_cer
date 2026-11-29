#!/bin/sh
#------------------------------------------------------------------------------#
# decode_cer-ctl.sh - start/stop/status the decode_cer container with Podman   #
#                                                                              #
# A plain podman wrapper for hosts that don't use Quadlet, and the ExecStart/  #
# ExecStop backing the decode_cer.service systemd unit. Portable across        #
# SELinux hosts (Rocky/RHEL) get :Z on volumes; AppArmor (SLES) do not.        #
#                                                                              #
#   decode_cer-ctl.sh start      run detached (auto-restart)                   #
#   decode_cer-ctl.sh run-fg     run in the foreground (used by systemd)       #
#   decode_cer-ctl.sh stop                                                     #
#   decode_cer-ctl.sh restart                                                  #
#   decode_cer-ctl.sh reload     graceful httpd reload (re-read config)        #
#   decode_cer-ctl.sh status                                                   #
#   decode_cer-ctl.sh logs       follow container logs                         #
#   decode_cer-ctl.sh prime      refresh the trust stores now                  #
#                                                                              #
# Override any setting in /etc/decode_cer/decode_cer.env (sourced if present). #
#------------------------------------------------------------------------------#
set -eu

# --- settings (override via /etc/decode_cer/decode_cer.env) -------------------
IMAGE="${IMAGE:-localhost/decode_cer:1.0.1}"
NAME="${NAME:-decode_cer}"
HOST_PORT="${HOST_PORT:-8443}"
SERVER_NAME="${SERVER_NAME:-cert.acme.com}"
TZ="${TZ:-Europe/Berlin}"
PRIME_SCHEDULE="${PRIME_SCHEDULE:-03:30}"
CACHE_VOL="${CACHE_VOL:-decode_cer-cache}"
CFG="${CFG:-/etc/decode_cer/decode_cer.cfg}"
TLS_DIR="${TLS_DIR:-/etc/decode_cer/tls}"
TRUST_DIR="${TRUST_DIR:-/etc/decode_cer/customer-trusted-ca.d}"
ENV_FILE="${ENV_FILE:-/etc/decode_cer/decode_cer.env}"

[ -f "$ENV_FILE" ] && . "$ENV_FILE"

# SELinux hosts need the :Z relabel on bind mounts; AppArmor hosts (SLES) don't.
if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; then
    Z=":Z"
else
    Z=""
fi

run() {
    # $@ = extra flags (e.g. -d / --rm). Volume/env set is shared.
    podman volume inspect "$CACHE_VOL" >/dev/null 2>&1 || podman volume create "$CACHE_VOL" >/dev/null
    exec podman run --name "$NAME" "$@" \
        -e SERVER_NAME="$SERVER_NAME" \
        -e TZ="$TZ" \
        -e PRIME_SCHEDULE="$PRIME_SCHEDULE" \
        -p "${HOST_PORT}:8443" \
        -v "${CACHE_VOL}:/www/certcache${Z}" \
        -v "${CFG}:/etc/decode_cer.cfg:ro${Z}" \
        -v "${TLS_DIR}:/etc/decode_cer/tls:ro${Z}" \
        -v "${TRUST_DIR}:/etc/decode_cer/customer-trusted-ca.d:ro${Z}" \
        "$IMAGE"
}

cmd="${1:-}"
case "$cmd" in
    start)    run -d --replace --restart=unless-stopped ;;
    run-fg)   run --replace ;;
    stop)     podman stop "$NAME" ;;
    restart)  podman stop "$NAME" 2>/dev/null || true; "$0" start ;;
    reload)   podman exec "$NAME" httpd -k graceful && echo "reloaded" ;;
    status)   podman ps --filter "name=^${NAME}$" \
                  --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}' ;;
    logs)     podman logs -f "$NAME" ;;
    prime)    podman exec -u apache "$NAME" \
                  /usr/bin/perl /opt/decode_cer/bin/prime_trust.pl \
                  --config /etc/decode_cer.cfg ;;
    *)
        echo "usage: $0 {start|run-fg|stop|restart|reload|status|logs|prime}" >&2
        exit 2 ;;
esac
