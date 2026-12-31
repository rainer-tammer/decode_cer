#!/bin/sh
#------------------------------------------------------------------------------#
# decode_cer-ctl.sh - start/stop/status the decode_cer container with Podman   #
#                                                                              #
# A plain podman wrapper for hosts that don't use Quadlet, and the ExecStart/  #
# ExecStop backing the decode_cer.service systemd unit. Portable across        #
# SELinux hosts (Rocky/RHEL) get a volume label; AppArmor (SLES) do not.       #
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
IMAGE="${IMAGE:-localhost/decode_cer:latest}"
NAME="${NAME:-decode_cer}"
HOST_PORT="${HOST_PORT:-8443}"
SERVER_NAME="${SERVER_NAME:-cert.acme.com}"
TZ="${TZ:-Europe/Berlin}"
PRIME_SCHEDULE="${PRIME_SCHEDULE:-03:30}"
CACHE_VOL="${CACHE_VOL:-decode_cer-cache}"
CFG="${CFG:-/etc/decode_cer/decode_cer.cfg}"
TLS_DIR="${TLS_DIR:-/etc/decode_cer/tls}"
TRUST_DIR="${TRUST_DIR:-/etc/decode_cer/customer-trusted-ca.d}"
PRIME_ARGS="${PRIME_ARGS:-}"
SSH_AUDIT_ARGS="${SSH_AUDIT_ARGS:-}"
CERTCACHE_SMTP_PASSWORD="${CERTCACHE_SMTP_PASSWORD:-}"
# Container network. Empty NETWORK + empty SUBNET = Podman's default bridge
# (10.88.0.0/16). Set SUBNET to a free range to avoid a clash with a routed LAN
# subnet; a network named $NETWORK (default "decode_cer") is then auto-created.
NETWORK="${NETWORK:-}"
SUBNET="${SUBNET:-}"
ENV_FILE="${ENV_FILE:-/etc/decode_cer/decode_cer.env}"

[ -f "$ENV_FILE" ] && . "$ENV_FILE"

# SELinux hosts need a label on the mounts; AppArmor hosts (SLES) don't. Shared
# (z) for what a second container mounts too (the prime and ssh-audit units),
# private (Z) for the TLS key. Several options of one mount: comma-separated.
RW="" RO=":ro" RO_OWN=":ro"
if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; then
    RW=":z" RO=":ro,z" RO_OWN=":ro,Z"
fi

run() {
    # $@ = extra flags (e.g. -d / --rm). Volume/env set is shared.
    podman volume inspect "$CACHE_VOL" >/dev/null 2>&1 || podman volume create "$CACHE_VOL" >/dev/null
    # Optional dedicated network so we avoid Podman's default 10.88.0.0/16 bridge
    # colliding with a routed LAN subnet. SUBNET set -> ensure a named network.
    net=""
    if [ -n "$SUBNET" ]; then
        NETWORK="${NETWORK:-decode_cer}"
        podman network exists "$NETWORK" 2>/dev/null \
            || podman network create --subnet "$SUBNET" "$NETWORK" >/dev/null
    fi
    [ -n "$NETWORK" ] && net="--network=$NETWORK"
    # shellcheck disable=SC2086
    exec podman run --name "$NAME" $net "$@" \
        -e SERVER_NAME="$SERVER_NAME" \
        -e TZ="$TZ" \
        -e PRIME_SCHEDULE="$PRIME_SCHEDULE" \
        -e PRIME_ARGS="$PRIME_ARGS" \
        -e CERTCACHE_SMTP_PASSWORD="$CERTCACHE_SMTP_PASSWORD" \
        -p "${HOST_PORT}:8443" \
        -v "${CACHE_VOL}:/www/certcache${RW}" \
        -v "${CFG}:/etc/decode_cer.cfg${RO}" \
        -v "${TLS_DIR}:/etc/decode_cer/tls${RO_OWN}" \
        -v "${TRUST_DIR}:/etc/decode_cer/customer-trusted-ca.d${RO}" \
        "$IMAGE"
}

# Resolve the RUNNING container for exec/read actions. A Quadlet unit that does
# not set ContainerName= names the container "systemd-<name>", so a plain
# "$NAME" lookup fails with "no such container". Try $NAME first, then the
# Quadlet default; fall back to $NAME so any error still names something sane.
rname() {
    if   podman container exists "$NAME"         2>/dev/null; then printf '%s\n' "$NAME"
    elif podman container exists "systemd-$NAME" 2>/dev/null; then printf '%s\n' "systemd-$NAME"
    else printf '%s\n' "$NAME"
    fi
}

cmd="${1:-}"
case "$cmd" in
    start)    run -d --replace --restart=unless-stopped ;;
    run-fg)   run --replace ;;
    stop)     podman stop "$NAME" ;;
    restart)  podman stop "$NAME" 2>/dev/null || true; "$0" start ;;
    reload)   podman exec "$(rname)" httpd -k graceful && echo "reloaded" ;;
    status)   podman ps --filter "name=^(${NAME}|systemd-${NAME})$" \
                  --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}' ;;
    logs)     podman logs -f "$(rname)" ;;
    # prime must run as ROOT: it writes the root-owned bundle dir
    # (/www/certcache/trusted-ca.d). Delegate to the entrypoint's prime path,
    # which primes as root and then hands the completion cache back to the web
    # user - exactly like the scheduled in-container run. (Running it as the web
    # user fails with "Permission denied" on the root-owned bundle dir.)
    # Forward PRIME_ARGS/password (sourced from decode_cer.env above): `podman
    # exec` does not inherit the container's start-up environment, so without
    # this the e-mail flags would be lost on the manual prime. (The entrypoint
    # also recovers PRIME_ARGS from PID 1 as a fallback.)
    prime)    podman exec -u root \
                  -e PRIME_ARGS="$PRIME_ARGS" \
                  -e CERTCACHE_SMTP_PASSWORD="$CERTCACHE_SMTP_PASSWORD" \
                  "$(rname)" /usr/local/bin/entrypoint.sh prime ;;
    # Regenerate the SSH ratings table from ssh-audit upstream into the cache
    # volume. Runs as root (the ssh_rating dir is root-owned). SSH_AUDIT_ARGS
    # (e.g. --email) and the SMTP password are forwarded like the prime path.
    ssh-audit-db) podman exec -u root \
                  -e SSH_AUDIT_ARGS="$SSH_AUDIT_ARGS" \
                  -e CERTCACHE_SMTP_PASSWORD="$CERTCACHE_SMTP_PASSWORD" \
                  "$(rname)" /usr/local/bin/entrypoint.sh ssh-audit-db ;;
    *)
        echo "usage: $0 {start|run-fg|stop|restart|reload|status|logs|prime|ssh-audit-db}" >&2
        exit 2 ;;
esac
