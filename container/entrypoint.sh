#!/bin/sh
#------------------------------------------------------------------------------#
# decode_cer container entrypoint                                              #
#                                                                              #
# Runs as the container's (rootless-mapped) root so it can:                    #
#   - lay out the cache volume: web-writable caches + root-owned trust anchors  #
#   - optionally run the trust-store downloader on a schedule, as root          #
# then hands off to httpd, which drops its workers to 'apache'.                #
#                                                                              #
# Modes:                                                                       #
#   (default)   run the web server (+ optional in-container download schedule) #
#   prime       run the trust-store downloader once and exit (for a host timer)#
#------------------------------------------------------------------------------#
set -u

CACHE_DIR="${CACHE_DIR:-/www/certcache}"
CFG="${DECODE_CER_CFG:-/etc/decode_cer.cfg}"
TLS_CRT="${TLS_CRT:-/etc/decode_cer/tls/server.crt}"
TLS_KEY="${TLS_KEY:-/etc/decode_cer/tls/server.key}"
WEB_USER="${WEB_USER:-apache}"
export SERVER_NAME="${SERVER_NAME:-localhost}"

#--- directory layout (audit L1): root-owned anchors, web-writable caches -----#
# The parent ($CACHE_DIR) stays ROOT-owned so the web user cannot replace the  #
# trust-anchor dirs; only the cache subdirs are web-writable.                  #
CA_CACHE_DIR="$CACHE_DIR/cache"               # completion cache (web user)
CRL_DIR="$CACHE_DIR/crl"                      # CRL index        (web user)
TMP_DIR="$CACHE_DIR/tmp"                      # conversion temp  (web user)
SPOOL_DIR="$CACHE_DIR/spool"                  # mail send log    (web user)
TRUST_DIR="$CACHE_DIR/trusted-ca.d"           # primed bundles   (root)
# NB: the internal-CA trust anchors (CUSTOMER_TRUSTED_CA_DIR) are NOT under the
# cache volume - they are a read-only admin bind-mount at
# /etc/decode_cer/customer-trusted-ca.d, managed on the host and read directly
# by the app. The entrypoint must not create or touch them here.

#--- trust-store downloader ---------------------------------------------------#
# Runs as ROOT so it can write the root-owned trust-anchor dir (bundles); the  #
# web app only ever READS those. The per-cert completion cache it also writes  #
# is chowned back to the web user afterwards so the app can manage it. It never #
# makes the bundle dir web-writable. PRIME_ARGS holds any extra flags; write     #
# e-mail as --email= (equals, no space) so it survives systemd Environment= and  #
# shell sourcing: e.g. --email=from=a@x,to=b@y,smtp=mail .                        #
run_prime() {
    # `podman exec` (e.g. decode_cer-ctl.sh prime) does NOT inherit PID 1's
    # start-up environment, so PRIME_ARGS loaded from decode_cer.env is absent on
    # that path. Recover it from PID 1 - started with it - so a manual prime mails
    # exactly like the scheduled one. (When this process already carries
    # PRIME_ARGS, e.g. the in-container scheduler, this is a no-op.)
    if [ -z "${PRIME_ARGS:-}" ] && [ -r /proc/1/environ ]; then
        PRIME_ARGS=$(tr '\0' '\n' < /proc/1/environ | sed -n 's/^PRIME_ARGS=//p' | head -n1)
    fi
    echo "$(date '+%F %T') prime_trust: start" >&2
    # --run is required for the primer to do work (a bare call just prints help).
    # A --dry-run in PRIME_ARGS still wins over it (writes nothing).
    # shellcheck disable=SC2086
    /usr/bin/perl /opt/decode_cer/bin/prime_trust.pl --config "$CFG" --run ${PRIME_ARGS:-}
    rc=$?
    # S8: no root-run recursive chown over the web-writable cache. prime_trust.pl
    # writes each cache file AS the web user (fchown on the open handle, N1), so
    # the files are already owned correctly; the cache dir ownership is set once
    # at start-up below. Removing the `chown -Rh` closes the window where a
    # symlink planted under the cache could redirect a root chown.
    [ "$rc" -eq 0 ] && echo "$(date '+%F %T') prime_trust: done" >&2 \
                    || echo "$(date '+%F %T') prime_trust: FAILED rc=$rc" >&2
    return "$rc"
}

#--- create the layout; anchors root-owned 0755, caches web-owned 0700 --------#
mkdir -p "$CA_CACHE_DIR" "$CRL_DIR" "$TMP_DIR" "$SPOOL_DIR" "$TRUST_DIR"
chown root:root "$CACHE_DIR" "$TRUST_DIR" 2>/dev/null || true
chmod 755 "$CACHE_DIR" "$TRUST_DIR"
chown "$WEB_USER:$WEB_USER" "$CA_CACHE_DIR" "$CRL_DIR" "$TMP_DIR" "$SPOOL_DIR" 2>/dev/null || \
    echo "WARN: could not chown cache dirs to $WEB_USER (continuing)" >&2
chmod 700 "$CA_CACHE_DIR" "$CRL_DIR" "$TMP_DIR" "$SPOOL_DIR"

#--- oneshot mode: download and exit (invoked by a host-side timer) -----------#
if [ "${1:-}" = "prime" ]; then
    [ -f "$CFG" ] || echo "WARN: $CFG not mounted - using built-in defaults" >&2
    run_prime
    exit $?
fi

#--- preflight for the web server ---------------------------------------------#
if [ ! -f "$CFG" ]; then
    echo "WARN: $CFG not mounted - the app falls back to built-in defaults" >&2
    echo "      (system openssl, no custom paths, no proxy). Mount your cfg." >&2
fi

if [ ! -s "$TLS_CRT" ] || [ ! -s "$TLS_KEY" ]; then
    if [ "${ALLOW_SELFSIGNED:-0}" = "1" ]; then
        echo "NOTE: ALLOW_SELFSIGNED=1 - generating a throwaway self-signed cert." >&2
        echo "      For testing only; use a cert from your internal CA in production." >&2
        mkdir -p "$(dirname "$TLS_CRT")"
        /usr/local/openssl/bin/openssl req -x509 -newkey rsa:2048 -nodes \
            -keyout "$TLS_KEY" -out "$TLS_CRT" -days 30 \
            -subj "/CN=${SERVER_NAME}" >/dev/null 2>&1
        chown "$WEB_USER:$WEB_USER" "$TLS_KEY" "$TLS_CRT" 2>/dev/null || true
    else
        echo "ERROR: TLS cert/key missing: $TLS_CRT / $TLS_KEY" >&2
        echo "       Mount a certificate from your internal CA (see README)," >&2
        echo "       or set ALLOW_SELFSIGNED=1 for throwaway testing." >&2
        exit 1
    fi
fi

#--- in-container download schedule (optional) --------------------------------#
# PRIME_SCHEDULE="HH:MM"  run prime_trust.pl daily at that time (container TZ).#
# PRIME_ON_START=1        also run it once at startup.                         #
if [ "${PRIME_ON_START:-0}" = "1" ]; then
    run_prime || true
fi

if [ -n "${PRIME_SCHEDULE:-}" ]; then
    echo "trust-store downloader scheduled daily at ${PRIME_SCHEDULE} (${TZ:-UTC})" >&2
    (
        while :; do
            now=$(date +%s)
            tgt=$(date -d "today ${PRIME_SCHEDULE}" +%s 2>/dev/null) || {
                echo "ERROR: bad PRIME_SCHEDULE='${PRIME_SCHEDULE}' (want HH:MM) - scheduler off" >&2
                break
            }
            [ "$tgt" -le "$now" ] && tgt=$(date -d "tomorrow ${PRIME_SCHEDULE}" +%s)
            sleep $(( tgt - now ))
            run_prime || true
        done
    ) &
fi

#--- hand off to the web server -----------------------------------------------#
# Apache's runtime dir (pid, scoreboard, mutexes) lives under /run/httpd. A
# read-only root FS mounts /run as a fresh tmpfs, which masks the dir baked at
# build time, so (re)create it here. Idempotent on a writable root FS.
install -d -m 0710 -o apache -g root /run/httpd 2>/dev/null || mkdir -p /run/httpd
exec /usr/sbin/httpd -DFOREGROUND
