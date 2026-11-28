#!/bin/sh
#------------------------------------------------------------------------------#
# decode_cer container entrypoint                                              #
#                                                                              #
# Runs as the container's (rootless-mapped) root so it can:                    #
#   - make the mounted cache volume writable by the web user                   #
#   - optionally run the trust-store downloader on a schedule, as the web user #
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

#--- trust-store downloader ---------------------------------------------------#
# Runs as the web user, shares CA_CACHE + proxy with the app via --config, so  #
# it writes only public trust bundles + completion cache into the volume. It   #
# never touches the read-only internal-CA trust directory. PRIME_ARGS holds any#
# extra flags; keep them space-free (e.g. --email from=a@x,to=b@y,smtp=mail).  #
run_prime() {
    echo "$(date '+%F %T') prime_trust: start" >&2
    # shellcheck disable=SC2086
    runuser -u "$WEB_USER" -- /usr/bin/perl /opt/decode_cer/bin/prime_trust.pl \
        --config "$CFG" ${PRIME_ARGS:-}
    rc=$?
    [ "$rc" -eq 0 ] && echo "$(date '+%F %T') prime_trust: done" >&2 \
                    || echo "$(date '+%F %T') prime_trust: FAILED rc=$rc" >&2
    return "$rc"
}

#--- cache volume: writable by the web user (a fresh volume mounts root-owned) #
mkdir -p "$CACHE_DIR/crl"
chown -R "$WEB_USER:$WEB_USER" "$CACHE_DIR" 2>/dev/null || \
    echo "WARN: could not chown $CACHE_DIR to $WEB_USER (continuing)" >&2
chmod 700 "$CACHE_DIR"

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
exec /usr/sbin/httpd -DFOREGROUND
