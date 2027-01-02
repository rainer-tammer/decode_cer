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
SSH_RATING_DIR="$CACHE_DIR/ssh_rating"        # SSH ratings table (root; web reads)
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

# Regenerate the SSH ratings table from ssh-audit's upstream source into the
# cache volume (root-owned ssh_rating dir, file 0644 - the web app only READS
# it). SSH_AUDIT_ARGS holds extra flags, written like PRIME_ARGS (--email= with
# an equals): e.g. --email, which reuses the config's SMTP_* / PRIMER_EMAIL_TO.
# The generator structure-checks the download and KEEPS the old table (rc=2) if
# the format changed, so a scheduled refresh can never corrupt a good table.
run_ssh_audit_db() {
    if [ -z "${SSH_AUDIT_ARGS:-}" ] && [ -r /proc/1/environ ]; then
        SSH_AUDIT_ARGS=$(tr '\0' '\n' < /proc/1/environ | sed -n 's/^SSH_AUDIT_ARGS=//p' | head -n1)
    fi
    echo "$(date '+%F %T') gen_ssh_audit_db: start" >&2
    # --run is required for the generator to do work (a bare call just prints
    # help). A --dry-run in SSH_AUDIT_ARGS still wins over it (writes nothing).
    # shellcheck disable=SC2086
    # Pass --target-dir explicitly: the entrypoint knows the writable ratings dir
    # on the cache volume, so gen never falls back to '.' (the read-only root FS)
    # if an older admin cfg happens to lack SSH_AUDIT_DB.
    /usr/bin/perl /opt/decode_cer/bin/gen_ssh_audit_db.pl --config "$CFG" \
        --target-dir "$SSH_RATING_DIR" --run ${SSH_AUDIT_ARGS:-}
    rc=$?
    if   [ "$rc" -eq 0 ]; then echo "$(date '+%F %T') gen_ssh_audit_db: done" >&2
    elif [ "$rc" -eq 2 ]; then echo "$(date '+%F %T') gen_ssh_audit_db: source structure changed, kept the old table" >&2
    else echo "$(date '+%F %T') gen_ssh_audit_db: FAILED rc=$rc" >&2
    fi
    return "$rc"
}

# True when the SSH cipher test is enabled in the mounted config
# (SSH_AUDIT_ENABLE=1). Reads the last matching line, tolerating spaces around
# "=" and a trailing inline comment, like the app's own config parser.
ssh_audit_enabled() {
    [ -f "$CFG" ] || return 1
    _sae=$(sed -n 's/^[[:space:]]*SSH_AUDIT_ENABLE[[:space:]]*=[[:space:]]*\([^[:space:]#]*\).*/\1/p' "$CFG" | tail -n1)
    [ "$_sae" = "1" ]
}

#--- create the layout; anchors root-owned 0755, caches web-owned 0700 --------#
mkdir -p "$CA_CACHE_DIR" "$CRL_DIR" "$TMP_DIR" "$SPOOL_DIR" "$TRUST_DIR" "$SSH_RATING_DIR"
chown root:root "$CACHE_DIR" "$TRUST_DIR" "$SSH_RATING_DIR" 2>/dev/null || true
chmod 755 "$CACHE_DIR" "$TRUST_DIR" "$SSH_RATING_DIR"

# Seed the SSH ratings table onto the cache volume (admin-owned, 0644, web
# reads) from the image copy if it is not already present. Refresh it later with
# the "ssh-audit-db" mode: `decode_cer-ctl.sh ssh-audit-db`, the oneshot Quadlet
# unit decode_cer-ssh-audit.container + .timer, or directly
#   podman exec -u root <ctr> /usr/local/bin/entrypoint.sh ssh-audit-db
if [ ! -f "$SSH_RATING_DIR/ssh_audit_db.txt" ] && [ -f /opt/decode_cer/data/ssh_audit_db.txt ]; then
    install -m 0644 -o root -g root /opt/decode_cer/data/ssh_audit_db.txt \
        "$SSH_RATING_DIR/ssh_audit_db.txt" 2>/dev/null || \
        cp -f /opt/decode_cer/data/ssh_audit_db.txt "$SSH_RATING_DIR/ssh_audit_db.txt"
fi
chown "$WEB_USER:$WEB_USER" "$CA_CACHE_DIR" "$CRL_DIR" "$TMP_DIR" "$SPOOL_DIR" 2>/dev/null || \
    echo "WARN: could not chown cache dirs to $WEB_USER (continuing)" >&2
chmod 700 "$CA_CACHE_DIR" "$CRL_DIR" "$TMP_DIR" "$SPOOL_DIR"

#--- oneshot mode: download and exit (invoked by a host-side timer) -----------#
if [ "${1:-}" = "prime" ]; then
    [ -f "$CFG" ] || echo "WARN: $CFG not mounted - using built-in defaults" >&2
    run_prime
    exit $?
fi

#--- oneshot mode: regenerate the SSH ratings table and exit ------------------#
if [ "${1:-}" = "ssh-audit-db" ]; then
    [ -f "$CFG" ] || echo "WARN: $CFG not mounted - using built-in defaults" >&2
    run_ssh_audit_db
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
# PRIME_ON_START=1        also run the downloads once at startup.              #
#
# PRIME_ON_START is one switch for everything that is fetched at startup: the
# trust stores, and the SSH ratings table when the SSH cipher test is enabled
# (SSH_AUDIT_ENABLE=1 in the mounted config). With 0, the default, nothing is
# fetched at startup: the trust stores and the ratings table of the cache
# volume are used (the table was seeded from the image above when the volume
# had none). The refresh never blocks startup: on failure run_ssh_audit_db
# keeps the seeded or previous table. The schedules below apply either way.
if [ "${PRIME_ON_START:-0}" = "1" ]; then
    run_prime || true
    if ssh_audit_enabled; then
        echo "SSH cipher test enabled - refreshing the ratings table at startup (PRIME_ON_START=1)" >&2
        run_ssh_audit_db || true
    fi
elif ssh_audit_enabled; then
    echo "SSH cipher test enabled - using the ratings table of the cache volume (PRIME_ON_START=0: nothing is fetched at startup)" >&2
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

# SSH_AUDIT_SCHEDULE="DOW HH:MM"  refresh the SSH ratings table weekly on that  #
# weekday/time (container TZ), e.g. "Mon 04:20". Empty = off. Only useful with  #
# SSH_AUDIT_ENABLE=1. Mails a summary when SSH_AUDIT_ARGS contains --email.      #
if [ -n "${SSH_AUDIT_SCHEDULE:-}" ]; then
    _sa_dow=${SSH_AUDIT_SCHEDULE%% *}; _sa_hm=${SSH_AUDIT_SCHEDULE#* }
    echo "SSH ratings refresh scheduled weekly on ${_sa_dow} at ${_sa_hm} (${TZ:-UTC})" >&2
    (
        while :; do
            now=$(date +%s)
            tgt=$(date -d "${_sa_dow} ${_sa_hm}" +%s 2>/dev/null) || {
                echo "ERROR: bad SSH_AUDIT_SCHEDULE='${SSH_AUDIT_SCHEDULE}' (want 'DOW HH:MM', e.g. 'Mon 04:20') - scheduler off" >&2
                break
            }
            # A weekday that already passed this week resolves to a past instant;
            # roll it to the same weekday next week.
            [ "$tgt" -le "$now" ] && tgt=$(date -d "${_sa_dow} ${_sa_hm} next week" +%s)
            sleep $(( tgt - now ))
            run_ssh_audit_db || true
        done
    ) &
fi

#--- hand off to the web server -----------------------------------------------#
# Apache's runtime dir (pid, scoreboard, mutexes) lives under /run/httpd. A
# read-only root FS mounts /run as a fresh tmpfs, which masks the dir baked at
# build time, so (re)create it here. Idempotent on a writable root FS.
install -d -m 0710 -o apache -g root /run/httpd 2>/dev/null || mkdir -p /run/httpd
exec /usr/sbin/httpd -DFOREGROUND
