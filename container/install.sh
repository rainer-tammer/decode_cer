#!/bin/sh
#------------------------------------------------------------------------------#
# decode_cer container install / uninstall helper (invoked by                  #
# `make container_install` / `make container_uninstall`).                      #
#                                                                              #
#   install.sh install     create /etc/decode_cer, install config + env +      #
#                          Quadlet units + the control script, daemon-reload.   #
#   install.sh uninstall   stop the service, remove the units + control        #
#                          script. YOUR DATA (config, certs, cache volume) is   #
#                          kept unless PURGE=1.                                 #
#                                                                              #
# It never overwrites an existing decode_cer.cfg / decode_cer.env or your TLS   #
# files; it does refresh the Quadlet units and the control script.             #
#                                                                              #
# Scope - where the units live and which systemctl drives them:                #
#   SCOPE=system  /etc/containers/systemd          + `systemctl`        (default as root)
#   SCOPE=user    ~/.config/containers/systemd      + `systemctl --user` (default non-root)
# Override paths with CONF_DIR=, QUADLET_DIR=, BIN_DIR=, SERVICE=, CACHE_VOL=.  #
#------------------------------------------------------------------------------#
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/preflight.sh"                 # refuse non-Linux / no-podman hosts (e.g. AIX)
ACTION="${1:-}"

: "${SERVICE:=decode_cer}"
: "${CONF_DIR:=/etc/decode_cer}"
: "${CACHE_VOL:=decode_cer-cache}"

if [ -z "${SCOPE:-}" ]; then
    [ "$(id -u)" = "0" ] && SCOPE=system || SCOPE=user
fi
case "$SCOPE" in
    system) : "${QUADLET_DIR:=/etc/containers/systemd}"
            : "${BIN_DIR:=/usr/local/bin}"
            SCTL="systemctl" ;;
    user)   : "${QUADLET_DIR:=${XDG_CONFIG_HOME:-$HOME/.config}/containers/systemd}"
            : "${BIN_DIR:=$HOME/.local/bin}"
            SCTL="systemctl --user" ;;
    *) echo "SCOPE must be 'system' or 'user' (got '$SCOPE')" >&2; exit 2 ;;
esac

# Quadlet units and the control script this installer manages.
UNITS="decode_cer.container decode_cer-cache.volume decode_cer.network"
CTL="decode_cer-ctl.sh"

info() { printf '>> %s\n' "$*"; }

do_install() {
    info "scope=$SCOPE  conf=$CONF_DIR  quadlet=$QUADLET_DIR  bin=$BIN_DIR"

    # 1. config tree - never clobber existing user data
    install -d -m 0755 "$CONF_DIR" "$CONF_DIR/customer-trusted-ca.d"
    install -d -m 0700 "$CONF_DIR/tls"
    ts=$(date +%Y%m%d_%H-%M-%S)
    for pair in decode_cer.cfg.container:decode_cer.cfg decode_cer.env.container:decode_cer.env; do
        src="${pair%%:*}"; dst="${pair#*:}"; tgt="$CONF_DIR/$dst"
        if [ ! -f "$tgt" ]; then
            cp "$HERE/$src" "$tgt"; chmod 0644 "$tgt"
            info "installed $tgt  (edit before starting)"
            continue
        fi
        # Exists: never silently clobber. FORCE=1 overwrites; otherwise ask when
        # interactive, and keep it when not (so automated runs are safe).
        ovw=keep
        if [ "${FORCE:-0}" = "1" ]; then ovw=yes
        elif [ -t 0 ]; then
            printf '>> %s exists - overwrite with the template? [y/N]: ' "$tgt"
            if IFS= read -r a && echo "$a" | grep -qiE '^y'; then ovw=yes; fi
        fi
        if [ "$ovw" = yes ]; then
            # Overwrite: keep the old file as a timestamped backup, and drop any
            # stale .new (the live file now equals the shipped template).
            cp "$tgt" "$tgt.$ts"; cp "$HERE/$src" "$tgt"; chmod 0644 "$tgt"
            rm -f "$tgt.new"
            info "overwrote $tgt (backup: $tgt.$ts)"
        else
            # Kept: if the shipped template differs from the live file, leave it
            # alongside as <file>.new so the admin can diff it and pick up new keys
            # (e.g. ENABLE_AIA_FETCH). If they already match, remove any stale .new.
            if cmp -s "$HERE/$src" "$tgt"; then
                rm -f "$tgt.new"
                info "kept $tgt (matches the shipped template)"
            else
                cp "$HERE/$src" "$tgt.new"; chmod 0644 "$tgt.new"
                if [ -t 0 ]; then
                    info "kept $tgt; shipped template saved as $tgt.new (diff for new keys)"
                else
                    info "kept $tgt; shipped template saved as $tgt.new (non-interactive; diff for new keys, FORCE=1 to overwrite)"
                fi
            fi
        fi
    done

    # 2. Quadlet units (refreshed to the shipped versions)
    install -d -m 0755 "$QUADLET_DIR"
    for u in $UNITS; do cp "$HERE/$u" "$QUADLET_DIR/$u"; info "installed $QUADLET_DIR/$u"; done

    # 3. control script (prime / status / logs / reload)
    install -d -m 0755 "$BIN_DIR"
    install -m 0755 "$HERE/$CTL" "$BIN_DIR/$CTL"; info "installed $BIN_DIR/$CTL"

    # 4. reload so Quadlet regenerates $SERVICE.service
    $SCTL daemon-reload || true

    # Was this a first install or an update over a running service? A running
    # service keeps its OLD container until restarted, so after refreshing the
    # image/units tell the user to RESTART (scope-aware via $SCTL) rather than
    # start. is-active failing (stopped, or no user bus) falls back to "Start".
    running=0
    $SCTL is-active --quiet "$SERVICE" 2>/dev/null && running=1

    echo ">> done. Next:"
    echo "   1. TLS:   cp server.crt server.key $CONF_DIR/tls/      (from your internal CA)"
    echo "   2. Edit:  $CONF_DIR/decode_cer.cfg   (SERVER_NAME, proxy, LOCAL_NETWORK, ...)"
    echo "   3. Build: make container              (if the image is not built yet)"
    if [ "$running" = 1 ]; then
        echo "   4. Restart: $SCTL restart $SERVICE   (already running - restart to pick up the new image/units)"
    else
        echo "   4. Start: $SCTL start $SERVICE"
    fi
    if [ "$SCOPE" = user ]; then
        echo "   (rootless: 'loginctl enable-linger \"\$USER\"' to start at boot without a login)"
    fi
}

# What this installer does NOT touch: the built container images, a stray
# container, the optional host-scheduled prime units, and (if PURGE could not
# remove them) the volume/config. List concrete removal commands so nothing is
# left behind silently.
report_residuals() {
    rl=""
    imgs=$(podman images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null \
           | grep -E '^localhost/decode_cer(-openssl)?:' | sort -u || true)
    for i in $imgs; do rl="$rl   podman rmi $i\n"; done
    for c in "$SERVICE" "systemd-$SERVICE"; do
        if podman container exists "$c" 2>/dev/null; then rl="$rl   podman rm -f $c\n"; fi
    done
    # The dedicated network persists as a podman object after the unit is gone.
    if podman network exists "$SERVICE" 2>/dev/null; then
        rl="$rl   podman network rm $SERVICE\n"
    fi
    if [ "${PURGE:-0}" = "1" ]; then
        if podman volume exists "$CACHE_VOL" 2>/dev/null; then
            rl="$rl   podman volume rm $CACHE_VOL   (PURGE could not remove it - in use?)\n"
        fi
        if [ -e "$CONF_DIR" ]; then rl="$rl   rm -rf $CONF_DIR   (PURGE left it)\n"; fi
    fi
    for u in decode_cer-prime.container decode_cer-prime.timer; do
        if [ -f "$QUADLET_DIR/$u" ]; then
            rl="$rl   rm -f $QUADLET_DIR/$u   (optional prime unit; then $SCTL daemon-reload)\n"
        fi
    done
    # The CSR e-mail log lives on the cache volume and the inline SMTP password
    # in decode_cer.cfg - both covered by PURGE above. A SMTP_PASSWORD_FILE kept
    # OUTSIDE $CONF_DIR was captured before the purge; list it for manual removal.
    if [ -n "${SPF_EXTERNAL:-}" ]; then
        rl="$rl   rm -f $SPF_EXTERNAL   (SMTP_PASSWORD_FILE secret outside $CONF_DIR)\n"
    fi
    echo
    if [ -n "$rl" ]; then
        echo ">> NOT removed automatically - delete manually if you want them gone:"
        printf '%b' "$rl"
    else
        echo ">> No images, containers or extra units left behind."
    fi
    other=system; [ "$SCOPE" = system ] && other=user
    echo ">> If you also installed the OTHER scope, uninstall it too:"
    echo "     SCOPE=$other make container_uninstall"
}

do_uninstall() {
    info "scope=$SCOPE  quadlet=$QUADLET_DIR  bin=$BIN_DIR"
    $SCTL stop "$SERVICE" 2>/dev/null || true
    for u in $UNITS; do
        if [ -f "$QUADLET_DIR/$u" ]; then rm -f "$QUADLET_DIR/$u"; info "removed $QUADLET_DIR/$u"; fi
    done
    if [ -f "$BIN_DIR/$CTL" ]; then rm -f "$BIN_DIR/$CTL"; info "removed $BIN_DIR/$CTL"; fi
    $SCTL daemon-reload || true

    if [ "${PURGE:-0}" = "1" ]; then
        # Note any SMTP_PASSWORD_FILE secret kept OUTSIDE $CONF_DIR before the
        # purge removes the cfg (report_residuals lists it for manual deletion).
        if grep -qsE '^[[:space:]]*SMTP_PASSWORD_FILE[[:space:]]*=[[:space:]]*\S' "$CONF_DIR/decode_cer.cfg" 2>/dev/null; then
            _spf=$(sed -n 's/^[[:space:]]*SMTP_PASSWORD_FILE[[:space:]]*=[[:space:]]*//p' "$CONF_DIR/decode_cer.cfg" | tail -n1)
            case "$_spf" in "$CONF_DIR"/*|'') : ;; *) SPF_EXTERNAL="$_spf" ;; esac
        fi
        rm -rf "$CONF_DIR" 2>/dev/null && info "purged $CONF_DIR" || true
        if podman volume rm "$CACHE_VOL" 2>/dev/null; then info "removed cache volume $CACHE_VOL"
        else info "could not remove volume $CACHE_VOL (listed below for manual removal)"; fi
    else
        echo ">> kept your data: $CONF_DIR (config, certs) and the '$CACHE_VOL' volume."
        echo "   To remove them too:  PURGE=1 make container_uninstall"
        echo "   (or:  rm -rf $CONF_DIR ; podman volume rm $CACHE_VOL )"
    fi
    report_residuals
}

case "$ACTION" in
    install)   do_install ;;
    uninstall) do_uninstall ;;
    *) echo "usage: $0 {install|uninstall}  (SCOPE=system|user, PURGE=1 to drop data on uninstall)" >&2
       exit 2 ;;
esac
