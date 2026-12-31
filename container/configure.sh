#!/bin/sh
#------------------------------------------------------------------------------#
# decode_cer container configure (invoked by `make container_configure`).      #
#                                                                              #
# Interactively sets the important values in /etc/decode_cer/decode_cer.env    #
# and decode_cer.cfg. For each prompt the CURRENT value (or the template       #
# default) is shown in [brackets]; press Enter to keep it. Existing comments    #
# and other keys are preserved - only the keys you set are updated in place.    #
# Seeds the files from the templates first if they do not exist yet.           #
#                                                                              #
# Override CONF_DIR= to point elsewhere. Non-interactive? Edit the files by     #
# hand - see CONTAINER.install.md section 4.                                   #
#------------------------------------------------------------------------------#
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/preflight.sh"                 # refuse non-Linux / no-podman hosts (e.g. AIX)
: "${CONF_DIR:=/etc/decode_cer}"
ENV_FILE="$CONF_DIR/decode_cer.env"
CFG_FILE="$CONF_DIR/decode_cer.cfg"

seed() {  # seed <target> <template>
    [ -f "$1" ] && return 0
    install -d -m 0755 "$CONF_DIR"
    cp "$HERE/$2" "$1"; chmod 0644 "$1"
    echo ">> seeded $1 from template"
}

# current uncommented value of a key (last wins); matches KEY=v and KEY = v
cur() {  # cur <file> <key>
    sed -n "s/^[[:space:]]*$2[[:space:]]*=[[:space:]]*//p" "$1" 2>/dev/null | tail -n1
}

# like cur, but print <default> when the key is not set (a key added in a newer
# version that an older config does not have yet)
curd() {  # curd <file> <key> <default>
    _v=$(cur "$1" "$2"); printf '%s' "${_v:-$3}"
}

# set KEY<sep>VALUE in a file: rewrite the first commented-or-not KEY= line in
# place, else append. sep is "=" (env) or " = " (cfg).
put() {  # put <file> <key> <value> <sep>
    # Match only a real setting line: KEY= or a commented #KEY= (key directly
    # after the #). A descriptive comment like "# KEY = the ... list" has a space
    # after the #, so it is NOT matched and stays intact. First match wins; if
    # there is none, append a fresh line.
    f="$1"; k="$2"; v="$3"; sep="$4"; tmp="$f.tmp.$$"
    if grep -qE "^[[:space:]]*#?${k}[[:space:]]*=" "$f" 2>/dev/null; then
        awk -v k="$k" -v v="$v" -v sep="$sep" '
            $0 ~ "^[[:space:]]*#?" k "[[:space:]]*=" { if (!d) { print k sep v; d=1 } next }
            { print }' "$f" > "$tmp" && mv "$tmp" "$f"
    else
        printf '%s%s%s\n' "$k" "$sep" "$v" >> "$f"
    fi
}

# Comment out admin-cfg keys that are now IMAGE-FIXED (set in base.cfg, baked
# into the image). Older package versions seeded some of these into
# decode_cer.cfg; left active in the admin cfg they OVERRIDE the image's value
# (the admin cfg wins at load time) - e.g. a stale OPENSSL_VER forcing the wrong
# version in the footer. We mark them "# obsolete" rather than delete, so the
# change is visible. The list is whatever base.cfg sets (single source of truth,
# no hard-coded key list). Idempotent: an already-commented line no longer
# matches, and the active keys configure.sh writes are not in base.cfg.
retire_image_fixed_keys() {
    _base="$HERE/decode_cer.base.cfg"
    [ -f "$_base" ] && [ -f "$CFG_FILE" ] || return 0
    _fixed=$(sed -n 's/^[[:space:]]*\([A-Z][A-Z0-9_]*\)[[:space:]]*=.*/\1/p' "$_base" | sort -u)
    _ret=''
    for _k in $_fixed; do
        grep -qE "^[[:space:]]*${_k}[[:space:]]*=" "$CFG_FILE" 2>/dev/null || continue
        _t="$CFG_FILE.tmp.$$"
        awk -v k="$_k" '
            $0 ~ "^[[:space:]]*" k "[[:space:]]*=" {
                print "# obsolete (image-fixed in base.cfg): " $0; next }
            { print }' "$CFG_FILE" > "$_t" && mv "$_t" "$CFG_FILE"
        _ret="$_ret $_k"
    done
    [ -n "$_ret" ] && echo ">> commented out image-fixed key(s) now provided by the image:$_ret"
    return 0
}

ask() {  # ask <varname> <prompt> <current>
    _c="$3"
    printf '%s [%s]: ' "$2" "${_c:-<empty>}"
    if IFS= read -r _a; then :; else _a=''; fi
    [ -z "$_a" ] && _a="$_c"
    eval "$1=\$_a"
}

seed "$ENV_FILE" decode_cer.env.container
seed "$CFG_FILE" decode_cer.cfg.container

echo "== decode_cer container configure =="
echo "   Enter keeps the shown value.  Files: $ENV_FILE , $CFG_FILE"
echo

echo "-- runtime (decode_cer.env) --"
ask SERVER_NAME    "Public host name (FQDN)"                  "$(cur "$ENV_FILE" SERVER_NAME)"
ask HOST_PORT      "HTTPS host port"                          "$(cur "$ENV_FILE" HOST_PORT)"
ask TZ             "Time zone"                                "$(cur "$ENV_FILE" TZ)"
ask PRIME_SCHEDULE "Daily trust refresh HH:MM (empty=off)"    "$(cur "$ENV_FILE" PRIME_SCHEDULE)"
ask SSH_AUDIT_SCHEDULE "SSH ratings refresh, weekly - 'Day HH:MM' (Day: Mon Tue Wed Thu Fri Sat Sun), e.g. 'Mon 04:20' (empty=off)" "$(cur "$ENV_FILE" SSH_AUDIT_SCHEDULE)"
# Catch a time-only entry (like the daily trust prompt) early: the weekly SSH
# schedule needs a weekday, or the entrypoint rejects it and runs no weekly refresh.
if [ -n "$SSH_AUDIT_SCHEDULE" ] && ! printf '%s' "$SSH_AUDIT_SCHEDULE" | grep -qE '^[A-Za-z]+ +[0-9]{1,2}:[0-9]{2}$'; then
    echo "  ! '$SSH_AUDIT_SCHEDULE' is not 'Day HH:MM' (e.g. 'Mon 04:20') - the weekly SSH refresh stays OFF until fixed." >&2
fi

# The summary-mail state is encoded in PRIME_ARGS (an --email= flag). Reflect the
# current value in the prompt default (Y/n when already on) and pre-fill the
# sub-fields from it, so re-running configure preserves the old settings; a plain
# Enter keeps the current state, and answering "n" turns it off.
PRIME_ARGS="$(cur "$ENV_FILE" PRIME_ARGS)"
_email=$(printf '%s' "$PRIME_ARGS" | sed -n 's/.*--email=\([^ ]*\).*/\1/p')
mail_from=$(printf '%s' "$_email" | sed -n 's/.*from=\([^,]*\).*/\1/p')
mail_to=$(printf   '%s' "$_email" | sed -n 's/.*to=\([^,]*\).*/\1/p')
mail_smtp=$(printf '%s' "$_email" | sed -n 's/.*smtp=\([^,]*\).*/\1/p')
if [ -n "$_email" ]; then mail_on=1; _yn='Y/n'; else mail_on=0; _yn='y/N'; fi
printf 'E-mail a summary after scheduled refreshes (trust store + SSH ratings)? [%s]: ' "$_yn"
IFS= read -r _em || _em=''
case "$_em" in
    '')    _on="$mail_on" ;;
    [Yy]*) _on=1 ;;
    *)     _on=0 ;;
esac
if [ "$_on" = 1 ]; then
    _dom=$(echo "${SERVER_NAME:-example.com}" | sed 's/^[^.]*\.//')
    ask MFROM "  mail from"    "${mail_from:-certcache@$_dom}"
    ask MTO   "  mail to"      "${mail_to:-$(cur "$CFG_FILE" CONTACT_EMAIL)}"
    ask MSMTP "  smtp server"  "${mail_smtp:-mail.$_dom}"
    # --email= (equals, no space) so it survives the shell env file. One prompt
    # drives BOTH scheduled refreshes - the trust store (prime_trust, PRIME_ARGS)
    # and the SSH ratings (gen_ssh_audit_db, SSH_AUDIT_ARGS) - so they mail the
    # same summary from the same settings.
    PRIME_ARGS="--email=from=$MFROM,to=$MTO,smtp=$MSMTP"
    SSH_AUDIT_ARGS="--email=from=$MFROM,to=$MTO,smtp=$MSMTP"
else
    PRIME_ARGS=""
    SSH_AUDIT_ARGS=""
fi

put "$ENV_FILE" SERVER_NAME    "$SERVER_NAME"    "="
put "$ENV_FILE" HOST_PORT      "$HOST_PORT"      "="
put "$ENV_FILE" TZ             "$TZ"             "="
put "$ENV_FILE" PRIME_SCHEDULE     "$PRIME_SCHEDULE"     "="
put "$ENV_FILE" SSH_AUDIT_SCHEDULE "$SSH_AUDIT_SCHEDULE" "="
put "$ENV_FILE" PRIME_ARGS         "$PRIME_ARGS"         "="   # always write (empty clears it)
put "$ENV_FILE" SSH_AUDIT_ARGS     "$SSH_AUDIT_ARGS"     "="   # SSH ratings summary mail (empty clears it)

echo
echo "-- application (decode_cer.cfg) --"
ask ENABLE_ONLINE_CHECK "Enable the online TLS inspector tab (1/0)" "$(cur "$CFG_FILE" ENABLE_ONLINE_CHECK)"
ask ENABLE_SSH_KEY      "Enable the SSH Key-tools tab (generate/convert SSH keys) (1/0)" "$(cur "$CFG_FILE" ENABLE_SSH_KEY)"
ask ENABLE_OPENPGP      "Enable the OpenPGP keys & signatures tab (GnuPG keys, signature check) (1/0)" "$(curd "$CFG_FILE" ENABLE_OPENPGP 1)"
ask PGP_MAX_KEY_COUNT   "  OpenPGP keys read per request (1-250)" "$(curd "$CFG_FILE" PGP_MAX_KEY_COUNT 50)"
ask ENABLE_JWT          "Enable the JWT / JWS decoder tab (1/0)" "$(curd "$CFG_FILE" ENABLE_JWT 1)"
ask SSH_AUDIT_ENABLE    "Enable the SSH cipher test tab (audit a server's SSH algorithms) (1/0)" "$(cur "$CFG_FILE" SSH_AUDIT_ENABLE)"
ask ENABLE_AIA_FETCH    "Offer AIA caIssuers fetch of missing issuers (1/0)" "$(cur "$CFG_FILE" ENABLE_AIA_FETCH)"
ask RATE_CIPHERS        "Rate cipher suites against the Mozilla TLS profiles (1/0)" "$(cur "$CFG_FILE" RATE_CIPHERS)"
ask ENABLE_PROXY        "Use a forward proxy for outbound checks (1/0)" "$(cur "$CFG_FILE" ENABLE_PROXY)"
ask PROXY               "  proxy URL"                               "$(cur "$CFG_FILE" PROXY)"
ask LOCAL_NETWORK       "Internal domains/subnets (reached without the proxy, comma-sep; empty = not limited)" "$(cur "$CFG_FILE" LOCAL_NETWORK)"
ask PRIVATE_NETWORK     "Limit access to internal ranges in public address space (CIDRs, comma-sep; empty = no limit)" "$(cur "$CFG_FILE" PRIVATE_NETWORK)"
ask CONTACT_EMAIL       "Contact e-mail (shown in the UI footer)"   "$(cur "$CFG_FILE" CONTACT_EMAIL)"

put "$CFG_FILE" ENABLE_ONLINE_CHECK "$ENABLE_ONLINE_CHECK" " = "
put "$CFG_FILE" ENABLE_SSH_KEY      "$ENABLE_SSH_KEY"      " = "
# ENABLE_OPENPGP defaults to 1 in the app; a config from before 1.4.9 has no such
# line, so the prompt offers 1 then. Never write an empty value: it would read
# back as 0 and hide the tile.
if [ -n "$ENABLE_OPENPGP" ]; then
    put "$CFG_FILE" ENABLE_OPENPGP "$ENABLE_OPENPGP" " = "
fi
# PGP_MAX_KEY_COUNT: a whole number from 1 to 250 (default 50 in the app). The
# app brings any other number into that range; here a value that is not such a
# number is refused, so the file never holds one.
case "$PGP_MAX_KEY_COUNT" in
    '') ;;
    *[!0-9]*) echo "   PGP_MAX_KEY_COUNT: '$PGP_MAX_KEY_COUNT' is not a number from 1 to 250 - left unchanged" >&2 ;;
    *)  if [ "$PGP_MAX_KEY_COUNT" -ge 1 ] && [ "$PGP_MAX_KEY_COUNT" -le 250 ]; then
            put "$CFG_FILE" PGP_MAX_KEY_COUNT "$PGP_MAX_KEY_COUNT" " = "
        else
            echo "   PGP_MAX_KEY_COUNT: '$PGP_MAX_KEY_COUNT' is not a number from 1 to 250 - left unchanged" >&2
        fi ;;
esac
# ENABLE_JWT: the same - default 1 in the app, written only when given.
if [ -n "$ENABLE_JWT" ]; then
    put "$CFG_FILE" ENABLE_JWT "$ENABLE_JWT" " = "
fi
put "$CFG_FILE" SSH_AUDIT_ENABLE    "$SSH_AUDIT_ENABLE"    " = "
put "$CFG_FILE" ENABLE_AIA_FETCH    "$ENABLE_AIA_FETCH"    " = "
# RATE_CIPHERS defaults to 1 in the app; only write it when a value was given, so
# leaving the prompt empty keeps that default (an explicit empty value would read
# back as 0 / rating off).
if [ -n "$RATE_CIPHERS" ]; then
    put "$CFG_FILE" RATE_CIPHERS "$RATE_CIPHERS" " = "
fi
put "$CFG_FILE" ENABLE_PROXY        "$ENABLE_PROXY"        " = "
put "$CFG_FILE" PROXY               "$PROXY"               " = "
put "$CFG_FILE" LOCAL_NETWORK       "$LOCAL_NETWORK"       " = "
put "$CFG_FILE" PRIVATE_NETWORK     "$PRIVATE_NETWORK"     " = "
put "$CFG_FILE" CONTACT_EMAIL       "$CONTACT_EMAIL"       " = "

echo
echo "-- e-mail: 'Email this request' for generated CSRs (decode_cer.cfg) --"
ask ALLOW_CSR_MAIL "Enable the CSR e-mail composer (1/0)" "$(cur "$CFG_FILE" ALLOW_CSR_MAIL)"
put "$CFG_FILE" ALLOW_CSR_MAIL "$ALLOW_CSR_MAIL" " = "
if [ "$ALLOW_CSR_MAIL" = "1" ]; then
    _dom="$(echo "${SERVER_NAME:-example.com}" | sed 's/^[^.]*\.//')"
    ask SMTP_ENVELOPE_FROM "  envelope sender (MAIL FROM)"        "$(cur "$CFG_FILE" SMTP_ENVELOPE_FROM)"
    [ -z "$SMTP_ENVELOPE_FROM" ] && SMTP_ENVELOPE_FROM="noreply@$_dom"
    ask SMTP_SERVER        "  SMTP server (host or host:port)"    "$(cur "$CFG_FILE" SMTP_SERVER)"
    [ -z "$SMTP_SERVER" ] && SMTP_SERVER="mail.$_dom"
    ask SMTP_PORT          "  SMTP port (empty = 25/465 by TLS)"  "$(cur "$CFG_FILE" SMTP_PORT)"
    ask SMTP_TLS           "  TLS (off|starttls|ssl)"             "$(cur "$CFG_FILE" SMTP_TLS)"
    [ -z "$SMTP_TLS" ] && SMTP_TLS="off"
    ask SMTP_USER          "  AUTH user (empty = no AUTH)"        "$(cur "$CFG_FILE" SMTP_USER)"
    ask SMTP_PASSWORD      "  AUTH password (only with a user)"   "$(cur "$CFG_FILE" SMTP_PASSWORD)"
    ask SMTP_REPLY_TO      "  Reply-To (from|envelope)"           "$(cur "$CFG_FILE" SMTP_REPLY_TO)"
    [ -z "$SMTP_REPLY_TO" ] && SMTP_REPLY_TO="from"

    put "$CFG_FILE" SMTP_ENVELOPE_FROM "$SMTP_ENVELOPE_FROM" " = "
    put "$CFG_FILE" SMTP_SERVER        "$SMTP_SERVER"        " = "
    put "$CFG_FILE" SMTP_PORT          "$SMTP_PORT"          " = "
    put "$CFG_FILE" SMTP_TLS           "$SMTP_TLS"           " = "
    put "$CFG_FILE" SMTP_USER          "$SMTP_USER"          " = "
    put "$CFG_FILE" SMTP_PASSWORD      "$SMTP_PASSWORD"      " = "
    put "$CFG_FILE" SMTP_REPLY_TO      "$SMTP_REPLY_TO"      " = "
    # SPOOL_DIR / EMAIL_LOG left at default: /www/certcache/spool/email.log (persisted).
    # The SMTP password is written inline to decode_cer.cfg (admin-owned,
    # mounted read-only, like PROXY_PASSWD). To keep it out of that file use
    # SMTP_PASSWORD_FILE and add a read-only bind mount for the secret.
    if [ "${SMTP_TLS}" != "off" ]; then
        echo "   note: TLS needs IO::Socket::SSL + Net::SSLeay in the image"
        echo "         (included in the shipped Containerfile)."
    fi
fi

# Retire any now-image-fixed keys the admin cfg still carries from an older
# template (they would otherwise override the image's values).
retire_image_fixed_keys

echo
echo ">> wrote $ENV_FILE and $CFG_FILE"
echo ">> remember the TLS cert in $CONF_DIR/tls/ , then (re)start:"
echo "   systemctl [--user] restart decode_cer"
