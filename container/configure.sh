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
            !d && $0 ~ "^[[:space:]]*#?" k "[[:space:]]*=" { print k sep v; d=1; next }
            { print }' "$f" > "$tmp" && mv "$tmp" "$f"
    else
        printf '%s%s%s\n' "$k" "$sep" "$v" >> "$f"
    fi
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
printf 'E-mail a summary after scheduled refresh? [%s]: ' "$_yn"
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
    # --email= (equals, no space) so it survives the shell env file
    PRIME_ARGS="--email=from=$MFROM,to=$MTO,smtp=$MSMTP"
else
    PRIME_ARGS=""
fi

put "$ENV_FILE" SERVER_NAME    "$SERVER_NAME"    "="
put "$ENV_FILE" HOST_PORT      "$HOST_PORT"      "="
put "$ENV_FILE" TZ             "$TZ"             "="
put "$ENV_FILE" PRIME_SCHEDULE "$PRIME_SCHEDULE" "="
put "$ENV_FILE" PRIME_ARGS "$PRIME_ARGS" "="   # always write (empty clears it)

echo
echo "-- application (decode_cer.cfg) --"
ask ENABLE_ONLINE_CHECK "Enable the online TLS inspector tab (1/0)" "$(cur "$CFG_FILE" ENABLE_ONLINE_CHECK)"
ask ENABLE_SSH_KEY      "Enable the SSH Key-tools tab (generate/convert SSH keys) (1/0)" "$(cur "$CFG_FILE" ENABLE_SSH_KEY)"
ask ENABLE_AIA_FETCH    "Offer AIA caIssuers fetch of missing issuers (1/0)" "$(cur "$CFG_FILE" ENABLE_AIA_FETCH)"
ask RATE_CIPHERS        "Rate cipher suites against the Mozilla TLS profiles (1/0)" "$(cur "$CFG_FILE" RATE_CIPHERS)"
ask ENABLE_PROXY        "Use a forward proxy for outbound checks (1/0)" "$(cur "$CFG_FILE" ENABLE_PROXY)"
ask PROXY               "  proxy URL"                               "$(cur "$CFG_FILE" PROXY)"
ask LOCAL_NETWORK       "Internal domains/subnets (proxy exclude, comma-sep)" "$(cur "$CFG_FILE" LOCAL_NETWORK)"
ask CONTACT_EMAIL       "Contact e-mail (shown in the UI footer)"   "$(cur "$CFG_FILE" CONTACT_EMAIL)"

put "$CFG_FILE" ENABLE_ONLINE_CHECK "$ENABLE_ONLINE_CHECK" " = "
put "$CFG_FILE" ENABLE_SSH_KEY      "$ENABLE_SSH_KEY"      " = "
put "$CFG_FILE" ENABLE_PROXY        "$ENABLE_PROXY"        " = "
put "$CFG_FILE" PROXY               "$PROXY"               " = "
put "$CFG_FILE" LOCAL_NETWORK       "$LOCAL_NETWORK"       " = "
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

echo
echo ">> wrote $ENV_FILE and $CFG_FILE"
echo ">> remember the TLS cert in $CONF_DIR/tls/ , then (re)start:"
echo "   systemctl [--user] restart decode_cer"
