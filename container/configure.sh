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

PRIME_ARGS="$(cur "$ENV_FILE" PRIME_ARGS)"
printf 'E-mail a summary after scheduled refresh? [y/N]: '
if IFS= read -r _em && echo "$_em" | grep -qiE '^y'; then
    ask MFROM "  mail from"    "certcache@$(echo "${SERVER_NAME:-example.com}" | sed 's/^[^.]*\.//')"
    ask MTO   "  mail to"      "$(cur "$CFG_FILE" CONTACT_EMAIL)"
    ask MSMTP "  smtp server"  "mail.$(echo "${SERVER_NAME:-example.com}" | sed 's/^[^.]*\.//')"
    # --email= (equals, no space) so it survives the shell env file
    PRIME_ARGS="--email=from=$MFROM,to=$MTO,smtp=$MSMTP"
fi

put "$ENV_FILE" SERVER_NAME    "$SERVER_NAME"    "="
put "$ENV_FILE" HOST_PORT      "$HOST_PORT"      "="
put "$ENV_FILE" TZ             "$TZ"             "="
put "$ENV_FILE" PRIME_SCHEDULE "$PRIME_SCHEDULE" "="
[ -n "$PRIME_ARGS" ] && put "$ENV_FILE" PRIME_ARGS "$PRIME_ARGS" "="

echo
echo "-- application (decode_cer.cfg) --"
ask ENABLE_ONLINE_CHECK "Enable the online TLS inspector tab (1/0)" "$(cur "$CFG_FILE" ENABLE_ONLINE_CHECK)"
ask ENABLE_PROXY        "Use a forward proxy for outbound checks (1/0)" "$(cur "$CFG_FILE" ENABLE_PROXY)"
ask PROXY               "  proxy URL"                               "$(cur "$CFG_FILE" PROXY)"
ask LOCAL_NETWORK       "Internal domains/subnets (proxy exclude, comma-sep)" "$(cur "$CFG_FILE" LOCAL_NETWORK)"
ask CONTACT_EMAIL       "Contact e-mail (shown in the UI footer)"   "$(cur "$CFG_FILE" CONTACT_EMAIL)"

put "$CFG_FILE" ENABLE_ONLINE_CHECK "$ENABLE_ONLINE_CHECK" " = "
put "$CFG_FILE" ENABLE_PROXY        "$ENABLE_PROXY"        " = "
put "$CFG_FILE" PROXY               "$PROXY"               " = "
put "$CFG_FILE" LOCAL_NETWORK       "$LOCAL_NETWORK"       " = "
put "$CFG_FILE" CONTACT_EMAIL       "$CONTACT_EMAIL"       " = "

echo
echo ">> wrote $ENV_FILE and $CFG_FILE"
echo ">> remember the TLS cert in $CONF_DIR/tls/ , then (re)start:"
echo "   systemctl [--user] restart decode_cer"
