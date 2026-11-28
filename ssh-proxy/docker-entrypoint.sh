#!/bin/bash
set -e

if [[ -z "${PROXY_API_KEY:-}" ]] || (( ${#PROXY_API_KEY} < 32 )); then
    echo "PROXY_API_KEY must be set to at least 32 characters without line breaks" >&2
    exit 1
fi

case "$PROXY_API_KEY" in
    *$'\n'*|*$'\r'*)
        echo "PROXY_API_KEY must be set to at least 32 characters without line breaks" >&2
        exit 1
        ;;
esac

# Nginx protects paths that bypass FastAPI, including the dynamic device proxy
# and static UI. Keep the raw key out of argv and write only its APR1 hash.
umask 077
proxy_password_hash="$(printf '%s' "$PROXY_API_KEY" | openssl passwd -apr1 -stdin)"
printf 'proxy:%s\n' "$proxy_password_hash" > /etc/nginx/.htpasswd
chown root:www-data /etc/nginx/.htpasswd
chmod 640 /etc/nginx/.htpasswd

# TFTP is an isolated, non-world-writable host directory. The daemon UID may
# read files through the tftp group, but it cannot create or modify them.
TFTP_ROOT_DIR=/opt/gns3-ssh-proxy/tftp
if [[ -L "$TFTP_ROOT_DIR" ]]; then
    echo "TFTP root must not be a symbolic link" >&2
    exit 1
fi
mkdir -p "$TFTP_ROOT_DIR"
chown root:tftp "$TFTP_ROOT_DIR"
chmod 2750 "$TFTP_ROOT_DIR"
shopt -s nullglob
for stale_tftp_upload in "$TFTP_ROOT_DIR"/.upload-*; do
    stale_tftp_name="${stale_tftp_upload##*/}"
    if [[ -f "$stale_tftp_upload" && ! -L "$stale_tftp_upload" && "$stale_tftp_name" =~ ^\.upload-[a-f0-9]{32}$ ]]; then
        rm -f -- "$stale_tftp_upload"
    fi
done
shopt -u nullglob
find "$TFTP_ROOT_DIR" -xdev -type d -exec chown root:tftp {} + -exec chmod 2750 {} +
find "$TFTP_ROOT_DIR" -xdev -type f -exec chown root:tftp {} + -exec chmod 0640 {} +

export TFTP_UDP_ENABLED="${TFTP_UDP_ENABLED:-false}"
export TFTP_MAX_FILE_BYTES="${TFTP_MAX_FILE_BYTES:-16777216}"
export TFTP_MAX_TOTAL_BYTES="${TFTP_MAX_TOTAL_BYTES:-268435456}"
export TFTP_MAX_FILES="${TFTP_MAX_FILES:-512}"
case "$TFTP_UDP_ENABLED" in
    true|false) ;;
    *) echo "TFTP_UDP_ENABLED must be true or false" >&2; exit 1 ;;
esac

validate_tftp_limit() {
    local name="$1" value="$2" maximum="$3" numeric
    if [[ ! "$value" =~ ^[0-9]{1,11}$ ]]; then
        echo "$name must be a positive integer" >&2
        exit 1
    fi
    numeric=$((10#$value))
    if (( numeric < 1 || numeric > maximum )); then
        echo "$name is outside its supported range" >&2
        exit 1
    fi
}
validate_tftp_limit TFTP_MAX_FILE_BYTES "$TFTP_MAX_FILE_BYTES" 16777216
validate_tftp_limit TFTP_MAX_TOTAL_BYTES "$TFTP_MAX_TOTAL_BYTES" 17179869184
validate_tftp_limit TFTP_MAX_FILES "$TFTP_MAX_FILES" 4096
if (( 10#$TFTP_MAX_TOTAL_BYTES < 10#$TFTP_MAX_FILE_BYTES )); then
    echo "TFTP_MAX_TOTAL_BYTES cannot be smaller than TFTP_MAX_FILE_BYTES" >&2
    exit 1
fi

# Start supervisord
exec /usr/bin/supervisord -c /etc/supervisor/conf.d/supervisord.conf
