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

# Create TFTP directory if it doesn't exist (handles mounted volumes)
mkdir -p /opt/gns3-ssh-proxy/tftp
chmod 777 /opt/gns3-ssh-proxy/tftp

# Start supervisord
exec /usr/bin/supervisord -c /etc/supervisor/conf.d/supervisord.conf
