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

# Nginx is a separate service. Share only its password hash through a dedicated
# volume; the raw key never enters argv or the shared file.
umask 077
proxy_password_hash="$(printf '%s' "$PROXY_API_KEY" | openssl passwd -apr1 -stdin)"
PROXY_AUTH_DIR=/run/proxy-auth
if [[ -L "$PROXY_AUTH_DIR" ]]; then
    echo "Proxy auth directory must not be a symbolic link" >&2
    exit 1
fi
mkdir -p "$PROXY_AUTH_DIR"
chown root:www-data "$PROXY_AUTH_DIR"
chmod 0750 "$PROXY_AUTH_DIR"
auth_tmp_file="$(mktemp "$PROXY_AUTH_DIR/.htpasswd.XXXXXX")"
trap 'rm -f -- "$auth_tmp_file"' EXIT
printf 'proxy:%s\n' "$proxy_password_hash" > "$auth_tmp_file"
chown root:www-data "$auth_tmp_file"
chmod 0640 "$auth_tmp_file"
mv -f -- "$auth_tmp_file" "$PROXY_AUTH_DIR/.htpasswd"
trap - EXIT

PROXY_STATE_DIR=/var/lib/gns3-ssh-proxy
if [[ -L "$PROXY_STATE_DIR" ]]; then
    echo "Proxy state directory must not be a symbolic link" >&2
    exit 1
fi
mkdir -p "$PROXY_STATE_DIR"
chown gns3proxy:gns3proxy-tftp "$PROXY_STATE_DIR"
chmod 0700 "$PROXY_STATE_DIR"

# HTTP FastAPI is the only writer. It uses the dedicated gns3proxy-tftp group;
# the UDP daemon receives a named read/execute ACL for UID tftp, with no write.
TFTP_ROOT_DIR=/opt/gns3-ssh-proxy/tftp
if [[ -L "$TFTP_ROOT_DIR" ]]; then
    echo "TFTP root must not be a symbolic link" >&2
    exit 1
fi
mkdir -p "$TFTP_ROOT_DIR"
chown root:gns3proxy-tftp "$TFTP_ROOT_DIR"
chmod 2770 "$TFTP_ROOT_DIR"
shopt -s nullglob
for stale_tftp_upload in "$TFTP_ROOT_DIR"/.upload-*; do
    stale_tftp_name="${stale_tftp_upload##*/}"
    if [[ -f "$stale_tftp_upload" && ! -L "$stale_tftp_upload" && "$stale_tftp_name" =~ ^\.upload-[a-f0-9]{32}$ ]]; then
        rm -f -- "$stale_tftp_upload"
    fi
done
shopt -u nullglob
find "$TFTP_ROOT_DIR" -xdev -type d -exec chown root:gns3proxy-tftp {} + -exec chmod 2770 {} +
find "$TFTP_ROOT_DIR" -xdev -type f -exec chown root:gns3proxy-tftp {} + -exec chmod 0640 {} +

# Rebuild a minimal ACL policy so stale host ACLs cannot grant the TFTP UID
# write access. Fail startup if the mounted filesystem cannot enforce ACLs.
find "$TFTP_ROOT_DIR" -xdev -type d -exec setfacl -b -k {} +
find "$TFTP_ROOT_DIR" -xdev -type f -exec setfacl -b {} +
find "$TFTP_ROOT_DIR" -xdev -type d -exec setfacl -m u:tftp:rx {} +
find "$TFTP_ROOT_DIR" -xdev -type f -exec setfacl -m u:tftp:r-- {} +
find "$TFTP_ROOT_DIR" -xdev -type d -exec setfacl -d -m u:tftp:rx {} +
if ! getfacl -cp "$TFTP_ROOT_DIR" | grep -Fxq 'user:tftp:r-x'; then
    echo "TFTP root ACL does not grant the reader UID read/execute access" >&2
    exit 1
fi
if ! getfacl -cp "$TFTP_ROOT_DIR" | grep -Fxq 'mask::rwx'; then
    echo "TFTP root ACL mask is not writable by the HTTP writer" >&2
    exit 1
fi
if ! getfacl -cp "$TFTP_ROOT_DIR" | grep -Fxq 'default:user:tftp:r-x'; then
    echo "TFTP root default ACL does not preserve read-only access for the UDP reader" >&2
    exit 1
fi

export TFTP_MAX_FILE_BYTES="${TFTP_MAX_FILE_BYTES:-16777216}"
export TFTP_MAX_TOTAL_BYTES="${TFTP_MAX_TOTAL_BYTES:-268435456}"
export TFTP_MAX_FILES="${TFTP_MAX_FILES:-512}"
case "${TFTP_UDP_ENABLED:-false}" in
    false) ;;
    true) echo "Run UDP TFTP with the Compose tftp-udp profile; it is not part of the API service" >&2; exit 1 ;;
    *) echo "TFTP_UDP_ENABLED must be false; use the tftp-udp Compose profile for UDP" >&2; exit 1 ;;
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

# The main Compose API binds only behind the separate Nginx service. A
# GNS3-managed proxy node has no Compose sidecar, so it exposes the same
# authenticated FastAPI app directly on its mapped console port.
case "${PROXY_RUN_MODE:-lab}" in
    main)
        API_BIND_HOST=127.0.0.1
        API_BIND_PORT=8080
        ;;
    lab)
        API_BIND_HOST=0.0.0.0
        API_BIND_PORT=8022
        ;;
    *)
        echo "PROXY_RUN_MODE must be main or lab" >&2
        exit 1
        ;;
esac

# The API process has no capabilities and runs as a dedicated non-root writer.
exec /usr/bin/setpriv \
    --reuid=gns3proxy \
    --regid=gns3proxy-tftp \
    --clear-groups \
    --bounding-set=-all \
    --inh-caps=-all \
    --ambient-caps=-all \
    /usr/local/bin/uvicorn server.main:app --host "$API_BIND_HOST" --port "$API_BIND_PORT" --ws websockets --ws-max-size 1048576 --ws-max-queue 4
