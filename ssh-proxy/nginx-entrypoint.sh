#!/bin/sh
set -eu

# The Nginx container runs as www-data with a read-only root filesystem. Its
# temporary directories therefore live beneath the writable /tmp tmpfs.
mkdir -p \
    /tmp/nginx/client_body \
    /tmp/nginx/proxy \
    /tmp/nginx/fastcgi \
    /tmp/nginx/uwsgi \
    /tmp/nginx/scgi

# Host-network mode shares the host's interfaces. Bind the public listener only
# to an explicitly configured IPv4 address instead of exposing it on every NIC.
python3 - <<'PY'
import ipaddress
import os
from pathlib import Path

raw_address = os.getenv("SSH_PROXY_BIND_ADDRESS", "").strip()
try:
    bind_address = ipaddress.IPv4Address(raw_address)
except ipaddress.AddressValueError:
    raise SystemExit("SSH_PROXY_BIND_ADDRESS must be a specific unicast IPv4 address") from None
if bind_address.is_unspecified or bind_address.is_multicast or bind_address.is_reserved:
    raise SystemExit("SSH_PROXY_BIND_ADDRESS must be a specific unicast IPv4 address")

template_path = Path("/etc/nginx/proxy.conf.template")
target_path = Path("/tmp/nginx-proxy.conf")
template = template_path.read_text(encoding="utf-8")
marker = "__PROXY_BIND_ENDPOINT__"
if template.count(marker) != 1:
    raise SystemExit("Nginx proxy listener template is invalid")
target_path.write_text(
    template.replace(marker, f"{bind_address.compressed}:8022"),
    encoding="utf-8",
)
PY

/usr/sbin/nginx -t

exec /usr/sbin/nginx -g 'daemon off;'
