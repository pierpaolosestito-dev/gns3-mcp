#!/bin/sh
set -eu

bind_address="$(python3 - <<'PY'
import ipaddress
import os

raw_address = os.getenv("TFTP_UDP_BIND_ADDRESS", "127.0.0.1").strip()
try:
    address = ipaddress.IPv4Address(raw_address)
except ipaddress.AddressValueError:
    raise SystemExit("TFTP_UDP_BIND_ADDRESS must be a specific unicast IPv4 address") from None
if address.is_unspecified or address.is_multicast or address.is_reserved:
    raise SystemExit("TFTP_UDP_BIND_ADDRESS must be a specific unicast IPv4 address")
print(address.compressed)
PY
)"

exec /usr/sbin/in.tftpd \
    --foreground \
    --listen \
    --user tftp \
    --address "${bind_address}:69" \
    --secure /opt/gns3-ssh-proxy/tftp \
    --permissive \
    --read-only
