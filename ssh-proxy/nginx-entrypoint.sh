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

exec /usr/sbin/nginx -g 'daemon off;'
