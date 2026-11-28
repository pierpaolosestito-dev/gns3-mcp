FROM python:3.13-slim

# Build argument to control ansible installation
ARG INSTALL_ANSIBLE=false

WORKDIR /app

# Install system packages and create directories in one layer
RUN apt-get update && apt-get install -y --no-install-recommends \
    iputils-ping \
    traceroute \
    iproute2 \
    net-tools \
    dnsutils \
    curl \
    openssh-client \
    tftpd-hpa \
    acl \
    adduser \
    nginx \
    openssl \
    util-linux \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /opt/gns3-ssh-proxy && chmod 755 /opt/gns3-ssh-proxy \
    && (getent group tftp >/dev/null || addgroup --system tftp) \
    && (getent passwd tftp >/dev/null || adduser --system --ingroup tftp --no-create-home --home /nonexistent --shell /usr/sbin/nologin --disabled-password --disabled-login tftp) \
    && usermod --gid tftp --home /nonexistent --shell /usr/sbin/nologin tftp \
    && (getent group gns3proxy-tftp >/dev/null || addgroup --system gns3proxy-tftp) \
    && (getent passwd gns3proxy >/dev/null || adduser --system --ingroup gns3proxy-tftp --no-create-home --home /nonexistent --shell /usr/sbin/nologin --disabled-password --disabled-login gns3proxy) \
    && mkdir -p /opt/gns3-ssh-proxy/tftp \
    && chown root:gns3proxy-tftp /opt/gns3-ssh-proxy/tftp \
    && chmod 2770 /opt/gns3-ssh-proxy/tftp \
    && mkdir -p /var/lib/gns3-ssh-proxy \
    && chown gns3proxy:gns3proxy-tftp /var/lib/gns3-ssh-proxy \
    && chmod 0700 /var/lib/gns3-ssh-proxy \
    && openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
       -keyout /etc/nginx/proxy.key -out /etc/nginx/proxy.crt \
       -subj "/CN=gns3-ssh-proxy"

# Copy and install base Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code (most frequently changing layer)
COPY server/ ./server/

# Copy static files for web UI (v0.4.0)
COPY static/ ./static/

# Copy Nginx configuration. The Compose main deployment starts Nginx in its
# own service; GNS3-managed proxy nodes use the authenticated FastAPI listener.
COPY config/nginx.conf /etc/nginx/proxy.conf.template
COPY config/nginx-main.conf /etc/nginx/nginx.conf

# Copy entrypoint script
COPY docker-entrypoint.sh /usr/local/bin/
COPY nginx-entrypoint.sh /usr/local/bin/
COPY tftp-udp-entrypoint.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/docker-entrypoint.sh /usr/local/bin/nginx-entrypoint.sh /usr/local/bin/tftp-udp-entrypoint.sh

# Expose ports used by the separate API, Nginx and optional UDP TFTP services.
EXPOSE 8080 8022 69/udp

# Environment variables (can be overridden)
ENV PROXY_RUN_MODE=lab
ENV LOG_LEVEL=INFO
ENV MAX_BUFFER_SIZE=10485760
ENV TRIM_BUFFER_SIZE=5242880
ENV MAX_SESSION_JOB_OUTPUT_BYTES=16777216
ENV MAX_HISTORY_JOBS=1000
ENV MAX_SSH_SESSIONS=4
ENV MAX_ACTIVE_SSH_JOBS=4
ENV SSH_SESSION_SWEEP_INTERVAL_SECONDS=60
ENV SSH_SHUTDOWN_DRAIN_TIMEOUT_SECONDS=30
ENV TFTP_MAX_FILE_BYTES=16777216
ENV TFTP_MAX_TOTAL_BYTES=268435456
ENV TFTP_MAX_FILES=512
ENV HTTP_EGRESS_MAX_PROXY_REQUEST_BYTES=1048576
ENV HTTP_EGRESS_MAX_PROXY_RESPONSE_BYTES=16777216
ENV HTTP_EGRESS_MAX_WEBSOCKET_MESSAGE_BYTES=262144
ENV HTTP_EGRESS_MAX_WEBSOCKET_SECONDS=3600
ENV HTTP_PROXY_MAX_ACTIVE_REQUESTS=4
ENV HTTP_PROXY_MAX_ACTIVE_WEBSOCKETS=16
ENV WIDGET_MANAGER_ENABLED=false
ENV PYTHONDONTWRITEBYTECODE=1
ENV PROXY_PING_ENABLED=false

# Run the non-root API entrypoint; Compose selects main mode explicitly.
CMD ["/usr/local/bin/docker-entrypoint.sh"]
