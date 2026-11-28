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
    adduser \
    nginx \
    openssl \
    supervisor \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /opt/gns3-ssh-proxy && chmod 755 /opt/gns3-ssh-proxy \
    && (getent group tftp >/dev/null || addgroup --system tftp) \
    && (getent passwd tftp >/dev/null || adduser --system --ingroup tftp --no-create-home --home /nonexistent --shell /usr/sbin/nologin --disabled-password --disabled-login tftp) \
    && usermod --gid tftp --home /nonexistent --shell /usr/sbin/nologin tftp \
    && mkdir -p /opt/gns3-ssh-proxy/tftp \
    && chown root:tftp /opt/gns3-ssh-proxy/tftp \
    && chmod 2750 /opt/gns3-ssh-proxy/tftp \
    && openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
       -keyout /etc/nginx/proxy.key -out /etc/nginx/proxy.crt \
       -subj "/CN=gns3-ssh-proxy" \
    && mkdir -p /var/log/supervisor

# Copy and install base Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code (most frequently changing layer)
COPY server/ ./server/

# Copy static files for web UI (v0.4.0)
COPY static/ ./static/

# Copy nginx and supervisor configurations
COPY config/nginx.conf /etc/nginx/sites-available/default
COPY config/supervisord.conf /etc/supervisor/conf.d/supervisord.conf

# Copy entrypoint script
COPY docker-entrypoint.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

# Expose ports
# Port 8022: Unified nginx port (FastAPI + device reverse proxy)
# Port 69/udp: optional, read-only TFTP server
EXPOSE 8022 69/udp

# Environment variables (can be overridden)
ENV API_PORT=8022
ENV LOG_LEVEL=INFO
ENV MAX_BUFFER_SIZE=10485760
ENV TRIM_BUFFER_SIZE=5242880
ENV MAX_SESSION_JOB_OUTPUT_BYTES=16777216
ENV MAX_HISTORY_JOBS=1000
ENV MAX_SSH_SESSIONS=4
ENV MAX_ACTIVE_SSH_JOBS=4
ENV SSH_SESSION_SWEEP_INTERVAL_SECONDS=60
ENV SSH_SHUTDOWN_DRAIN_TIMEOUT_SECONDS=30
ENV TFTP_UDP_ENABLED=false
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

# Run entrypoint script which ensures TFTP directory exists and starts supervisor
CMD ["/usr/local/bin/docker-entrypoint.sh"]
