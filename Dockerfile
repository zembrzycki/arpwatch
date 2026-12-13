FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y \
    python3 \
    python3-pip \
    python3-venv \
    nginx \
    supervisor \
    --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

# Python dependencies in venv
RUN python3 -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt

# App files
WORKDIR /app
COPY scanner.py    /app/scanner.py
COPY entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh

# nginx config - serve /data as document root
COPY nginx.conf /etc/nginx/sites-available/default

# Supervisor manages both nginx and the poller loop
COPY supervisord.conf /etc/supervisor/conf.d/arpwatch.conf

# Data directory - holds HTML, JSON flat file, vendor list
RUN mkdir -p /data && chmod 755 /data

EXPOSE 8882

CMD ["/usr/bin/supervisord", "-n", "-c", "/etc/supervisor/supervisord.conf"]
