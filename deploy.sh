#!/usr/bin/env bash
set -e

echo "=== [1/4] Checking Docker & Docker Compose ==="
if ! command -v docker &> /dev/null; then
    echo "Error: Docker is not installed"
    exit 1
fi

echo "=== [2/4] Checking docker-compose.yml ==="
docker compose config --quiet

echo "=== [3/4] Use old container (if possible) & Build ==="
docker compose down --remove-orphans
docker compose up -d --build

echo "=== [4/4] System status WAF ModSecurity ==="
sleep 4
docker compose ps
echo "Done! Access WAF Proxy: http://localhost:80 | Dashboard: http://localhost:8080"

# Auto configure logrotate 90 days
LOG_DIR=$(docker volume inspect waf-modsec_modsec_logs --format '{{ .Mountpoint }}')
if [ -n "$LOG_DIR" ]; then
    sudo tee /etc/logrotate.d/waf-modsecurity > /dev/null << EOF
${LOG_DIR}/modsec_audit.log {
    su root root
    daily
    rotate 90
    maxsize 100M
    missingok
    notifempty
    compress
    delaycompress
    create 0644 root root
    postrotate
        docker kill -s USR1 waf-nginx-modsec >/dev/null 2>&1 || true
    endscript
}
EOF
fi
