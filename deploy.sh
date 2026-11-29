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
