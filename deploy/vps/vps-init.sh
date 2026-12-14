#!/usr/bin/env bash
# Sub2API Non-Destructive Low-RAM Ubuntu 24.04 Initializer (No Docker)
# Safety guarantees:
#   - NEVER touches existing services (sui, magpie, cloudflared, sshd, fail2ban) or port 443.
#   - Installs PostgreSQL and Redis only if missing, applying strict low-memory limits.
#   - Binds Sub2API exclusively to 127.0.0.1:18080 for Cloudflare Tunnel exposure.
#
# Usage:
#   sudo FRONTEND_URL="https://api.yourdomain.com" bash vps-init.sh
#   (Optional: GITHUB_TOKEN=ghp_xxx if repo RanX12/sub2api is private)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
GITHUB_REPO="${GITHUB_REPO:-RanX12/sub2api}"
RELEASE_TAG="${RELEASE_TAG:-vps-latest}"
GITHUB_TOKEN="${GITHUB_TOKEN:-}"
FRONTEND_URL="${FRONTEND_URL:-}"

INSTALL_DIR="/opt/sub2api"
CONFIG_DIR="/etc/sub2api"
LOG_DIR="/var/log/sub2api"
SERVICE_USER="sub2api"
DB_NAME="sub2api"
DB_USER="sub2api"

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERROR] Please run as root (sudo)." >&2
  exit 1
fi

echo "============================================================"
echo " Sub2API Low-RAM VPS Setup (No Docker, Safe Coexistence)"
echo "============================================================"

# 1. Check required base tools
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq curl ca-certificates openssl python3

# 2. Install & low-RAM tune PostgreSQL (without touching other services)
if ! command -v psql >/dev/null 2>&1; then
  echo "[INFO] Installing PostgreSQL..."
  apt-get install -y -qq postgresql postgresql-contrib
fi

PG_CONF_DIR="$(find /etc/postgresql -maxdepth 3 -type d -name conf.d | head -n 1 || true)"
if [[ -n "${PG_CONF_DIR}" ]]; then
  cat > "${PG_CONF_DIR}/99-sub2api-lowram.conf" <<'EOF'
# Low-RAM tuning for 1 GiB VPS (safe for ~5-6 OpenAI accounts + small team)
listen_addresses = '127.0.0.1'
max_connections = 30
shared_buffers = 32MB
effective_cache_size = 64MB
work_mem = 2MB
maintenance_work_mem = 16MB
wal_buffers = 2MB
max_wal_size = 128MB
min_wal_size = 32MB
checkpoint_completion_target = 0.9
EOF
  systemctl enable --now postgresql
  systemctl reload postgresql || systemctl restart postgresql
fi

# 3. Install & low-RAM tune Redis
if ! command -v redis-server >/dev/null 2>&1; then
  echo "[INFO] Installing Redis..."
  apt-get install -y -qq redis-server
fi

if [[ -f /etc/redis/redis.conf ]]; then
  mkdir -p /etc/redis/redis.conf.d
  if ! grep -q '^include /etc/redis/redis.conf.d/\*\.conf' /etc/redis/redis.conf; then
    echo 'include /etc/redis/redis.conf.d/*.conf' >> /etc/redis/redis.conf
  fi
  cat > /etc/redis/redis.conf.d/99-sub2api-lowram.conf <<'EOF'
# Low-RAM tuning for 1 GiB VPS
bind 127.0.0.1 ::1
maxmemory 48mb
maxmemory-policy allkeys-lru
save 900 1
save 300 10
stop-writes-on-bgsave-error no
EOF
  systemctl enable --now redis-server
  systemctl restart redis-server
fi

# 4. Create system user & directories
if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "${SERVICE_USER}"
fi

mkdir -p "${INSTALL_DIR}" "${INSTALL_DIR}/data" "${CONFIG_DIR}" "${LOG_DIR}"
chown root:root "${INSTALL_DIR}"
chmod 755 "${INSTALL_DIR}"
chown root:"${SERVICE_USER}" "${CONFIG_DIR}"
chmod 750 "${CONFIG_DIR}"
chown -R "${SERVICE_USER}:${SERVICE_USER}" "${INSTALL_DIR}/data" "${LOG_DIR}"
chmod 750 "${INSTALL_DIR}/data" "${LOG_DIR}"

# 5. Create PostgreSQL user & database + generate secrets (only if config.yaml doesn't exist yet)
if [[ ! -f "${CONFIG_DIR}/config.yaml" ]]; then
  DB_PASS="$(openssl rand -hex 24)"
  JWT_SECRET="$(openssl rand -hex 32)"
  TOTP_KEY="$(openssl rand -hex 32)"

  echo "[INFO] Provisioning PostgreSQL role & database '${DB_NAME}'..."
  su - postgres -c "psql -v ON_ERROR_STOP=1" <<EOF
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = '${DB_USER}') THEN
    CREATE ROLE ${DB_USER} LOGIN PASSWORD '${DB_PASS}';
  ELSE
    ALTER ROLE ${DB_USER} WITH PASSWORD '${DB_PASS}';
  END IF;
END
\$\$;
EOF
  su - postgres -c "psql -tc \"SELECT 1 FROM pg_database WHERE datname = '${DB_NAME}'\"" | grep -q 1 || \
    su - postgres -c "createdb -O ${DB_USER} ${DB_NAME}"

  cp "${SCRIPT_DIR}/config.openai-vps.yaml" "${CONFIG_DIR}/config.yaml"
  sed -i "s|CHANGE_ME_DB_PASSWORD|${DB_PASS}|g" "${CONFIG_DIR}/config.yaml"
  sed -i "s|CHANGE_ME_JWT_SECRET|${JWT_SECRET}|g" "${CONFIG_DIR}/config.yaml"
  sed -i "s|CHANGE_ME_TOTP_KEY|${TOTP_KEY}|g" "${CONFIG_DIR}/config.yaml"
  if [[ -n "${FRONTEND_URL}" ]]; then
    sed -i "s|frontend_url: \"\"|frontend_url: \"${FRONTEND_URL}\"|g" "${CONFIG_DIR}/config.yaml"
  fi
  chown root:"${SERVICE_USER}" "${CONFIG_DIR}/config.yaml"
  chmod 640 "${CONFIG_DIR}/config.yaml"
  echo "[OK] Generated ${CONFIG_DIR}/config.yaml with fresh secrets."
else
  echo "[INFO] Keeping existing ${CONFIG_DIR}/config.yaml untouched."
fi

# Save optional deploy env (root-only; never writable by service user)
if [[ -n "${GITHUB_TOKEN}" ]]; then
  install -o root -g root -m 600 /dev/null "${CONFIG_DIR}/deploy.env"
  cat > "${CONFIG_DIR}/deploy.env" <<EOF
GITHUB_REPO="${GITHUB_REPO}"
GITHUB_TOKEN="${GITHUB_TOKEN}"
EOF
  chown root:root "${CONFIG_DIR}/deploy.env"
  chmod 600 "${CONFIG_DIR}/deploy.env"
fi

# 6. Install updater script (root-only) and systemd service
install -o root -g root -m 700 "${SCRIPT_DIR}/vps-update.sh" "${INSTALL_DIR}/vps-update.sh"
install -o root -g root -m 644 "${SCRIPT_DIR}/sub2api-vps.service" /etc/systemd/system/sub2api.service
systemctl daemon-reload
systemctl enable sub2api

# 7. Pull binary from GitHub Actions Release & start service
GITHUB_REPO="${GITHUB_REPO}" GITHUB_TOKEN="${GITHUB_TOKEN}" \
  "${INSTALL_DIR}/vps-update.sh" "${RELEASE_TAG}"

echo ""
echo "============================================================"
echo " Sub2API is running on http://127.0.0.1:18080"
echo " Existing services (sui on :443, magpie, cloudflared) untouched."
echo " Next step: Route your Cloudflare domain to http://127.0.0.1:18080"
echo " via Cloudflare Zero Trust Tunnel, then open your domain to finish"
echo " admin account creation & disable public registration."
echo "============================================================"
