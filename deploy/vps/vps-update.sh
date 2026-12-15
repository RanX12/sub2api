#!/usr/bin/env bash
# Sub2API No-Docker VPS Pull & Atomic Update Script (with SHA256 verify + auto-rollback)
# Usage:
#   sudo /opt/sub2api/vps-update.sh                 # pulls 'vps-latest' from RanX12/sub2api
#   sudo /opt/sub2api/vps-update.sh vps-v0.2.29-1   # pulls a specific release tag
#   sudo GITHUB_TOKEN=ghp_xxx /opt/sub2api/vps-update.sh   # if repo is private
set -euo pipefail

GITHUB_REPO="${GITHUB_REPO:-RanX12/sub2api}"
RELEASE_TAG="${1:-${RELEASE_TAG:-vps-latest}}"
INSTALL_DIR="${INSTALL_DIR:-/opt/sub2api}"
SERVICE_NAME="${SERVICE_NAME:-sub2api}"
SERVICE_USER="${SERVICE_USER:-sub2api}"
HEALTH_URL="${HEALTH_URL:-http://127.0.0.1:18080/health}"
GITHUB_TOKEN="${GITHUB_TOKEN:-}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERROR] Please run as root (sudo)." >&2
  exit 1
fi

# Parse optional persistent deploy env as data (never execute/source as shell).
if [[ -f /etc/sub2api/deploy.env ]]; then
  ENV_OWNER="$(stat -c '%u' /etc/sub2api/deploy.env 2>/dev/null || echo 'nonroot')"
  ENV_PERM="$(stat -c '%a' /etc/sub2api/deploy.env 2>/dev/null || echo '777')"
  if [[ "${ENV_OWNER}" != "0" ]]; then
    echo "[ERROR] Refusing to read /etc/sub2api/deploy.env: not owned by root." >&2
    exit 1
  fi
  if [[ "${ENV_PERM}" != "600" && "${ENV_PERM}" != "400" ]]; then
    echo "[ERROR] Refusing to read /etc/sub2api/deploy.env: permissions must be 600/400 (got ${ENV_PERM})." >&2
    exit 1
  fi
  while IFS='=' read -r raw_key raw_val; do
    [[ -z "${raw_key}" || "${raw_key}" =~ ^[[:space:]]*# ]] && continue
    key="$(printf '%s' "${raw_key}" | tr -d '[:space:]')"
    val="${raw_val%\"}"
    val="${val#\"}"
    val="${val%\'}"
    val="${val#\'}"
    case "${key}" in
      GITHUB_REPO)  [[ -z "${GITHUB_REPO:-}" || "${GITHUB_REPO}" == "RanX12/sub2api" ]] && GITHUB_REPO="${val}" ;;
      GITHUB_TOKEN) [[ -z "${GITHUB_TOKEN:-}" ]] && GITHUB_TOKEN="${val}" ;;
      HEALTH_URL)   [[ -z "${HEALTH_URL:-}" || "${HEALTH_URL}" == "http://127.0.0.1:18080/health" ]] && HEALTH_URL="${val}" ;;
    esac
  done < /etc/sub2api/deploy.env
fi

ARCH_RAW="$(uname -m)"
case "${ARCH_RAW}" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "[ERROR] Unsupported CPU architecture: ${ARCH_RAW}" >&2
    exit 1
    ;;
esac

ASSET_NAME="sub2api_linux_${ARCH}.tar.gz"
CHECKSUM_NAME="checksums.txt"

TMP_DIR="$(mktemp -d /tmp/sub2api-update.XXXXXX)"
cleanup() { rm -rf "${TMP_DIR}"; }
trap cleanup EXIT

CURL_AUTH_ARGS=()
if [[ -n "${GITHUB_TOKEN}" ]]; then
  CURL_AUTH_ARGS=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
fi

echo "[INFO] Fetching release metadata: ${GITHUB_REPO} @ ${RELEASE_TAG} (linux/${ARCH})"

if [[ -n "${GITHUB_TOKEN}" ]]; then
  API_URL="https://api.github.com/repos/${GITHUB_REPO}/releases/tags/${RELEASE_TAG}"
  RELEASE_JSON="${TMP_DIR}/release.json"
  curl -fsSL "${CURL_AUTH_ARGS[@]}" -H "Accept: application/vnd.github+json" "${API_URL}" -o "${RELEASE_JSON}"

  extract_asset_api_url() {
    local name="$1"
    python3 -c '
import json, sys
data = json.load(open(sys.argv[1]))
target = sys.argv[2]
for a in data.get("assets", []):
    if a.get("name") == target:
        print(a.get("url", ""))
        sys.exit(0)
sys.exit(1)
' "${RELEASE_JSON}" "${name}"
  }

  ASSET_URL="$(extract_asset_api_url "${ASSET_NAME}")"
  CHECKSUM_URL="$(extract_asset_api_url "${CHECKSUM_NAME}")"
  curl -fsSL "${CURL_AUTH_ARGS[@]}" -H "Accept: application/octet-stream" "${ASSET_URL}" -o "${TMP_DIR}/${ASSET_NAME}"
  curl -fsSL "${CURL_AUTH_ARGS[@]}" -H "Accept: application/octet-stream" "${CHECKSUM_URL}" -o "${TMP_DIR}/${CHECKSUM_NAME}"
else
  BASE_URL="https://github.com/${GITHUB_REPO}/releases/download/${RELEASE_TAG}"
  curl -fsSL "${BASE_URL}/${ASSET_NAME}" -o "${TMP_DIR}/${ASSET_NAME}"
  curl -fsSL "${BASE_URL}/${CHECKSUM_NAME}" -o "${TMP_DIR}/${CHECKSUM_NAME}"
fi

echo "[INFO] Verifying SHA256 checksum..."
(
  cd "${TMP_DIR}"
  grep "  ${ASSET_NAME}\$" "${CHECKSUM_NAME}" > verify.sha256
  sha256sum -c verify.sha256
)

echo "[INFO] Extracting binary..."
tar -xzf "${TMP_DIR}/${ASSET_NAME}" -C "${TMP_DIR}"
if [[ ! -f "${TMP_DIR}/sub2api" ]]; then
  echo "[ERROR] Extracted archive does not contain 'sub2api' binary." >&2
  exit 1
fi
chmod 755 "${TMP_DIR}/sub2api"

echo "[INFO] New binary version:"
"${TMP_DIR}/sub2api" -version || true

mkdir -p "${INSTALL_DIR}"
BACKUP_BIN="${INSTALL_DIR}/sub2api.bak"
TARGET_BIN="${INSTALL_DIR}/sub2api"
HAD_PREVIOUS=0

if [[ -f "${TARGET_BIN}" ]]; then
  cp -a "${TARGET_BIN}" "${BACKUP_BIN}"
  HAD_PREVIOUS=1
fi

install -o root -g root -m 755 "${TMP_DIR}/sub2api" "${TARGET_BIN}.new"
mv -f "${TARGET_BIN}.new" "${TARGET_BIN}"

if systemctl list-unit-files | grep -q "^${SERVICE_NAME}\.service"; then
  echo "[INFO] Restarting ${SERVICE_NAME}.service..."
  HEALTHY=0
  if systemctl restart "${SERVICE_NAME}"; then
    echo "[INFO] Waiting for health check at ${HEALTH_URL}..."
    for i in $(seq 1 20); do
      if curl -fsS --max-time 2 "${HEALTH_URL}" >/dev/null 2>&1; then
        HEALTHY=1
        break
      fi
      sleep 1
    done
  else
    echo "[ERROR] systemctl restart ${SERVICE_NAME} exited non-zero!" >&2
  fi

  if [[ "${HEALTHY}" -eq 1 ]]; then
    echo "[OK] ${SERVICE_NAME} updated and passed health check."
    CONFIG_FILE="/etc/sub2api/config.yaml"
    if [[ -f "${CONFIG_FILE}" ]]; then
      MISSING_KEYS=()
      for key in \
        claude_oauth_strict_proxy \
        max_claude_oauth_accounts_per_proxy \
        claude_oauth_strict_official_client \
        claude_oauth_persistent_identity \
        claude_oauth_block_cross_account_history \
        claude_oauth_strict_local_cache_guard \
        claude_oauth_disable_side_channel_probes \
        claude_oauth_enforce_runtime_limits \
        claude_oauth_human_pacing \
        claude_risk_guard; do
        if ! grep -Eq "^[[:space:]]*${key}:" "${CONFIG_FILE}"; then
          MISSING_KEYS+=("${key}")
        fi
      done
      if [[ "${#MISSING_KEYS[@]}" -gt 0 ]]; then
        echo "[WARN] ${CONFIG_FILE} is missing Claude anti-ban config keys: ${MISSING_KEYS[*]}" >&2
        echo "[WARN] Sync the latest Claude guardrail section from deploy/vps/config.openai-vps.yaml and restart ${SERVICE_NAME}." >&2
      fi
    fi
  else
    echo "[ERROR] Update verification failed! Rolling back..." >&2
    journalctl -u "${SERVICE_NAME}" -n 30 --no-pager >&2 || true
    if [[ "${HAD_PREVIOUS}" -eq 1 ]]; then
      mv -f "${BACKUP_BIN}" "${TARGET_BIN}"
      chown root:root "${TARGET_BIN}"
      chmod 755 "${TARGET_BIN}"
      systemctl restart "${SERVICE_NAME}" || true
      echo "[WARN] Rolled back to previous binary." >&2
    fi
    exit 1
  fi
else
  echo "[OK] Binary installed to ${TARGET_BIN} (systemd service not yet installed)."
fi
