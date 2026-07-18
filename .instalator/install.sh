#!/usr/bin/env sh
set -e
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
echo "Installer for Multiple VPS Manager"

read -p "FLASK secret (leave empty to auto-generate): " FLASK_SECRET
if [ -z "$FLASK_SECRET" ]; then
  FLASK_SECRET=$(head -c 24 /dev/urandom | base64)
fi

echo "Writing .env with FLASK_SECRET"
cat > "$ROOT_DIR/.env" <<EOF
FLASK_SECRET=$FLASK_SECRET
# Redis and Vault (optionally set below)
REDIS_URL=redis://redis:6379/0
EOF

read -p "Do you want to enable local VPS simulators? (y/N): " ENABLE_SIM
if [ "$ENABLE_SIM" = "y" ] || [ "$ENABLE_SIM" = "Y" ]; then
  echo "Enabling simulators: creating docker-compose with simulators"
  cat > "$ROOT_DIR/docker-compose.yml" <<'YAML'
version: "3.8"
services:
  admin:
    build: ./web
    container_name: mvm_admin
    ports:
      - "5000:5000"
    networks:
      - mvm_net
    environment:
      - FLASK_ENV=development
      - FLASK_SECRET=${FLASK_SECRET}
    depends_on:
      - vps1
      - vps2

  vps1:
    build: ./vps_sim
    container_name: mvm_vps1
    ports:
      - "8001:8000"
    networks:
      - mvm_net
    environment:
      - VPS_NAME=vps1
      - SIM_LATENCY_MS=100
      - SIM_DROP_RATE=0.05

  vps2:
    build: ./vps_sim
    container_name: mvm_vps2
    ports:
      - "8002:8000"
    networks:
      - mvm_net
    environment:
      - VPS_NAME=vps2
      - SIM_LATENCY_MS=300
      - SIM_DROP_RATE=0.15

networks:
  mvm_net:
    driver: bridge
YAML
  echo "Wrote docker-compose.yml with simulators. Run: docker-compose up --build"
else
  echo "Keeping docker-compose without simulators (admin-only)."
  cat > "$ROOT_DIR/docker-compose.yml" <<'YAML'
version: "3.8"
services:
  admin:
    build: ./web
    container_name: mvm_admin
    ports:
      - "5000:5000"
    networks:
      - mvm_net
    environment:
      - FLASK_ENV=development
      - FLASK_SECRET=${FLASK_SECRET}

networks:
  mvm_net:
    driver: bridge
YAML
  echo "Wrote admin-only docker-compose.yml. Run: docker-compose up --build"
fi

read -p "Do you want to configure HashiCorp Vault integration? (y/N): " ENABLE_VAULT
if [ "$ENABLE_VAULT" = "y" ] || [ "$ENABLE_VAULT" = "Y" ]; then
  read -p "Vault address (e.g. http://127.0.0.1:8200): " VAULT_ADDR
  read -p "Vault token: " VAULT_TOKEN
  read -p "Vault secret path (kv v2, e.g. secret/data/mvm): " VAULT_SECRET_PATH
  echo "VAULT_ADDR=$VAULT_ADDR" >> "$ROOT_DIR/.env"
  echo "VAULT_TOKEN=$VAULT_TOKEN" >> "$ROOT_DIR/.env"
  echo "VAULT_SECRET_PATH=$VAULT_SECRET_PATH" >> "$ROOT_DIR/.env"
  read -p "Encrypt credentials at rest with generated key? (y/N): " ENC
  if [ "$ENC" = "y" ] || [ "$ENC" = "Y" ]; then
    KEY=$(python - <<'PY'
from cryptography.fernet import Fernet
print(Fernet.generate_key().decode())
PY
)
    echo "CREDENTIALS_KEY=$KEY" >> "$ROOT_DIR/.env"
    echo "Wrote CREDENTIALS_KEY to .env (keep this secret)"
  fi
fi

echo "Installer finished. You can now run: docker-compose up --build"
