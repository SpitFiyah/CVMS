#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

echo "=== CVMS One-Step Setup ==="

# 1. Architecture check (Oracle 11g XE image targets x86_64)
ARCH="$(uname -m)"
if [ "$ARCH" != "x86_64" ] && [ "$ARCH" != "amd64" ]; then
  echo "Warning: Detected architecture '$ARCH'. The Oracle 11g XE image requires x86_64 (amd64)."
fi

# 2. Install/verify host dependencies (Python 3 + Docker + Docker Compose v2)
if ! command -v python3 >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    echo "Installing python3..."
    sudo apt-get update && sudo apt-get install -y python3
  else
    echo "Error: python3 is required. Please install Python 3 and re-run." >&2
    exit 1
  fi
fi

if ! command -v docker >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    echo "Installing Docker and Docker Compose v2..."
    sudo apt-get update && sudo apt-get install -y docker.io docker-compose-v2
    sudo systemctl enable --now docker || true
  else
    echo "Error: docker is required. Please install Docker Engine and Docker Compose v2." >&2
    exit 1
  fi
fi

# Determine whether Docker needs sudo
if docker info >/dev/null 2>&1; then
  DC=(docker compose)
elif sudo docker info >/dev/null 2>&1; then
  DC=(sudo docker compose)
else
  echo "Error: Docker daemon is not running or not accessible. Start Docker and re-run." >&2
  exit 1
fi

if ! "${DC[@]}" version >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    echo "Installing docker-compose-v2..."
    sudo apt-get update && sudo apt-get install -y docker-compose-v2
  else
    echo "Error: Docker Compose v2 ('docker compose') is required." >&2
    exit 1
  fi
fi

# 3. Create .env with simple showcase credentials if missing
if [ ! -f .env ]; then
  echo "Creating .env with default showcase credentials (user: cvms_dev, pass: cvms_dev123)..."
  cat > .env <<'EOF'
CVMS_DB_ADMIN_PASSWORD=cvms_admin123
ORACLE_USER=cvms_dev
ORACLE_PASSWORD=cvms_dev123
ORACLE_DSN=127.0.0.1:1521/XE
NVD_API_KEY=
EOF
else
  echo "Using existing .env file."
fi

# Read ORACLE_USER / ORACLE_PASSWORD for final instructions
ORACLE_USER_VAL="$(grep -E '^ORACLE_USER=' .env | head -n1 | cut -d= -f2- || true)"
ORACLE_PASS_VAL="$(grep -E '^ORACLE_PASSWORD=' .env | head -n1 | cut -d= -f2- || true)"
ORACLE_USER_VAL="${ORACLE_USER_VAL:-cvms_dev}"
ORACLE_PASS_VAL="${ORACLE_PASS_VAL:-cvms_dev123}"

# 4. Start Oracle 11g XE container and wait until healthy
echo "Starting Oracle 11g XE container (first start may take a few minutes)..."
"${DC[@]}" up -d --wait oracle

# Helper to stream expanded SQL files into SQL*Plus inside the Oracle container
run_sql_files() {
  python3 scripts/expand_sql.py "$@" |
    "${DC[@]}" exec -T oracle sh -ec '
      {
        printf "%s\n" "whenever sqlerror exit sql.sqlcode rollback" "set define off"
        printf "connect %s/\"%s\"@//127.0.0.1:1521/XE\n" "$APP_USER" "$APP_USER_PASSWORD"
        cat
        printf "\nexit success\n"
      } | sqlplus -s -L /nolog
    '
}

# 5. Install schema if database is empty
TABLE_COUNT="$("${DC[@]}" exec -T oracle sh -ec '
  {
    printf "%s\n" "set heading off feedback off pagesize 0 verify off echo off"
    printf "connect %s/\"%s\"@//127.0.0.1:1521/XE\n" "$APP_USER" "$APP_USER_PASSWORD"
    printf "%s\n" "SELECT COUNT(*) FROM user_tables;"
    printf "%s\n" "exit"
  } | sqlplus -s -L /nolog
' | tr -d '[:space:]')"

if [ "${TABLE_COUNT:-0}" = "0" ]; then
  echo "Installing CVMS schema and source seed..."
  run_sql_files sql/install_schema.sql sql/03_seed_data/01_seed_source.sql
else
  echo "Schema already installed ($TABLE_COUNT tables found). Skipping schema install."
fi

# 6. Normalize bundled CVE sample and load via Docker loader
if [ ! -d data/processed/showcase ]; then
  echo "Normalizing bundled 5-CVE sample..."
  python3 -m etl.normalizer data/processed/showcase --snapshot data/samples/nvd-five-records.json
else
  echo "Using existing normalized batch in data/processed/showcase."
fi

echo "Building and running ETL loader container..."
"${DC[@]}" run --rm --build loader data/processed/showcase

# 7. Seed fictional inventory, findings, and remediation tasks (idempotent)
echo "Seeding fictional demo inventory and findings..."
run_sql_files sql/03_seed_data/02_seed_fictional_demo.sql

# 8. Validate and run showcase queries
echo "Validating database assertions..."
run_sql_files scripts/validate_database.sql

echo "Running showcase queries..."
run_sql_files scripts/showcase.sql

echo ""
echo "=== Setup Complete! ==="
echo "Open an interactive SQL*Plus session anytime with:"
echo "  ${DC[*]} exec -e SQLPATH=/workspace/scripts oracle sqlplus ${ORACLE_USER_VAL}/${ORACLE_PASS_VAL}@//127.0.0.1:1521/XE"
echo ""
echo "Example queries inside SQL*Plus:"
echo "  SELECT table_name FROM user_tables ORDER BY table_name;"
echo "  SELECT cve_id, cvss_score, severity FROM vulnerability;"
echo "  SELECT * FROM v_unresolved_vulnerabilities;"
echo "  @/workspace/scripts/showcase.sql"
