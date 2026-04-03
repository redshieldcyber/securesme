#!/bin/bash
# =============================================================================
# RedShield Cyber — Production Deployment Script
# =============================================================================
# Usage: bash deploy.sh
# Requires: /home/ubuntu/.env.secrets (see REQUIRED VARIABLES section below)
#
# REQUIRED VARIABLES in .env.secrets:
#   GIT_BRANCH, GH_USER, GH_TOKEN, REPO_NAME, DOMAIN
#   ADMIN_EMAIL, ADMIN_PASSWORD, ORG_NAME, SECRET_KEY
#   STRIPE_SECRET_KEY, STRIPE_PUBLISHABLE_KEY
#   STRIPE_WEBHOOK_SECRET, STRIPE_PRICE_ID
#   REDIS_PASSWORD, CF_API_TOKEN
# =============================================================================

set -euo pipefail
IFS=$'\n\t'

# =============================================================================
# SECTION 0 — Load & validate secrets
# =============================================================================

ENV_FILE="/home/ubuntu/.env"
if [ ! -f "$ENV_FILE" ]; then
    echo "❌ ERROR: .env file not found at $ENV_FILE"
    exit 1
fi
source "$ENV_FILE"


# Validate every required variable is non-empty before touching anything
REQUIRED_VARS=(
    GIT_BRANCH GH_USER GH_TOKEN REPO_NAME DOMAIN
    ADMIN_EMAIL ADMIN_PASSWORD ORG_NAME SECRET_KEY
    STRIPE_SECRET_KEY STRIPE_PUBLISHABLE_KEY
    STRIPE_WEBHOOK_SECRET STRIPE_PRICE_ID
    REDIS_PASSWORD CF_API_TOKEN
)

missing=()
for var in "${REQUIRED_VARS[@]}"; do
    if [ -z "${!var:-}" ]; then
        missing+=("$var")
    fi
done

if [ "${#missing[@]}" -gt 0 ]; then
    echo "❌ ERROR: The following required variables are not set in $SECRETS_FILE:"
    for v in "${missing[@]}"; do
        echo "   - $v"
    done
    exit 1
fi

echo "🚀 Starting RedShield Production Deployment..."
echo "📌 Branch : $GIT_BRANCH"
echo "🌐 Domain : $DOMAIN"
echo "📁 Repo   : $REPO_NAME"

DEPLOY_DIR="/home/ubuntu/$REPO_NAME"
APP_DIR="$DEPLOY_DIR/redshield"

# =============================================================================
# SECTION 1 — Cloudflare DNS update
# =============================================================================

echo ""
echo "☁️  Updating Cloudflare DNS..."

CURRENT_IP=$(curl -s --max-time 10 https://api.ipify.org)
if [ -z "$CURRENT_IP" ]; then
    echo "❌ ERROR: Could not detect public IP address."
    exit 1
fi
echo "📍 Server IP: $CURRENT_IP"

update_cloudflare_dns() {
    local domain="$1"
    local token="$2"
    local ip="$3"

    echo "🔍 Fetching Cloudflare Zone ID..."
    local zone_response
    zone_response=$(curl -s --max-time 15 -X GET \
        "https://api.cloudflare.com/client/v4/zones?name=${domain}" \
        -H "Authorization: Bearer ${token}" \
        -H "Content-Type: application/json")

    local zone_id
    zone_id=$(echo "$zone_response" | grep -Po '(?<="id":")[^"]*' | head -1)

    if [ -z "$zone_id" ]; then
        echo "❌ Failed to get Zone ID. Response: $zone_response"
        return 1
    fi
    echo "✅ Zone ID: $zone_id"

    echo "🔍 Fetching existing A record..."
    local record_response
    record_response=$(curl -s --max-time 15 -X GET \
        "https://api.cloudflare.com/client/v4/zones/${zone_id}/dns_records?name=${domain}&type=A" \
        -H "Authorization: Bearer ${token}" \
        -H "Content-Type: application/json")

    local record_id
    record_id=$(echo "$record_response" | grep -Po '(?<="id":")[^"]*' | head -1)

    if [ -z "$record_id" ]; then
        echo "⚠️  No A record found — creating one..."
        local create_response
        create_response=$(curl -s --max-time 15 -X POST \
            "https://api.cloudflare.com/client/v4/zones/${zone_id}/dns_records" \
            -H "Authorization: Bearer ${token}" \
            -H "Content-Type: application/json" \
            --data "{\"type\":\"A\",\"name\":\"${domain}\",\"content\":\"${ip}\",\"ttl\":120,\"proxied\":true}")

        if echo "$create_response" | grep -q '"success":true'; then
            echo "✅ A record created: $domain → $ip"
            return 0
        else
            echo "❌ Failed to create A record. Response: $create_response"
            return 1
        fi
    else
        echo "✅ Record ID: $record_id — updating..."
        local update_response
        update_response=$(curl -s --max-time 15 -X PUT \
            "https://api.cloudflare.com/client/v4/zones/${zone_id}/dns_records/${record_id}" \
            -H "Authorization: Bearer ${token}" \
            -H "Content-Type: application/json" \
            --data "{\"type\":\"A\",\"name\":\"${domain}\",\"content\":\"${ip}\",\"ttl\":120,\"proxied\":true}")

        if echo "$update_response" | grep -q '"success":true'; then
            echo "✅ DNS updated: $domain → $ip"
            return 0
        else
            echo "❌ DNS update failed. Response: $update_response"
            return 1
        fi
    fi
}

if ! update_cloudflare_dns "$DOMAIN" "$CF_API_TOKEN" "$CURRENT_IP"; then
    echo "⚠️  WARNING: DNS update failed."
    echo "   Manually set an A record in Cloudflare: $DOMAIN → $CURRENT_IP"
    read -r -p "   Continue anyway? (y/n): " reply
    if [[ ! "$reply" =~ ^[Yy]$ ]]; then
        exit 1
    fi
fi

# =============================================================================
# SECTION 2 — Cleanup previous deployment
# =============================================================================

echo ""
echo "🧹 Cleaning up previous deployment..."

# Guard: never run rm -rf with an empty/unset path
if [ -z "${REPO_NAME:-}" ]; then
    echo "❌ ERROR: REPO_NAME is empty — refusing to remove directory."
    exit 1
fi

if [ -d "$APP_DIR" ]; then
    sudo docker compose -f "$APP_DIR/docker-compose.yml" down --remove-orphans 2>/dev/null || true
fi

if [ -d "$DEPLOY_DIR" ]; then
    sudo rm -rf "$DEPLOY_DIR"
fi

# =============================================================================
# SECTION 3 — System dependencies
# =============================================================================

echo ""
echo "🛠️  Installing system dependencies..."
sudo apt-get update -qq
sudo apt-get install -y -qq ca-certificates curl gnupg nginx ufw

# Install Docker if not already present
if ! command -v docker &>/dev/null; then
    echo "🐳 Installing Docker..."
    sudo install -m 0755 -d /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg \
        | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg --yes
    sudo chmod a+r /etc/apt/keyrings/docker.gpg
    # shellcheck source=/dev/null
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] \
https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
        | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
    sudo apt-get update -qq
    sudo apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
else
    echo "✅ Docker already installed — skipping."
fi

sudo systemctl enable --now docker

# ── Docker group ─────────────────────────────────────────────────────────────
# Add the current user to the docker group so that after this deployment
# 'docker compose' can be run without sudo (e.g. docker compose logs -f).
# Takes effect on the NEXT login / SSH session.
# During this script all docker compose calls use 'sudo' so no re-login needed.
if ! groups "$USER" | grep -q '\bdocker\b'; then
    echo "👤 Adding $USER to the docker group..."
    sudo usermod -aG docker "$USER"
    echo "✅ Done. Run 'newgrp docker' or re-login after deploy to use docker without sudo."
else
    echo "✅ $USER is already in the docker group."
fi

# =============================================================================
# SECTION 4 — Firewall
# =============================================================================

echo ""
echo "🔒 Configuring firewall..."
sudo ufw allow 22/tcp    comment 'SSH'    2>/dev/null || true
sudo ufw allow 80/tcp    comment 'HTTP'   2>/dev/null || true
sudo ufw allow 443/tcp   comment 'HTTPS'  2>/dev/null || true
sudo ufw deny  8000/tcp  comment 'Block direct app port' 2>/dev/null || true
sudo ufw --force enable
echo "✅ Firewall rules applied."

# =============================================================================
# SECTION 5 — Swap memory
# =============================================================================

if [ ! -f /swapfile ]; then
    echo ""
    echo "🧠 Setting up 4G swap..."
    sudo fallocate -l 4G /swapfile
    sudo chmod 600 /swapfile
    sudo mkswap /swapfile
    sudo swapon /swapfile
    echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
    echo "✅ Swap configured."
else
    echo "✅ Swap already exists — skipping."
fi

# =============================================================================
# SECTION 6 — Clone repository
# =============================================================================

echo ""
echo "📥 Cloning $REPO_NAME ($GIT_BRANCH)..."
cd /home/ubuntu

# Clone via token — unset immediately after so it doesn't linger in the
# environment, and clean the credential from the remote URL after cloning.
git clone "https://${GH_USER}:${GH_TOKEN}@github.com/${GH_USER}/${REPO_NAME}.git" "$REPO_NAME"
cd "$DEPLOY_DIR"

# Remove the token from the stored remote URL
git remote set-url origin "https://github.com/${GH_USER}/${REPO_NAME}.git"

git checkout "$GIT_BRANCH"
git pull origin "$GIT_BRANCH"

CURRENT_BRANCH=$(git branch --show-current)
if [ "$CURRENT_BRANCH" != "$GIT_BRANCH" ]; then
    echo "❌ ERROR: Expected branch '$GIT_BRANCH' but got '$CURRENT_BRANCH'."
    exit 1
fi
echo "✅ On branch: $CURRENT_BRANCH"

cd "$APP_DIR" || { echo "❌ ERROR: $APP_DIR not found."; exit 1; }

# =============================================================================
# SECTION 7 — Data directory permissions
# =============================================================================

echo ""
echo "🔐 Setting data directory permissions..."
mkdir -p ./data/reports
sudo chown -R 1000:1000 ./data
sudo chmod -R 750 ./data
echo "✅ Permissions set."

# =============================================================================
# SECTION 8 — Write .env (corrected variable names to match init_db.py)
# =============================================================================

echo "⚙️  Copying .env to app directory..."
cp "$ENV_FILE" "$APP_DIR/.env"
chmod 600 "$APP_DIR/.env"
echo "✅ .env copied."

# Lock down the .env file — readable by owner only
chmod 600 .env
echo "✅ .env written and locked (600)."

# =============================================================================
# SECTION 9 — Nginx configuration
# =============================================================================

echo ""
echo "🌐 Configuring Nginx..."
sudo mkdir -p /etc/nginx/sites-available /etc/nginx/sites-enabled

sudo tee /etc/nginx/sites-available/redshield > /dev/null <<NGINX
server {
    listen 80;
    listen [::]:80;
    listen 443 ssl;
    server_name ${DOMAIN} www.${DOMAIN};

    ssl_certificate /etc/ssl/certs/cloudflare.crt;
    ssl_certificate_key /etc/ssl/private/cloudflare.key;

    client_max_body_size 10M;

    # Security headers (non-CSP only)
    # NOTE: Content-Security-Policy is intentionally absent here.
    # Flask-Talisman in app.py sets the full CSP (Tailwind CDN, Google Fonts,
    # Stripe, etc.). If Nginx also sets a CSP, browsers enforce the intersection
    # of BOTH headers — which blocks cdn.tailwindcss.com and breaks all styling.
    # Strict-Transport-Security is likewise handled by Flask-Talisman in production.
    add_header X-Frame-Options            "SAMEORIGIN"                            always;
    add_header X-Content-Type-Options     "nosniff"                               always;
    add_header Referrer-Policy            "strict-origin-when-cross-origin"       always;
    add_header Permissions-Policy         "geolocation=(), microphone=(), camera=()" always;

    # Health check (bypasses proxy — fast Cloudflare health probe target)
    location /health {
        access_log off;
        add_header Content-Type text/plain;
        return 200 "healthy\n";
    }

    location / {
        proxy_pass              http://127.0.0.1:8000;
        proxy_set_header        Host               \$host;
        proxy_set_header        X-Real-IP          \$remote_addr;
        proxy_set_header        X-Forwarded-For    \$proxy_add_x_forwarded_for;
        proxy_set_header        X-Forwarded-Proto  \$scheme;
        proxy_set_header        X-Forwarded-Host   \$host;

        # WebSocket support (for real-time scan logs)
        proxy_http_version      1.1;
        proxy_set_header        Upgrade            \$http_upgrade;
        proxy_set_header        Connection         "upgrade";

        # Generous timeouts for long-running scans behind Cloudflare
        proxy_connect_timeout   600s;
        proxy_send_timeout      600s;
        proxy_read_timeout      600s;
        send_timeout            600s;

        # Disable buffering so progress logs stream in real time
        proxy_buffering         off;
    }
}
NGINX

sudo ln -sf /etc/nginx/sites-available/redshield /etc/nginx/sites-enabled/
sudo rm -f /etc/nginx/sites-enabled/default

if sudo nginx -t; then
    sudo systemctl restart nginx
    echo "✅ Nginx configured and restarted."
else
    echo "❌ Nginx configuration failed — aborting."
    exit 1
fi

# =============================================================================
# SECTION 10 — Cloudflare DDNS cron (runs every 5 minutes)
# =============================================================================

echo ""
echo "☁️  Setting up DDNS auto-update script..."
mkdir -p ~/scripts

# Note: variables ARE expanded here (no single-quotes on heredoc delimiter)
# so CF_API_TOKEN is baked in at deploy time.
cat > ~/scripts/ddns.sh <<DDNS
#!/bin/bash
DOMAIN="${DOMAIN}"
CF_API_TOKEN="${CF_API_TOKEN}"

IP=\$(curl -s --max-time 10 https://api.ipify.org)
[ -z "\$IP" ] && echo "[\$(date)] ❌ Could not get public IP" && exit 1

ZONE_ID=\$(curl -s --max-time 15 -X GET \
    "https://api.cloudflare.com/client/v4/zones?name=\$DOMAIN" \
    -H "Authorization: Bearer \$CF_API_TOKEN" \
    -H "Content-Type: application/json" | grep -Po '(?<="id":")[^"]*' | head -1)

RECORD_ID=\$(curl -s --max-time 15 -X GET \
    "https://api.cloudflare.com/client/v4/zones/\$ZONE_ID/dns_records?name=\$DOMAIN&type=A" \
    -H "Authorization: Bearer \$CF_API_TOKEN" \
    -H "Content-Type: application/json" | grep -Po '(?<="id":")[^"]*' | head -1)

RESULT=\$(curl -s --max-time 15 -X PUT \
    "https://api.cloudflare.com/client/v4/zones/\$ZONE_ID/dns_records/\$RECORD_ID" \
    -H "Authorization: Bearer \$CF_API_TOKEN" \
    -H "Content-Type: application/json" \
    --data "{\"type\":\"A\",\"name\":\"\$DOMAIN\",\"content\":\"\$IP\",\"ttl\":120,\"proxied\":true}")

if echo "\$RESULT" | grep -q '"success":true'; then
    echo "[\$(date)] ✅ DNS updated: \$DOMAIN → \$IP"
else
    echo "[\$(date)] ❌ DNS update failed: \$RESULT"
fi
DDNS

chmod 700 ~/scripts/ddns.sh
echo "✅ DDNS script written."

# =============================================================================
# SECTION 11 — Cron jobs
# =============================================================================

echo ""
echo "⏰ Configuring cron jobs..."

# Safely rebuild crontab — strip any previous RedShield entries first
(crontab -l 2>/dev/null | grep -v "$REPO_NAME" | grep -v "ddns.sh") | crontab - || true

(
    crontab -l 2>/dev/null
    echo "@reboot sleep 30 && cd ${APP_DIR} && /usr/bin/docker compose up -d >> /home/ubuntu/redshield-boot.log 2>&1"
    echo "*/5 * * * * /home/ubuntu/scripts/ddns.sh >> /home/ubuntu/ddns.log 2>&1"
) | crontab -

echo "✅ Cron jobs configured."

# =============================================================================
# SECTION 12 — Build and launch containers
# =============================================================================

echo ""
echo "🏗️  Building Docker containers (--no-cache)..."
sudo docker compose build --no-cache

echo "🚀 Starting containers..."
sudo docker compose up -d

echo "⏳ Waiting for containers to become healthy..."
MAX_WAIT=60
WAITED=0
until sudo docker compose ps | grep -q "web.*running" || [ "$WAITED" -ge "$MAX_WAIT" ]; do
    sleep 5
    WAITED=$((WAITED + 5))
    echo "   ... ${WAITED}s"
done

if ! sudo docker compose ps | grep -q "web.*running"; then
    echo "❌ Web container did not start within ${MAX_WAIT}s."
    sudo docker compose logs --tail=50 web
    exit 1
fi

# =============================================================================
# SECTION 13 — Database initialisation
# =============================================================================

# init_db.py is already called by the web container's start command.
# We run it again here explicitly to surface any seeding errors in the
# deployment output. It is idempotent (CREATE TABLE IF NOT EXISTS / user-count guard).
echo ""
echo "💿 Running database init / seed..."
if sudo docker compose exec -T web python init_db.py; then
    echo "✅ Database initialised."
else
    echo "⚠️  init_db.py returned a non-zero exit — check logs below."
    sudo docker compose logs --tail=30 web
    # Non-fatal: do not exit — app may still be functional
fi

# =============================================================================
# SECTION 14 — Post-deployment verification
# =============================================================================

echo ""
echo "🔍 Post-deployment checks..."
echo "─────────────────────────────────────────────"

echo "📦 Container status:"
sudo docker compose ps

echo ""
echo "💾 Database:"
if sudo docker compose exec -T web test -f /app/data/redshield.db; then
    sudo docker compose exec -T web ls -lh /app/data/redshield.db
    echo "✅ Database file exists."
else
    echo "❌ Database file not found."
fi

echo ""
echo "🌐 Nginx:"
sudo systemctl status nginx --no-pager | grep Active

echo ""
echo "🧪 Local HTTP check:"
HTTP_CODE=$(curl -s -o /dev/null -w "%{http_code}" --max-time 10 http://localhost 2>/dev/null || echo "000")
if [[ "$HTTP_CODE" == "200" || "$HTTP_CODE" == "302" ]]; then
    echo "✅ HTTP $HTTP_CODE — app is responding."
else
    echo "⚠️  HTTP $HTTP_CODE — app may not be fully up yet."
fi

echo ""
echo "🔒 Firewall:"
sudo ufw status numbered

echo ""
echo "╔══════════════════════════════════════════════════════════╗"
echo "║              ✅  DEPLOYMENT COMPLETE                     ║"
echo "╚══════════════════════════════════════════════════════════╝"
echo ""
echo "  🌐 Site     : https://${DOMAIN}"
echo "  🔐 Admin    : https://${DOMAIN}/admin/contacts"
echo "  📊 Logs     : sudo docker compose logs -f web"
echo "  🔄 DDNS log : tail -f ~/ddns.log"
echo ""
echo "  🐳 Docker without sudo: run 'newgrp docker' or start a new SSH session,"
echo "     then use 'docker compose' directly (no sudo needed)."
echo ""
echo "  ⏰ DNS propagation typically takes 2–10 minutes."
echo ""